//! Turns the server's `Welcome` + the user's split-tunnel settings into exactly
//! what `VpnService.Builder` needs: addresses, routes, DNS, IPv6 policy.
//!
//! `VpnService` can only ADD routes on most Android versions (`excludeRoute` is
//! API 33+), so "direct" exceptions are expressed by routing the complement:
//! every prefix that must be tunnelled, and nothing else.

use entrotunnel_client::config::{ClientConfig, RouteRule, SplitMode};
use entrotunnel_core::config::SessionMode;
use entrotunnel_core::protocol::Welcome;
use entrotunnel_core::{Error, Result};
use ipnet::IpNet;
use serde::Serialize;
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr};
use std::time::Duration;

/// Routes travel to the system in one Binder transaction (~1 MB limit).
const MAX_ROUTES: usize = 2000;
const RESOLVE_TIMEOUT: Duration = Duration::from_secs(5);
/// Used only if the server pushes no DNS at all: without any VPN DNS server
/// Android would keep querying the carrier's resolver outside the tunnel.
const FALLBACK_DNS: [IpAddr; 2] = [
    IpAddr::V4(Ipv4Addr::new(1, 1, 1, 1)),
    IpAddr::V4(Ipv4Addr::new(8, 8, 8, 8)),
];

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize)]
#[serde(rename_all = "lowercase")]
pub enum Ipv6Policy {
    /// The server carries IPv6: route it through the tunnel.
    Tunnel,
    /// Kill-switch: nothing IPv6 is configured on the VPN and the family is not
    /// allowed, so Android blocks all IPv6 while the VPN is up.
    Block,
    /// IPv6 is left on the normal network (`Builder.allowFamily`).
    Allow,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct Cidr {
    pub ip: IpAddr,
    pub prefix: u8,
}

impl From<IpNet> for Cidr {
    fn from(n: IpNet) -> Self {
        Cidr { ip: n.network(), prefix: n.prefix_len() }
    }
}

/// Serialized to Kotlin as the result of `nativeConnect`.
#[derive(Debug, Clone, Serialize)]
pub struct NetPlan {
    pub mode: SessionMode,
    /// Whether this session needs a TUN at all (false = plain HTTP proxy).
    pub needs_tun: bool,
    pub mtu: u16,
    pub addresses: Vec<Cidr>,
    pub routes: Vec<Cidr>,
    pub dns: Vec<IpAddr>,
    pub ipv6: Ipv6Policy,
    /// Problems the user should know about (e.g. an unresolvable rule).
    pub warnings: Vec<String>,
    /// How many rules are missing because their domain could not be looked up.
    #[serde(skip)]
    pub unresolved: usize,
}

pub fn needs_tun(cfg: &ClientConfig) -> bool {
    !cfg.mode.is_stream() || cfg.join_vpn
}

/// Whether any rule names a domain, whose addresses may depend on the network.
pub fn has_domain_rules(cfg: &ClientConfig) -> bool {
    let literal = |t: &str| t.parse::<IpNet>().is_ok() || t.parse::<IpAddr>().is_ok();
    matches!(cfg.mode, SessionMode::GlobalProxy) && cfg.routes.iter().any(|r| !literal(r.target.trim()))
}

/// A split-tunnel decision for one prefix.
type Decision = (IpNet, bool);

/// Everything under `root` that must be tunnelled, as a minimal list of
/// prefixes. The most specific rule wins; for equal prefixes the first wins.
fn tunnelled(root: IpNet, default: bool, rules: &[Decision]) -> Vec<IpNet> {
    /// Returns whether `net` ended up fully tunnelled.
    fn walk(net: IpNet, inherited: bool, rules: &[Decision], out: &mut Vec<IpNet>) -> bool {
        let state = rules.iter().find(|(n, _)| *n == net).map_or(inherited, |r| r.1);
        let inner: Vec<Decision> = rules
            .iter()
            .filter(|(n, _)| n.prefix_len() > net.prefix_len() && net.contains(n))
            .copied()
            .collect();
        if inner.is_empty() {
            if state {
                out.push(net);
            }
            return state;
        }
        let start = out.len();
        let mut full = true;
        // `inner` is non-empty, so `net` is not a host route and can be halved.
        for half in net.subnets(net.prefix_len() + 1).expect("halvable prefix") {
            full &= walk(half, state, &inner, out);
        }
        if full {
            out.truncate(start);
            out.push(net);
        }
        full
    }
    let rules: Vec<Decision> = rules.iter().filter(|(n, _)| root.contains(n)).copied().collect();
    let mut out = Vec::new();
    walk(root, default, &rules, &mut out);
    // A split next to loopback can leave e.g. 127.0.0.0/8 as its own piece, which
    // VpnService.Builder rejects (the kernel never routes it to the VPN anyway).
    out.retain(|n| !n.network().is_loopback());
    out
}

/// Resolve a rule target: CIDR, address, or domain name.
async fn resolve_target(target: &str) -> std::result::Result<Vec<IpNet>, String> {
    let target = target.trim();
    if let Ok(net) = target.parse::<IpNet>() {
        return Ok(vec![net.trunc()]);
    }
    if let Ok(ip) = target.parse::<IpAddr>() {
        return Ok(vec![ip.into()]);
    }
    match tokio::time::timeout(RESOLVE_TIMEOUT, tokio::net::lookup_host((target, 0))).await {
        Ok(Ok(addrs)) => {
            let mut v: Vec<IpNet> = addrs.map(|a| a.ip().into()).collect();
            v.sort();
            v.dedup();
            if v.is_empty() { Err("no addresses".into()) } else { Ok(v) }
        }
        Ok(Err(e)) => Err(e.to_string()),
        Err(_) => Err("DNS lookup timed out".into()),
    }
}

async fn resolve_rules(rules: &[RouteRule], plan: &mut NetPlan) -> Vec<Decision> {
    let warnings = &mut plan.warnings;
    let mut tasks = Vec::new();
    for r in rules {
        let target = r.target.clone();
        tasks.push(tokio::spawn(async move { resolve_target(&target).await }));
    }
    let mut out = Vec::new();
    for (rule, task) in rules.iter().zip(tasks) {
        let tunnel = rule.via == "tunnel";
        if !tunnel && rule.via != "direct" {
            warnings.push(format!(
                "route {}: Android cannot pick interface '{}'; using the direct network",
                rule.target, rule.via
            ));
        }
        match task.await.unwrap_or_else(|e| Err(e.to_string())) {
            Ok(nets) => {
                for n in nets {
                    // VpnService.Builder rejects loopback routes.
                    if n.addr().is_loopback() {
                        warnings.push(format!("route {}: loopback is never routed; skipped", rule.target));
                    } else {
                        out.push((n, tunnel));
                    }
                }
            }
            Err(e) => {
                warnings.push(format!("route {}: {e}; the rule is NOT applied yet", rule.target));
                plan.unresolved += 1;
            }
        }
    }
    out
}

fn v4_root() -> IpNet {
    IpNet::new(Ipv4Addr::UNSPECIFIED.into(), 0).expect("valid prefix")
}
fn v6_root() -> IpNet {
    IpNet::new(Ipv6Addr::UNSPECIFIED.into(), 0).expect("valid prefix")
}

/// Compute the VPN configuration for this session.
pub async fn plan(cfg: &ClientConfig, w: &Welcome) -> Result<NetPlan> {
    let bad = |e: ipnet::PrefixLenError| Error::Config(format!("server sent a bad subnet: {e}"));
    let subnet = IpNet::new(w.assigned_ip.into(), w.prefix_len).map_err(bad)?.trunc();
    let mut plan = NetPlan {
        mode: cfg.mode,
        needs_tun: needs_tun(cfg),
        mtu: w.mtu,
        addresses: vec![Cidr { ip: w.assigned_ip.into(), prefix: w.prefix_len }],
        routes: Vec::new(),
        dns: Vec::new(),
        ipv6: Ipv6Policy::Allow,
        warnings: Vec::new(),
        unresolved: 0,
    };
    if !plan.needs_tun {
        plan.addresses.clear();
        return Ok(plan);
    }

    // The virtual subnet (peers, gateway) always goes through the tunnel.
    let mut decisions: Vec<Decision> = vec![(subnet, true)];
    let has_v6 = w.assigned_ip6.is_some();
    if let Some(ip6) = w.assigned_ip6 {
        let prefix = w.prefix6.max(1);
        plan.addresses.push(Cidr { ip: ip6.into(), prefix });
        decisions.push((IpNet::new(ip6.into(), prefix).map_err(bad)?.trunc(), true));
    }

    if matches!(cfg.mode, SessionMode::GlobalProxy) {
        let user = resolve_rules(&cfg.routes, &mut plan).await;
        let full = matches!(cfg.split_mode, SplitMode::Blacklist);
        if full {
            plan.dns = w.dns.iter().map(|d| IpAddr::from(*d)).collect();
            if has_v6 {
                plan.dns.extend(w.dns6.iter().map(|d| IpAddr::from(*d)));
            }
            if plan.dns.is_empty() {
                plan.dns = FALLBACK_DNS.to_vec();
            }
            // Ahead of the user's rules: a "direct" rule must not leak DNS.
            decisions.extend(plan.dns.iter().map(|d| (IpNet::from(*d), true)));
        }
        decisions.extend(user);
        plan.routes.extend(tunnelled(v4_root(), full, &decisions).into_iter().map(Cidr::from));

        plan.ipv6 = match (full, has_v6, cfg.ipv6_killswitch) {
            (true, true, _) => Ipv6Policy::Tunnel,
            (true, false, true) => Ipv6Policy::Block,
            (true, false, false) => {
                plan.warnings.push(
                    "IPv6 kill-switch is off and the server is IPv4-only: IPv6 traffic bypasses the tunnel".into(),
                );
                Ipv6Policy::Allow
            }
            (false, _, _) => Ipv6Policy::Allow,
        };
        // `Block` must leave IPv6 entirely unconfigured (any v6 route would
        // un-block the family). A whitelisted "tunnel" rule still needs its v6
        // prefixes captured, or that destination would leak over native IPv6.
        if plan.ipv6 != Ipv6Policy::Block {
            let v6_default = plan.ipv6 == Ipv6Policy::Tunnel;
            plan.routes.extend(tunnelled(v6_root(), v6_default, &decisions).into_iter().map(Cidr::from));
        }
    } else {
        // Peer LAN only: just the virtual subnet(s); everything else untouched.
        plan.routes.extend(decisions.iter().map(|d| Cidr::from(d.0)));
    }

    if plan.routes.len() > MAX_ROUTES {
        return Err(Error::Config(format!(
            "split-tunnel rules expand to {} routes (limit {MAX_ROUTES}); use fewer or broader rules",
            plan.routes.len()
        )));
    }
    for m in &plan.warnings {
        tracing::warn!("{m}");
    }
    Ok(plan)
}

#[cfg(test)]
mod tests {
    use super::*;
    use entrotunnel_client::config::{ConnectionSettings, Profile};

    fn net(s: &str) -> IpNet {
        s.parse().unwrap()
    }
    fn covers(routes: &[Cidr], ip: &str) -> bool {
        let ip: IpAddr = ip.parse().unwrap();
        routes.iter().any(|c| IpNet::new(c.ip, c.prefix).unwrap().contains(&ip))
    }
    fn welcome(v6: bool) -> Welcome {
        serde_json::from_value(serde_json::json!({
            "session_id": "00000000-0000-0000-0000-000000000000",
            "assigned_ip": "10.66.0.9", "prefix_len": 24, "gateway": "10.66.0.1",
            "mtu": 1380, "dns": ["8.8.8.8", "1.1.1.1"],
            "assigned_ip6": v6.then_some("fd66::9"), "prefix6": if v6 { 64 } else { 0 },
            "gateway6": v6.then_some("fd66::1"),
            "dns6": if v6 { vec!["2606:4700:4700::1111"] } else { vec![] },
        }))
        .unwrap()
    }
    fn cfg(mode: SessionMode, split: SplitMode, rules: &[(&str, &str)]) -> ClientConfig {
        let s = ConnectionSettings {
            mode,
            split_mode: split,
            routes: rules
                .iter()
                .map(|(t, v)| RouteRule { target: t.to_string(), via: v.to_string(), gateway: None })
                .collect(),
            ..Default::default()
        };
        ClientConfig::compose(&Profile { name: "t".into(), selected_server: None, servers: vec![] }, &s)
    }

    #[test]
    fn complement_is_exact_and_minimal() {
        let r = tunnelled(v4_root(), true, &[(net("10.0.0.0/8"), false)]);
        assert_eq!(r.len(), 8);
        assert!(!r.iter().any(|n| n.contains(&"10.1.2.3".parse::<IpAddr>().unwrap())));
        for ip in ["9.255.255.255", "11.0.0.0", "0.0.0.1", "255.255.255.255"] {
            assert!(r.iter().any(|n| n.contains(&ip.parse::<IpAddr>().unwrap())), "{ip}");
        }
        // Redundant rules collapse back to a single default route.
        assert_eq!(tunnelled(v4_root(), true, &[(net("1.2.3.4/32"), true)]), vec![v4_root()]);
        assert_eq!(tunnelled(v4_root(), true, &[]), vec![v4_root()]);
        assert!(tunnelled(v4_root(), false, &[]).is_empty());
        assert!(tunnelled(v4_root(), true, &[(v4_root(), false)]).is_empty());
    }

    #[test]
    fn loopback_pieces_are_never_emitted() {
        for rule in ["126.0.0.0/8", "::2/128"] {
            let root = if rule.contains(':') { v6_root() } else { v4_root() };
            let r = tunnelled(root, true, &[(net(rule), false)]);
            assert!(!r.is_empty() && r.iter().all(|n| !n.network().is_loopback()), "{r:?}");
        }
    }

    #[test]
    fn most_specific_wins_then_first() {
        let r = tunnelled(
            v4_root(),
            false,
            &[(net("10.0.0.0/8"), true), (net("10.1.0.0/16"), false), (net("10.1.2.0/24"), true), (net("10.1.2.0/24"), false)],
        );
        let has = |ip: &str| r.iter().any(|n| n.contains(&ip.parse::<IpAddr>().unwrap()));
        assert!(has("10.2.0.1") && has("10.1.2.9"));
        assert!(!has("10.1.3.1") && !has("8.8.8.8"));
    }

    #[tokio::test]
    async fn global_v4_only_server_blocks_ipv6() {
        let p = plan(&cfg(SessionMode::GlobalProxy, SplitMode::Blacklist, &[]), &welcome(false)).await.unwrap();
        assert_eq!(p.ipv6, Ipv6Policy::Block);
        // The kill-switch only works if NOTHING IPv6 is configured.
        assert!(p.routes.iter().all(|c| c.ip.is_ipv4()));
        assert!(p.addresses.iter().all(|c| c.ip.is_ipv4()));
        assert!(p.dns.iter().all(|d| d.is_ipv4()));
        assert_eq!(p.routes, vec![Cidr::from(v4_root())]);
    }

    #[tokio::test]
    async fn global_v4_only_server_v6_direct_rule_does_not_unblock_ipv6() {
        let c = cfg(SessionMode::GlobalProxy, SplitMode::Blacklist, &[("2001:db8::/32", "direct")]);
        let p = plan(&c, &welcome(false)).await.unwrap();
        assert_eq!(p.ipv6, Ipv6Policy::Block);
        assert!(p.routes.iter().all(|c| c.ip.is_ipv4()));
    }

    #[tokio::test]
    async fn global_killswitch_off_allows_ipv6_with_a_warning() {
        let mut c = cfg(SessionMode::GlobalProxy, SplitMode::Blacklist, &[]);
        c.ipv6_killswitch = false;
        let p = plan(&c, &welcome(false)).await.unwrap();
        assert_eq!(p.ipv6, Ipv6Policy::Allow);
        assert!(p.routes.iter().all(|c| c.ip.is_ipv4()));
        assert_eq!(p.warnings.len(), 1);
    }

    #[tokio::test]
    async fn global_dual_stack_captures_both_families() {
        let p = plan(&cfg(SessionMode::GlobalProxy, SplitMode::Blacklist, &[]), &welcome(true)).await.unwrap();
        assert_eq!(p.ipv6, Ipv6Policy::Tunnel);
        assert_eq!(p.routes, vec![Cidr::from(v4_root()), Cidr::from(v6_root())]);
        assert_eq!(p.addresses.len(), 2);
        assert_eq!(p.dns.len(), 3);
    }

    #[tokio::test]
    async fn direct_rules_keep_subnet_and_dns_in_the_tunnel() {
        let c = cfg(
            SessionMode::GlobalProxy,
            SplitMode::Blacklist,
            &[("10.0.0.0/8", "direct"), ("8.8.8.0/24", "direct"), ("8.8.8.8", "direct")],
        );
        let p = plan(&c, &welcome(false)).await.unwrap();
        assert!(!covers(&p.routes, "10.1.1.1") && !covers(&p.routes, "8.8.8.4"));
        assert!(covers(&p.routes, "10.66.0.1"), "gateway/peers stay tunnelled");
        assert!(covers(&p.routes, "8.8.8.8"), "DNS must not leak");
        assert!(covers(&p.routes, "93.184.216.34"));
    }

    #[tokio::test]
    async fn whitelist_only_tunnels_listed_targets_in_both_families() {
        let c = cfg(
            SessionMode::GlobalProxy,
            SplitMode::Whitelist,
            &[("93.184.216.0/24", "tunnel"), ("2001:db8::/32", "tunnel")],
        );
        let p = plan(&c, &welcome(false)).await.unwrap();
        assert!(covers(&p.routes, "93.184.216.34") && covers(&p.routes, "10.66.0.1"));
        assert!(covers(&p.routes, "2001:db8::1"), "listed IPv6 must not leak natively");
        assert!(!covers(&p.routes, "8.8.8.8") && !covers(&p.routes, "2606:4700::1"));
        assert!(p.dns.is_empty());
        assert_eq!(p.ipv6, Ipv6Policy::Allow);
    }

    #[tokio::test]
    async fn vpn_and_joined_proxy_route_only_the_lan() {
        let mut joined = cfg(SessionMode::HttpProxy, SplitMode::Blacklist, &[]);
        joined.join_vpn = true;
        for c in [cfg(SessionMode::Vpn, SplitMode::Blacklist, &[("1.2.3.4", "tunnel")]), joined] {
            let p = plan(&c, &welcome(false)).await.unwrap();
            assert!(p.needs_tun && p.dns.is_empty());
            assert_eq!(p.routes, vec![Cidr::from(net("10.66.0.0/24"))]);
            assert_eq!(p.ipv6, Ipv6Policy::Allow);
        }
        let p = plan(&cfg(SessionMode::HttpProxy, SplitMode::Blacklist, &[]), &welcome(true)).await.unwrap();
        assert!(!p.needs_tun && p.routes.is_empty());
    }

    #[tokio::test]
    async fn bad_rules_are_reported_not_fatal() {
        let c = cfg(
            SessionMode::GlobalProxy,
            SplitMode::Blacklist,
            &[("127.0.0.1", "direct"), ("1.1.1.0/24", "wlan0"), ("no-such-host.invalid", "direct")],
        );
        let p = plan(&c, &welcome(false)).await.unwrap();
        assert_eq!((p.warnings.len(), p.unresolved), (3, 1), "{:?}", p.warnings);
        assert!(!covers(&p.routes, "1.1.1.2"));
        assert!(covers(&p.routes, "1.1.1.1"), "a DNS server inside a direct range stays tunnelled");
    }
}
