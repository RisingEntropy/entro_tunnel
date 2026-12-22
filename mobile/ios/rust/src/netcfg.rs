//! What the OS must be told about the tunnel: addresses, routes and DNS.

use crate::dial::Plan;
use crate::resolve::{resolve, Purpose};
use entrotunnel_client::config::{RouteRule, SplitMode};
use entrotunnel_core::config::SessionMode;
use entrotunnel_core::protocol::Welcome;
use entrotunnel_core::DEFAULT_MTU;
use ipnet::{IpNet, Ipv4Net, Ipv6Net};
use serde::Serialize;
use std::collections::HashSet;
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr};
use std::time::Duration;
use tracing::warn;

const FALLBACK_DNS: [IpAddr; 2] = [IpAddr::V4(Ipv4Addr::new(1, 1, 1, 1)), IpAddr::V4(Ipv4Addr::new(8, 8, 8, 8))];
/// The interface's own address while IPv6 is captured only to be rejected.
const BLOCKED_V6: Route6 = Route6 { address: Ipv6Addr::new(0xfd65, 0x7475, 0x6e, 0, 0, 0, 0, 2), prefix_len: 64 };

#[derive(Clone, Debug, PartialEq, Eq, Serialize)]
pub struct Route4 {
    pub address: Ipv4Addr,
    pub prefix_len: u8,
    pub netmask: Ipv4Addr,
}

impl From<Ipv4Net> for Route4 {
    fn from(n: Ipv4Net) -> Self {
        Route4 { address: n.addr(), prefix_len: n.prefix_len(), netmask: n.netmask() }
    }
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize)]
pub struct Route6 {
    pub address: Ipv6Addr,
    pub prefix_len: u8,
}

impl From<Ipv6Net> for Route6 {
    fn from(n: Ipv6Net) -> Self {
        Route6 { address: n.addr(), prefix_len: n.prefix_len() }
    }
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize)]
pub struct NetworkConfig {
    pub mode: SessionMode,
    pub remote_address: IpAddr,
    pub ipv4: Route4,
    pub ipv6: Option<Route6>,
    pub ipv6_blocked: bool,
    pub mtu: u16,
    pub dns: Vec<IpAddr>,
    pub included4: Vec<Route4>,
    pub excluded4: Vec<Route4>,
    pub included6: Vec<Route6>,
    pub excluded6: Vec<Route6>,
}

impl NetworkConfig {
    /// Whether the OS would have to be reconfigured. The server's address does
    /// not matter: the extension's own sockets never enter the tunnel.
    pub fn same_network(&self, other: &Self) -> bool {
        *self == NetworkConfig { remote_address: self.remote_address, ..other.clone() }
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Via {
    Direct,
    Tunnel,
}

/// The split-tunnel rules with domains resolved. A domain is resolved once, so
/// that the routes stay the same across reconnects.
#[derive(Clone, Debug, Default)]
pub struct Rules {
    /// Every usable rule in the user's order; `None` until its domain resolves.
    list: Vec<(String, Via, Option<Vec<IpNet>>)>,
    server: Option<IpNet>,
}

impl Rules {
    /// Rules that cannot be used are skipped with a warning.
    pub fn new(rules: &[RouteRule]) -> Self {
        let mut list = Vec::new();
        for rule in rules {
            let via = match rule.via.trim() {
                "direct" => Via::Direct,
                "tunnel" => Via::Tunnel,
                nic => {
                    warn!("rule {}: skipped, iOS cannot route via interface {nic:?}", rule.target);
                    continue;
                }
            };
            let target = rule.target.trim().to_string();
            match parse_network(&target) {
                Ok(net) => list.push((target, via, net.map(|n| vec![n]))),
                Err(e) => warn!("rule {target}: skipped, {e}"),
            }
        }
        Rules { list, server: None }
    }

    /// Look up the domains that are still unresolved. Returns whether any of them
    /// is known now.
    pub async fn resolve(&mut self, limit: Duration) -> bool {
        let mut tasks = Vec::new();
        for (i, (target, ..)) in self.list.iter().enumerate().filter(|(_, rule)| rule.2.is_none()) {
            let target = target.clone();
            tasks.push((i, tokio::spawn(async move { resolve(&target, Purpose::Route, limit).await })));
        }
        let mut progress = false;
        for (i, task) in tasks {
            let (target, _, nets) = &mut self.list[i];
            match task.await.unwrap_or_else(|e| Err(e.to_string())) {
                Ok(found) => {
                    *nets = Some(found.into_iter().map(IpNet::from).collect());
                    progress = true;
                }
                Err(e) => warn!("rule {target}: no effect yet, {e}"),
            }
        }
        progress
    }

    /// The domains that could not be resolved so far.
    pub fn unresolved(&self) -> Vec<String> {
        self.list.iter().filter(|rule| rule.2.is_none()).map(|rule| rule.0.clone()).collect()
    }

    /// The first rule for a network wins.
    fn routes(&self) -> Vec<(IpNet, Via)> {
        let mut seen = HashSet::new();
        let all = self.list.iter().flat_map(|(_, via, nets)| nets.iter().flatten().map(|net| (*net, *via)));
        all.filter(|(net, _)| seen.insert(*net)).collect()
    }

    /// Never route `server`, where the first connection went, into the tunnel.
    /// Fixed from then on, so that the routes do not change with the address.
    pub fn pin_server(&mut self, server: IpAddr) {
        self.server = Some(server.into());
    }
}

/// `Ok(None)` if `target` is a domain.
fn parse_network(target: &str) -> Result<Option<IpNet>, String> {
    if let Ok(net) = target.parse::<IpNet>() {
        return Ok(Some(net.trunc()));
    }
    if let Ok(ip) = target.parse::<IpAddr>() {
        return Ok(Some(ip.into()));
    }
    // The resolver would take "10.1" for 10.0.0.1.
    let numeric = target.chars().all(|c| c.is_ascii_digit() || c == '.');
    if numeric || target.contains(['/', ':']) || target.contains(char::is_whitespace) {
        return Err("not a domain, IP address or CIDR".into());
    }
    Ok(None)
}

/// Collects routes: the first one for a network wins.
#[derive(Default)]
struct Routes {
    seen: HashSet<IpNet>,
    included: Vec<IpNet>,
    excluded: Vec<IpNet>,
}

impl Routes {
    fn include(&mut self, net: impl Into<IpNet>) {
        let net = net.into();
        if self.seen.insert(net) {
            self.included.push(net);
        }
    }

    /// Whether the most specific route for `ip` leads past the tunnel.
    fn excludes(&self, ip: IpAddr) -> bool {
        let best = |list: &[IpNet]| list.iter().filter(|n| n.contains(&ip)).map(IpNet::prefix_len).max();
        best(&self.excluded) > best(&self.included)
    }
}

/// The network settings for a session, and warnings about rules that conflict
/// with it.
pub fn build(plan: &Plan, rules: &Rules, welcome: &Welcome, remote: IpAddr) -> (NetworkConfig, Vec<String>) {
    let mut warnings = Vec::new();
    let mut routes = Routes::default();
    let listed = rules.routes();
    let global = plan.mode == SessionMode::GlobalProxy;
    let capture_all = global && plan.split_mode == SplitMode::Blacklist;

    let net4 = Ipv4Net::new(welcome.assigned_ip, welcome.prefix_len).unwrap_or_else(|_| welcome.assigned_ip.into());
    // A missing prefix (0) must not turn the peer LAN into "everything".
    let net6 = welcome.assigned_ip6.map(|ip| {
        let prefix = if (1..=128).contains(&welcome.prefix6) { welcome.prefix6 } else { 128 };
        Ipv6Net::new(ip, prefix).unwrap_or_else(|_| ip.into())
    });
    let listed6 = listed.iter().any(|r| matches!(r, (IpNet::V6(_), Via::Tunnel)));
    let blocked = net6.is_none() && plan.ipv6_killswitch && global && (capture_all || listed6);

    // These come first: no rule can take them away.
    if capture_all {
        routes.include(Ipv4Net::default());
    }
    routes.include(net4.trunc());
    if capture_all && (net6.is_some() || blocked) {
        routes.include(Ipv6Net::default());
    }
    if let Some(net) = net6 {
        routes.include(net.trunc());
    }

    if global {
        for (net, via) in listed {
            if matches!(net, IpNet::V6(_)) && net6.is_none() && !blocked {
                continue; // IPv6 stays outside of the tunnel altogether
            }
            match via {
                Via::Tunnel if rules.server == Some(net) => {
                    warnings.push(format!("rule {net}: skipped, this is the server itself"));
                }
                Via::Tunnel => routes.include(net),
                Via::Direct if routes.seen.insert(net) => routes.excluded.push(net),
                Via::Direct => warnings.push(format!("rule {net} direct: skipped, the tunnel needs this network")),
            }
        }
    } else if !plan.routes.is_empty() {
        warnings.push("routing rules have no effect in VPN mode".into());
    }

    let mut dns = Vec::new();
    if capture_all {
        dns.extend(welcome.dns.iter().copied().map(IpAddr::V4));
        if net6.is_some() {
            dns.extend(welcome.dns6.iter().copied().map(IpAddr::V6));
        }
        if dns.is_empty() {
            warnings.push("the server provides no DNS; using 1.1.1.1 and 8.8.8.8 through the tunnel".into());
            dns.extend(FALLBACK_DNS);
        }
        for ip in dns.iter().filter(|ip| routes.excludes(**ip)) {
            warnings.push(format!("DNS server {ip} is reached directly because of a rule; queries bypass the tunnel"));
        }
        if net6.is_none() && !blocked {
            warnings.push("the server has no IPv6 and the kill switch is off; IPv6 traffic bypasses the tunnel".into());
        }
    }

    let (included4, included6) = split(&routes.included);
    let (excluded4, excluded6) = split(&routes.excluded);
    let config = NetworkConfig {
        mode: plan.mode,
        remote_address: remote,
        ipv4: net4.into(),
        ipv6: net6.map(Route6::from).or(blocked.then_some(BLOCKED_V6)),
        ipv6_blocked: blocked,
        mtu: if (576..=9000).contains(&welcome.mtu) { welcome.mtu } else { DEFAULT_MTU },
        dns,
        included4,
        excluded4,
        included6,
        excluded6,
    };
    (config, warnings)
}

fn split(nets: &[IpNet]) -> (Vec<Route4>, Vec<Route6>) {
    let (mut v4, mut v6) = (Vec::new(), Vec::new());
    for net in nets {
        match net {
            IpNet::V4(n) => v4.push((*n).into()),
            IpNet::V6(n) => v6.push((*n).into()),
        }
    }
    (v4, v6)
}

#[cfg(test)]
mod tests {
    use super::*;
    use entrotunnel_client::config::{ConnectionSettings, Profile};
    use serde_json::json;

    fn plan(settings: serde_json::Value) -> Plan {
        let profile: Profile = serde_json::from_value(json!({
            "name": "p",
            "servers": [{"name": "a", "host": "203.0.113.1", "port": 1, "transport": "ws", "token": "t", "noise_psk": ""}]
        }))
        .unwrap();
        let settings: ConnectionSettings = serde_json::from_value(settings).unwrap();
        Plan::new(&profile, &settings).unwrap()
    }

    fn welcome(v6: bool) -> Welcome {
        serde_json::from_value(json!({
            "session_id": "00000000-0000-0000-0000-000000000000",
            "assigned_ip": "10.66.0.2", "prefix_len": 24, "gateway": "10.66.0.1", "mtu": 1380,
            "dns": ["9.9.9.9"],
            "assigned_ip6": v6.then_some("fd66::a42:2"), "prefix6": 64, "dns6": ["2620:fe::fe"]
        }))
        .unwrap()
    }

    fn cidrs4(list: &[Route4]) -> Vec<String> {
        list.iter().map(|r| format!("{}/{}", r.address, r.prefix_len)).collect()
    }

    fn cidrs6(list: &[Route6]) -> Vec<String> {
        list.iter().map(|r| format!("{}/{}", r.address, r.prefix_len)).collect()
    }

    /// (included4, excluded4, included6, excluded6, whole config, warnings)
    #[allow(clippy::type_complexity)]
    fn run(
        settings: serde_json::Value,
        welcome: &Welcome,
    ) -> (Vec<String>, Vec<String>, Vec<String>, Vec<String>, NetworkConfig, Vec<String>) {
        let plan = plan(settings);
        let runtime = tokio::runtime::Builder::new_current_thread().enable_all().build().unwrap();
        let mut rules = Rules::new(&plan.routes);
        runtime.block_on(rules.resolve(Duration::from_secs(5)));
        let server = "203.0.113.1".parse().unwrap();
        rules.pin_server(server);
        let (c, w) = build(&plan, &rules, welcome, server);
        (cidrs4(&c.included4), cidrs4(&c.excluded4), cidrs6(&c.included6), cidrs6(&c.excluded6), c, w)
    }

    #[test]
    fn targets_are_parsed() {
        let net = |s: &str| parse_network(s).unwrap().map(|n| n.to_string());
        assert_eq!(net("10.1.2.3/8").as_deref(), Some("10.0.0.0/8"));
        assert_eq!(net("10.1.2.3").as_deref(), Some("10.1.2.3/32"));
        assert_eq!(net("2001:db8::5/32").as_deref(), Some("2001:db8::/32"));
        assert_eq!(net("2001:db8::5").as_deref(), Some("2001:db8::5/128"));
        assert_eq!(net("example.com"), None);
        for bad in ["", "10.1", "10.0.0.0/33", "1.2.3.4.5", "2001:db8::/129", "a b", "example.com/8", "999.1.1.1"] {
            assert!(parse_network(bad).is_err(), "{bad:?}");
        }
    }

    #[tokio::test]
    async fn unresolved_domains_stay_pending() {
        let rules: Vec<RouteRule> = serde_json::from_value(json!([
            {"target": "does-not-exist.invalid", "via": "tunnel"},
            {"target": "localhost", "via": "tunnel"},
            {"target": "127.0.0.1", "via": "direct"},
        ]))
        .unwrap();
        let mut rules = Rules::new(&rules);
        assert_eq!(rules.unresolved(), ["does-not-exist.invalid", "localhost"]);
        let net: IpNet = "127.0.0.1/32".parse().unwrap();
        assert_eq!(rules.routes(), [(net, Via::Direct)]);
        assert!(rules.resolve(Duration::from_secs(5)).await);
        assert_eq!(rules.unresolved(), ["does-not-exist.invalid"]);
        assert!(rules.routes().contains(&(net, Via::Tunnel)), "the order of the rules counts, not that of the answers");
        assert!(!rules.resolve(Duration::from_secs(5)).await);
    }

    #[test]
    fn rules_in_blacklist_mode() {
        let (i4, e4, i6, e6, c, w) = run(
            json!({"mode": "global_proxy", "routes": [
                {"target": "10.0.0.0/8", "via": "direct"},
                {"target": "10.1.0.0/16", "via": "tunnel"},
                {"target": "10.1.2.3/16", "via": "direct"},
                {"target": "10.66.0.0/24", "via": "direct"},
                {"target": "0.0.0.0/0", "via": "direct"},
                {"target": "2001:db8::/32", "via": "direct"},
                {"target": "192.0.2.1", "via": "en0"},
                {"target": "10.0.0.0/99", "via": "direct"}
            ]}),
            &welcome(true),
        );
        assert_eq!(i4, ["0.0.0.0/0", "10.66.0.0/24", "10.1.0.0/16"]);
        assert_eq!(e4, ["10.0.0.0/8"]);
        assert_eq!(i6, ["::/0", "fd66::/64"]);
        assert_eq!(e6, ["2001:db8::/32"]);
        assert_eq!(c.dns, ["9.9.9.9", "2620:fe::fe"].map(|s| s.parse::<IpAddr>().unwrap()));
        assert_eq!(w.len(), 2, "{w:?}"); // the peer LAN and "everything" stay in the tunnel
    }

    #[test]
    fn domains_resolve_to_both_families() {
        let rules = json!([{"target": "localhost", "via": "tunnel"}]);
        let settings = json!({"mode": "global_proxy", "split_mode": "whitelist", "routes": rules});
        let (i4, _, i6, _, c, _) = run(settings.clone(), &welcome(true));
        assert_eq!(i4, ["10.66.0.0/24", "127.0.0.1/32"]);
        assert_eq!(i6, ["fd66::/64", "::1/128"]);
        assert!(!c.ipv6_blocked);
        assert!(c.dns.is_empty());

        let (i4, _, i6, _, c, _) = run(settings.clone(), &welcome(false));
        assert_eq!(i4, ["10.66.0.0/24", "127.0.0.1/32"]);
        assert_eq!(i6, ["::1/128"], "blocked rather than leaked");
        assert!(c.ipv6_blocked && c.ipv6 == Some(BLOCKED_V6));

        let mut open = settings;
        open["ipv6_killswitch"] = false.into();
        let (_, _, i6, _, c, _) = run(open, &welcome(false));
        assert!(i6.is_empty() && c.ipv6.is_none() && !c.ipv6_blocked);
    }

    #[test]
    fn whitelist_without_ipv6_targets_leaves_ipv6_alone() {
        let routes = json!([{"target": "192.0.2.0/24", "via": "tunnel"}]);
        let (_, _, i6, _, c, _) =
            run(json!({"mode": "global_proxy", "split_mode": "whitelist", "routes": routes}), &welcome(false));
        assert!(i6.is_empty() && c.ipv6.is_none() && !c.ipv6_blocked);
    }

    #[test]
    fn the_server_itself_is_never_included() {
        let routes = json!([
            {"target": "203.0.113.1", "via": "tunnel"},
            {"target": "203.0.113.0/24", "via": "tunnel"}
        ]);
        let (i4, _, _, _, _, w) =
            run(json!({"mode": "global_proxy", "split_mode": "whitelist", "routes": routes}), &welcome(false));
        assert_eq!(i4, ["10.66.0.0/24", "203.0.113.0/24"]);
        assert_eq!(w.len(), 1);
    }

    #[test]
    fn dns_fallback_and_bypass_are_reported() {
        let mut silent = welcome(false);
        silent.dns.clear();
        let (.., c, w) = run(json!({"mode": "global_proxy"}), &silent);
        assert_eq!(c.dns, FALLBACK_DNS);
        assert_eq!(w.len(), 1, "{w:?}");

        let routes = json!([{"target": "9.9.0.0/16", "via": "direct"}]);
        let (.., w) = run(json!({"mode": "global_proxy", "routes": routes}), &welcome(false));
        assert!(w.iter().any(|m| m.contains("9.9.9.9")), "{w:?}");
        let routes = json!([{"target": "9.9.0.0/16", "via": "direct"}, {"target": "9.9.9.0/24", "via": "tunnel"}]);
        let (.., w) = run(json!({"mode": "global_proxy", "routes": routes}), &welcome(false));
        assert!(w.is_empty(), "{w:?}");
    }

    #[test]
    fn odd_server_parameters_are_contained() {
        let mut odd = welcome(true);
        odd.prefix6 = 0;
        odd.mtu = 0;
        let (_, _, i6, _, c, _) = run(json!({"mode": "vpn"}), &odd);
        assert_eq!(i6, ["fd66::a42:2/128"]);
        assert_eq!(c.mtu, DEFAULT_MTU);
    }

    #[test]
    fn remote_address_does_not_matter_for_comparison() {
        let (.., a, _) = run(json!({"mode": "vpn"}), &welcome(false));
        let mut b = a.clone();
        b.remote_address = "203.0.113.2".parse().unwrap();
        assert!(a.same_network(&b));
        b.mtu -= 1;
        assert!(!a.same_network(&b));
    }
}
