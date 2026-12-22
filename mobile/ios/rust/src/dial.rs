//! Validates a profile + settings and dials the server (or chain) they select.

use crate::resolve::{resolve, Purpose};
use crate::timing::Timing;
use entrotunnel_client::chain;
use entrotunnel_client::config::{ConnectionSettings, Profile, RouteRule, ServerEntry, SplitMode};
use entrotunnel_core::config::{parse_psk, SessionMode, TransportKind};
use entrotunnel_core::protocol::{self, Frame, FrameReader, FrameWriter, Hello, Welcome};
use entrotunnel_core::transport::{self, ClientSecurity, Endpoint};
use entrotunnel_core::{Error, PROTOCOL_VERSION};
use std::net::{IpAddr, Ipv4Addr};
use std::time::Duration;
use tokio_util::sync::{CancellationToken, DropGuard};
use tracing::{info, warn};

const MAX_CANDIDATES: usize = 3;
/// 32 zero bytes. Core parses the PSK of every hop, also where it is not used.
const UNUSED_PSK: &str = "AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA=";

/// What to connect to, checked once when the tunnel is created.
#[derive(Clone)]
pub struct Plan {
    pub mode: SessionMode,
    /// At least one; more than one is a chain.
    pub hops: Vec<ServerEntry>,
    /// Member of the server's peer LAN, on the same connection.
    pub member: bool,
    pub requested_ip: Option<Ipv4Addr>,
    pub client_name: Option<String>,
    pub routes: Vec<RouteRule>,
    pub split_mode: SplitMode,
    pub ipv6_killswitch: bool,
}

impl Plan {
    pub fn new(profile: &Profile, settings: &ConnectionSettings) -> Result<Self, String> {
        if !matches!(settings.mode, SessionMode::GlobalProxy | SessionMode::Vpn) {
            return Err(format!(
                "mode {} is not available on iOS; use global_proxy or vpn",
                settings.mode
            ));
        }
        Self::for_mode(profile, settings, settings.mode)
    }

    /// The same route through the servers, without joining the peer LAN. Keeps
    /// global mode, which the server may refuse to this token.
    pub fn probe(profile: &Profile, settings: &ConnectionSettings) -> Result<Self, String> {
        let mut plan = Self::for_mode(profile, settings, settings.mode)?;
        if plan.mode != SessionMode::GlobalProxy {
            plan.mode = SessionMode::HttpProxy;
        }
        plan.member = false;
        plan.requested_ip = None;
        Ok(plan)
    }

    fn for_mode(profile: &Profile, settings: &ConnectionSettings, mode: SessionMode) -> Result<Self, String> {
        let mut hops = chain::resolve_hops(&settings.chain, &profile.servers);
        if hops.len() < 2 {
            hops = vec![profile.active_server().map_err(|e| describe(&e))?];
        } else if mode == SessionMode::Vpn {
            // The peer LAN is the one of the first hop; there is no egress to relay.
            hops.truncate(1);
        }
        let chained = hops.len() > 1;
        for (i, hop) in hops.iter_mut().enumerate() {
            check_server(hop)?;
            if i > 0 && hop.transport == TransportKind::Quic {
                return Err(format!("{}: a QUIC server can only be the first hop of a chain", hop.name));
            }
        }
        if chained && settings.join_vpn {
            warn!("join_vpn is ignored: with a chain it needs a second virtual interface, which iOS does not offer");
        }
        Ok(Plan {
            mode,
            hops,
            member: mode == SessionMode::Vpn || (settings.join_vpn && !chained),
            requested_ip: settings.requested_ip,
            client_name: settings.client_name.clone(),
            routes: settings.routes.clone(),
            split_mode: settings.split_mode,
            ipv6_killswitch: settings.ipv6_killswitch,
        })
    }
}

/// Reject what can never work, and normalize the entry for core.
fn check_server(s: &mut ServerEntry) -> Result<(), String> {
    s.host = s.host.trim().to_string();
    if s.host.is_empty() {
        return Err(format!("{}: the host is empty", s.name));
    }
    if s.port == 0 {
        return Err(format!("{}: the port is invalid", s.name));
    }
    if s.token.is_empty() {
        return Err(format!("{}: the token is empty", s.name));
    }
    normalize_psk(s)
}

fn normalize_psk(s: &mut ServerEntry) -> Result<(), String> {
    if parse_psk(&s.noise_psk).is_err() {
        if s.transport == TransportKind::Tcp {
            return Err(format!("{}: the PSK must be base64 of 32 bytes", s.name));
        }
        s.noise_psk = UNUSED_PSK.into();
    }
    Ok(())
}

/// Error text for the user.
pub fn describe(e: &Error) -> String {
    match e {
        Error::Auth(reason) => format!("the server rejected the connection: {reason}"),
        Error::Config(m) | Error::Transport(m) => m.clone(),
        Error::Io(io) if io.kind() == std::io::ErrorKind::UnexpectedEof => {
            "the server closed the connection during the handshake; check PSK, port and transport".into()
        }
        Error::Closed => "the server closed the connection".into(),
        other => other.to_string(),
    }
}

/// Which hop ended the connection is not known here; the log has the reason if a
/// hop gave one.
fn chain_error(e: Error) -> Error {
    let ended = match &e {
        Error::Io(io) => io.kind() == std::io::ErrorKind::UnexpectedEof,
        Error::Crypto(m) => m.ends_with("tls handshake eof"),
        Error::Closed => true,
        _ => false,
    };
    if !ended {
        return e;
    }
    Error::Transport("a server of the chain closed the connection or could not reach the next one; check every hop and the log".into())
}

/// Whether retrying is pointless until the user changes something.
pub fn is_permanent(e: &Error) -> bool {
    match e {
        Error::Auth(_) | Error::Config(_) => true,
        // Core has no variant for these; the text is that of rustls.
        Error::Crypto(m) | Error::Transport(m) => {
            m.contains("invalid peer certificate") || m.contains("invalid server name")
        }
        _ => false,
    }
}

/// An established session.
pub struct Link {
    pub writer: FrameWriter,
    pub reader: FrameReader,
    pub welcome: Welcome,
    pub remote: IpAddr,
    /// The close travels through background tasks (chain pumps, QUIC driver).
    lingers: bool,
    /// Ends the pumps of a chain with this link.
    _pumps: DropGuard,
}

impl Link {
    /// Close gracefully so that the server forgets the session before the next
    /// one registers: a late teardown would remove the new session's route.
    pub async fn close(mut self, limit: Duration) {
        // A failed or slow close only means that the server notices later.
        let _ = tokio::time::timeout(limit, async move {
            let _ = self.writer.close().await;
            if self.lingers {
                tokio::time::sleep(limit / 6).await;
                drop(self);
                tokio::time::sleep(limit / 6).await;
            }
        })
        .await;
    }
}

pub struct Dialer {
    plan: Plan,
    timing: Timing,
    /// The address that worked last.
    cached: Option<IpAddr>,
}

impl Dialer {
    pub fn new(plan: Plan, timing: Timing) -> Self {
        Dialer { plan, timing, cached: None }
    }

    /// Connect and complete the handshake, trying several addresses.
    pub async fn dial(&mut self, requested_ip: Option<Ipv4Addr>) -> Result<Link, Error> {
        let candidates = self.candidates().await?;
        let mut failure = Error::Closed;
        for (i, ip) in candidates.iter().enumerate() {
            let more = i + 1 < candidates.len();
            let base = if more { self.timing.dial_timeout_more } else { self.timing.dial_timeout };
            let limit = base + self.timing.dial_timeout_hop * (self.plan.hops.len() as u32 - 1);
            let result = tokio::time::timeout(limit, handshake(&self.plan, *ip, requested_ip))
                .await
                .unwrap_or_else(|_| Err(Error::Transport("the server did not respond in time".into())));
            match result {
                Ok(link) => {
                    self.cached = Some(*ip);
                    return Ok(link);
                }
                Err(e) if is_permanent(&e) => return Err(e),
                Err(e) => {
                    if more {
                        info!("{ip} failed ({}); trying the next address", describe(&e));
                    }
                    failure = e;
                }
            }
        }
        Err(failure)
    }

    async fn candidates(&self) -> Result<Vec<IpAddr>, Error> {
        let limit = if self.cached.is_some() { self.timing.re_resolve_timeout } else { self.timing.resolve_timeout };
        addresses(&self.plan.hops[0].host, self.cached, limit).await
    }
}

/// Addresses to try for `host`, best first.
async fn addresses(host: &str, cached: Option<IpAddr>, limit: Duration) -> Result<Vec<IpAddr>, Error> {
    match resolve(host, Purpose::Dial, limit).await {
        Ok(found) => Ok(select(&found, cached)),
        Err(e) => match cached.or_else(|| host.parse().ok()) {
            Some(ip) => {
                info!("resolving the server failed ({e}); using {ip}");
                Ok(vec![ip])
            }
            None => Err(Error::Transport(format!("cannot resolve {host}: {e}"))),
        },
    }
}

/// Alternate between the families, starting with the preferred one, so that a
/// broken IPv6 (or IPv4) cannot use up all attempts.
fn select(found: &[IpAddr], cached: Option<IpAddr>) -> Vec<IpAddr> {
    let preferred = found.first().is_some_and(IpAddr::is_ipv6);
    let mut same = found.iter().filter(|ip| ip.is_ipv6() == preferred);
    let mut other = found.iter().filter(|ip| ip.is_ipv6() != preferred);
    let mut list = Vec::new();
    loop {
        let pair = [same.next(), other.next()];
        if pair == [None, None] {
            break;
        }
        list.extend(pair.into_iter().flatten().copied());
    }
    list.truncate(MAX_CANDIDATES);
    if let Some(ip) = cached.filter(|ip| !list.contains(ip)) {
        list.truncate(MAX_CANDIDATES - 1);
        list.push(ip);
    }
    list
}

/// `hop` as it must be dialed at `ip`, keeping its name for TLS.
fn at_address(hop: &ServerEntry, ip: IpAddr) -> ServerEntry {
    ServerEntry { host: ip.to_string(), server_name: Some(hop.sni()), ..hop.clone() }
}

async fn handshake(plan: &Plan, ip: IpAddr, requested_ip: Option<Ipv4Addr>) -> Result<Link, Error> {
    // Cancelled when this future or the resulting link is dropped.
    let pumps = CancellationToken::new();
    let guard = pumps.clone().drop_guard();
    let first = at_address(&plan.hops[0], ip);
    let lingers = plan.hops.len() > 1 || first.transport == TransportKind::Quic;

    let (writer, reader, welcome) = if plan.hops.len() > 1 {
        let mut hops = plan.hops.clone();
        hops[0] = first;
        let c = chain::connect_chain(&hops, plan.mode, requested_ip, plan.client_name.clone(), &pumps).await.map_err(chain_error)?;
        (c.writer, c.reader, c.welcome)
    } else {
        let endpoint = Endpoint {
            host: first.host.clone(),
            port: first.port,
            kind: first.transport,
            ws_path: "/et".into(),
            server_name: first.sni(),
        };
        let security = ClientSecurity {
            noise_psk: parse_psk(&first.noise_psk)?,
            tls_skip_verify: first.tls_skip_verify,
            tls_pinned_cert_pem: None,
        };
        let (sink, stream) = transport::connect(&endpoint, &security).await?;
        let (mut writer, mut reader) = protocol::frames(sink, stream);
        writer
            .send(&Frame::Hello(Hello {
                version: PROTOCOL_VERSION,
                token: first.token,
                mode: plan.mode,
                requested_ip,
                client_name: plan.client_name.clone(),
                join_vpn: plan.member,
            }))
            .await?;
        let welcome = match reader.recv().await? {
            Frame::Welcome(w) => w,
            Frame::Reject { reason } => return Err(Error::Auth(reason)),
            _ => return Err(Error::Protocol("unexpected answer to the handshake".into())),
        };
        (writer, reader, welcome)
    };
    if !(1..=32).contains(&welcome.prefix_len) || welcome.assigned_ip.is_unspecified() {
        return Err(Error::Protocol("the server assigned an invalid address".into()));
    }
    Ok(Link { writer, reader, welcome, remote: ip, lingers, _pumps: guard })
}

/// Round-trip time to one server, without starting a session.
pub async fn ping(mut server: ServerEntry, limit: Duration) -> Result<Duration, String> {
    normalize_psk(&mut server)?;
    let measure = async {
        let list = addresses(server.host.trim(), None, limit).await?;
        let mut failure = Error::Closed;
        let share = limit / list.len() as u32;
        for ip in &list {
            match entrotunnel_client::latency::measure_latency(&at_address(&server, *ip), share).await {
                Ok(rtt) => return Ok(rtt),
                Err(e) => failure = e,
            }
        }
        Err(failure)
    };
    tokio::time::timeout(limit, measure)
        .await
        .map_err(|_| "timed out".to_string())?
        .map_err(|e| describe(&e))
}

#[cfg(test)]
mod tests {
    use super::*;

    fn ip(s: &str) -> IpAddr {
        s.parse().unwrap()
    }

    #[test]
    fn candidates_alternate_families_and_keep_the_cached_address() {
        let found = ["2001:db8::1", "2001:db8::2", "2001:db8::3", "203.0.113.1"].map(ip);
        assert_eq!(select(&found, None), ["2001:db8::1", "203.0.113.1", "2001:db8::2"].map(ip));
        assert_eq!(select(&found, Some(found[1])).len(), 3);
        let cached = ip("203.0.113.9");
        assert_eq!(select(&found, Some(cached)), ["2001:db8::1", "203.0.113.1", "203.0.113.9"].map(ip));
        assert_eq!(select(&found[3..], Some(cached)), ["203.0.113.1", "203.0.113.9"].map(ip));
    }

    #[test]
    fn dialing_an_address_keeps_the_server_name() {
        let hop: ServerEntry = serde_json::from_value(serde_json::json!({
            "name": "a", "host": "vpn.example.com", "port": 443, "token": "t", "noise_psk": ""
        }))
        .unwrap();
        let dialed = at_address(&hop, ip("203.0.113.1"));
        assert_eq!((dialed.host.as_str(), dialed.sni().as_str()), ("203.0.113.1", "vpn.example.com"));
        let named = ServerEntry { server_name: Some("front.example.com".into()), ..hop };
        assert_eq!(at_address(&named, ip("203.0.113.1")).sni(), "front.example.com");
    }
}
