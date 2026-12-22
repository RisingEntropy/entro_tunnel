//! Establishing one tunnel connection (single server or proxy chain).

use entrotunnel_client::chain;
use entrotunnel_client::config::{ClientConfig, ServerEntry};
use entrotunnel_core::config::{parse_psk, SessionMode, TransportKind};
use entrotunnel_core::protocol::{self, Frame, FrameReader, FrameWriter, Hello, Welcome};
use entrotunnel_core::transport::{self, ClientSecurity, Endpoint};
use entrotunnel_core::{Error, Result, PROTOCOL_VERSION};
use std::net::{IpAddr, Ipv4Addr};
use std::sync::Mutex;
use std::time::Duration;
use tokio_util::sync::{CancellationToken, DropGuard};

/// How many of a host's addresses to try before giving up on this attempt.
const MAX_ADDRESSES: usize = 4;

/// An established, handshaken tunnel.
pub struct Link {
    pub writer: FrameWriter,
    pub reader: FrameReader,
    pub welcome: Welcome,
    /// Stops the relay tasks of a proxy chain when the link is dropped.
    pub relays: DropGuard,
}

/// Decide which servers to go through. A configured chain is used as given: it
/// never silently falls back to a direct connection, because that would expose
/// traffic the user meant to relay.
pub fn hops_of(cfg: &ClientConfig) -> Result<Vec<ServerEntry>> {
    if cfg.chain.len() < 2 {
        return Ok(vec![cfg.active_server()?]);
    }
    let mut hops = chain::resolve_hops(&cfg.chain, &cfg.servers);
    if hops.len() != cfg.chain.len() {
        return Err(Error::Config(
            "the proxy chain names a server that is not in this profile".into(),
        ));
    }
    // Pure VPN over a chain means "join the first hop's LAN" (as on desktop).
    if matches!(cfg.mode, SessionMode::Vpn) {
        hops.truncate(1);
        return Ok(hops);
    }
    if hops[1..].iter().any(|h| matches!(h.transport, TransportKind::Quic)) {
        return Err(Error::Config("QUIC can only be the first hop of a proxy chain".into()));
    }
    // Android has ONE VPN interface, so the LAN of hop 1 and the egress of the
    // last hop cannot be separate interfaces as they are on desktop.
    if cfg.join_vpn {
        return Err(Error::Config(
            "joining the VPN LAN cannot be combined with a proxy chain on Android".into(),
        ));
    }
    Ok(hops)
}

/// Resolve the first hop to the addresses worth dialing.
async fn candidates(hop: &ServerEntry) -> Result<Vec<IpAddr>> {
    let addrs = tokio::net::lookup_host((hop.host.as_str(), hop.port))
        .await
        .map_err(|e| Error::Transport(format!("cannot resolve {}: {e}", hop.host)))?;
    let mut ips: Vec<IpAddr> = Vec::new();
    for a in addrs {
        if !ips.contains(&a.ip()) {
            ips.push(a.ip());
        }
    }
    if ips.is_empty() {
        return Err(Error::Transport(format!("{} has no usable address", hop.host)));
    }
    Ok(ips)
}

/// Connect and handshake. `timeout` bounds the last address tried; earlier ones
/// get a third of it, so that one dead address (often IPv6) costs little.
/// `good` remembers the address that worked, to be tried first next time.
pub async fn dial(
    cfg: &ClientConfig,
    hops: &[ServerEntry],
    requested_ip: Option<Ipv4Addr>,
    timeout: Duration,
    good: &Mutex<Option<IpAddr>>,
    cancel: &CancellationToken,
) -> Result<Link> {
    let mut ips = tokio::time::timeout(timeout, candidates(&hops[0]))
        .await
        .map_err(|_| Error::Transport(format!("DNS lookup for {} timed out", hops[0].host)))??;
    let known = *crate::lock(good);
    ips.sort_by_key(|ip| Some(*ip) != known); // stable: keeps the resolver's order otherwise
    ips.truncate(MAX_ADDRESSES);
    let mut last = Error::Closed;
    for (i, ip) in ips.iter().enumerate() {
        let timeout = if i + 1 < ips.len() { timeout / 3 } else { timeout };
        let mut hops = hops.to_vec();
        // Keep the original name for TLS SNI / the WebSocket Host header.
        hops[0].server_name = Some(hops[0].sni());
        hops[0].host = ip.to_string();
        let relays = cancel.child_token();
        let guard = relays.clone().drop_guard();
        let attempt = async {
            if hops.len() == 1 {
                direct(cfg, &hops[0], requested_ip).await
            } else {
                let t = chain::connect_chain(&hops, cfg.mode, requested_ip, cfg.client_name.clone(), &relays)
                    .await
                    .map_err(chain_error)?;
                Ok((t.writer, t.reader, t.welcome))
            }
        };
        match tokio::time::timeout(timeout, attempt).await {
            Ok(Ok((writer, reader, welcome))) => {
                *crate::lock(good) = Some(*ip);
                return Ok(Link { writer, reader, welcome, relays: guard });
            }
            // The server answered and said no; another address won't differ.
            Ok(Err(e @ Error::Auth(_))) => return Err(e),
            Ok(Err(e)) => last = e,
            Err(_) => last = Error::Transport(format!("connecting to {ip} timed out")),
        }
    }
    Err(last)
}

/// Behind the first hop, a server that cannot be reached only shows as the
/// connection closing, e.g. "early eof". Say what that means. (The log has the
/// relaying server's own reason.)
fn chain_error(e: Error) -> Error {
    match e {
        Error::Auth(_) | Error::Config(_) => e,
        e => Error::Transport(format!(
            "proxy chain: a server closed the connection or could not reach the next one ({e})"
        )),
    }
}

/// Like the desktop engine's single-server path. (`connect_chain` with one hop
/// would do, except that it never asks to join the VPN LAN.)
async fn direct(
    cfg: &ClientConfig,
    srv: &ServerEntry,
    requested_ip: Option<Ipv4Addr>,
) -> Result<(FrameWriter, FrameReader, Welcome)> {
    let endpoint = Endpoint {
        host: srv.host.clone(),
        port: srv.port,
        kind: srv.transport,
        ws_path: "/et".to_string(),
        server_name: srv.sni(),
    };
    let security = ClientSecurity {
        noise_psk: parse_psk(&srv.noise_psk)?,
        tls_skip_verify: srv.tls_skip_verify,
        tls_pinned_cert_pem: None,
    };
    let (sink, stream) = transport::connect(&endpoint, &security).await?;
    let (mut writer, mut reader) = protocol::frames(sink, stream);
    writer
        .send(&Frame::Hello(Hello {
            version: PROTOCOL_VERSION,
            token: srv.token.clone(),
            mode: cfg.mode.wire(),
            requested_ip,
            client_name: cfg.client_name.clone(),
            join_vpn: cfg.join_vpn,
        }))
        .await?;
    match reader.recv().await? {
        Frame::Welcome(w) => Ok((writer, reader, w)),
        Frame::Reject { reason } => Err(Error::Auth(reason)),
        other => Err(Error::Protocol(format!("expected Welcome, got {other:?}"))),
    }
}
