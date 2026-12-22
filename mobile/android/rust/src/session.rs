//! One user-visible session: connect once, then keep the tunnel alive until the
//! user stops it.
//!
//! ```text
//!  VpnService fd ─ tun_reader ─┐                        ┌─ TUN (packets)
//!                              ├─ queue ─ link ─ deliver┤
//!  local HTTP proxy ───────────┘  (re-dialed)           └─ HTTP proxy (streams)
//! ```
//!
//! Everything on the left and right outlives a lost connection; only `link` is
//! replaced. While it is down the TUN stays up, so traffic waits instead of
//! leaking onto the normal network. That holds even if the server refuses us:
//! the session keeps retrying, and says why, until the user stops it.

use crate::clock::{self, SleepDetector};
use crate::dial::{self, Link};
use crate::http::HttpProxy;
use crate::netplan::{self, NetPlan};
use crate::tun::{echo_request, icmp6_unreachable, echo_reply, is_ipv6, Tun};
use entrotunnel_client::config::{ClientConfig, ServerEntry};
use entrotunnel_core::config::SessionMode;
use entrotunnel_core::protocol::{Frame, PeerInfo, Welcome};
use entrotunnel_core::{Error, Result, KEEPALIVE_SECS};
use serde::Serialize;
use std::collections::VecDeque;
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr};
use std::sync::atomic::{AtomicBool, AtomicU64, Ordering};
use std::sync::{Arc, Mutex};
use std::time::Duration;
use tokio::sync::{mpsc, watch, Notify};
use tokio::time::Instant;
use tokio_util::sync::CancellationToken;
use tracing::{debug, info, warn};

/// Frames waiting to be sent; held across a reconnect. Beyond this, readers stop
/// (the kernel then drops packets, which TCP handles).
const OUT_QUEUE: usize = 512;
/// How long the TUN may be unreadable while the app replaces it.
const TUN_SWAP_GRACE: Duration = Duration::from_secs(5);
/// While payload is flowing, ask for a Pong this often (in bytes). On a slow
/// uplink megabytes may be queued below us; these keep answers coming in at the
/// rate the queue drains, which tells "slow" from "dead".
const PING_EVERY: u64 = 32 * 1024;
/// Give up on the packet-path check after this many failures in a row.
const MAX_ECHO_FAILURES: u32 = 3;

/// Longest delay between repeated lookups of a split-tunnel domain.
const MAX_LOOKUP_RETRY: Duration = Duration::from_secs(300);

/// The active physical network, as reported by Android: a network handle.
pub const NET_UNKNOWN: i64 = -1;
pub const NET_NONE: i64 = 0;

#[derive(Clone)]
pub struct Timing {
    pub dial: Duration,
    /// Extra dial time per additional chain hop.
    pub dial_per_hop: Duration,
    pub keepalive: Duration,
    pub peers: Duration,
    /// Something was sent but nothing has come back for this long: ask.
    pub probe_after: Duration,
    /// ...and still nothing after this long: the link is dead.
    pub dead_after: Duration,
    /// The same, right after the phone wakes from sleep.
    pub dead_after_sleep: Duration,
    /// One frame taking this long to write means the socket is wedged.
    pub send: Duration,
    /// Delays between reconnect attempts; the last one repeats forever.
    pub backoff: Vec<Duration>,
    /// A link that lived this long resets the backoff.
    pub stable_after: Duration,
    /// See [`HttpProxy::new`].
    pub http_buffer: usize,
    pub http_stall: Duration,
    /// First delay before a failed split-tunnel lookup is repeated; then doubling.
    pub lookup_retry: Duration,
}

impl Default for Timing {
    fn default() -> Self {
        let s = Duration::from_secs;
        Timing {
            dial: s(12),
            dial_per_hop: s(8),
            keepalive: s(KEEPALIVE_SECS),
            peers: s(5),
            probe_after: s(3),
            dead_after: s(9),
            dead_after_sleep: s(4),
            send: s(10),
            backoff: [0, 1, 2, 4, 8, 15, 30].map(s).to_vec(),
            stable_after: s(10),
            http_buffer: 4 << 20,
            http_stall: s(5),
            lookup_retry: s(5),
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize)]
#[serde(rename_all = "snake_case")]
pub enum Phase {
    Connecting,
    Connected,
    Reconnecting,
    WaitingNetwork,
    Stopped,
}

struct State {
    phase: Phase,
    assigned_ip: Option<Ipv4Addr>,
    assigned_ip6: Option<Ipv6Addr>,
    peers: Vec<PeerInfo>,
    /// Why the session ended, or why the last (re)connect attempt failed.
    error: Option<String>,
    /// On the [`clock::uptime`] scale.
    connected_at: Option<Duration>,
    reconnects: u32,
    plan: Option<NetPlan>,
    /// What `plan` was made from.
    welcome: Option<Welcome>,
    /// Bumped whenever `plan` changes and the VPN interface must be rebuilt.
    plan_rev: u64,
}

pub struct Session {
    cfg: ClientConfig,
    timing: Timing,
    /// Nobody is watching (always-on VPN): keep trying even the first connection.
    patient: bool,
    pub cancel: CancellationToken,
    state: Mutex<State>,
    up: AtomicU64,
    down: AtomicU64,
    /// The current VPN interface. Replaced when the plan changes.
    tun: watch::Sender<Option<Arc<Tun>>>,
    net: watch::Receiver<i64>,
    http: Option<Arc<HttpProxy>>,
    good_address: Mutex<Option<IpAddr>>,
    echo: EchoTrust,
    refresh_routes: Notify,
}

/// Why a link ended.
enum End {
    Cancelled,
    /// The active physical network changed; re-dial at once.
    NetworkChanged,
    Lost(String),
}

/// What ended a wait during (re)connecting.
enum Dialed {
    Cancelled,
    Link(Link),
}

impl Session {
    pub fn new(cfg: ClientConfig, timing: Timing, patient: bool, net: watch::Receiver<i64>) -> Arc<Self> {
        let http = cfg.mode.is_stream().then(|| HttpProxy::new(timing.http_buffer, timing.http_stall));
        Arc::new(Session {
            cfg,
            timing,
            patient,
            cancel: CancellationToken::new(),
            state: Mutex::new(State {
                phase: Phase::Connecting,
                assigned_ip: None,
                assigned_ip6: None,
                peers: Vec::new(),
                error: None,
                connected_at: None,
                reconnects: 0,
                plan: None,
                welcome: None,
                plan_rev: 0,
            }),
            up: AtomicU64::new(0),
            down: AtomicU64::new(0),
            tun: watch::channel(None).0,
            net,
            http,
            good_address: Mutex::new(None),
            echo: EchoTrust::default(),
            refresh_routes: Notify::new(),
        })
    }

    /// Install the VPN interface built from the latest [`NetPlan`]. Must run in a
    /// Tokio runtime context. On failure (or if already stopped) the fd is closed.
    pub fn set_tun(&self, fd: std::os::fd::OwnedFd) -> Result<()> {
        let tun = Arc::new(Tun::new(fd)?);
        // `stop` clears the TUN under the same lock, so none can slip in after it.
        let state = crate::lock(&self.state);
        if self.cancel.is_cancelled() {
            let why = state.error.clone();
            return Err(Error::Config(why.unwrap_or_else(|| "the session has already stopped".into())));
        }
        self.tun.send_replace(Some(tun));
        Ok(())
    }

    /// Stop the session and release the VPN interface.
    pub fn stop(&self) {
        let mut s = crate::lock(&self.state);
        if !self.cancel.is_cancelled() {
            s.error = None; // stopped on purpose
        }
        self.end(&mut s);
    }

    fn fail(&self, e: &Error) {
        let mut s = crate::lock(&self.state);
        if self.cancel.is_cancelled() {
            return; // late errors of a stopped session are noise
        }
        tracing::error!("session ended: {e}");
        s.error = Some(e.to_string());
        self.end(&mut s);
    }

    fn end(&self, s: &mut State) {
        self.cancel.cancel();
        self.tun.send_replace(None);
        s.phase = Phase::Stopped;
        s.connected_at = None;
        s.peers.clear();
    }

    fn set_phase(&self, phase: Phase) {
        let mut s = crate::lock(&self.state);
        if !self.cancel.is_cancelled() {
            s.phase = phase;
            s.connected_at = (phase == Phase::Connected).then(clock::uptime);
            if phase == Phase::Connected {
                s.error = None;
            }
        }
    }

    pub fn status(&self) -> serde_json::Value {
        let s = crate::lock(&self.state);
        serde_json::json!({
            "phase": s.phase,
            "mode": self.cfg.mode,
            "assigned_ip": s.assigned_ip,
            "assigned_ip6": s.assigned_ip6,
            "peers": s.peers,
            "error": s.error,
            "warnings": s.plan.as_ref().map(|p| p.warnings.as_slice()).unwrap_or(&[]),
            "connected_secs": s.connected_at.map(|t| clock::uptime().saturating_sub(t).as_secs()),
            "reconnects": s.reconnects,
            "up_bytes": self.up.load(Ordering::Relaxed),
            "down_bytes": self.down.load(Ordering::Relaxed),
            "plan_rev": s.plan_rev,
        })
    }

    pub fn plan(&self) -> Option<(u64, NetPlan)> {
        let s = crate::lock(&self.state);
        s.plan.clone().map(|p| (s.plan_rev, p))
    }

    #[doc(hidden)] // for tests
    pub fn http_streams(&self) -> usize {
        self.http.as_ref().map_or(0, |h| h.open_streams())
    }

    async fn apply_welcome(&self, w: &Welcome) -> Result<()> {
        let plan = netplan::plan(&self.cfg, w).await?;
        let mut s = crate::lock(&self.state);
        s.assigned_ip = Some(w.assigned_ip);
        s.assigned_ip6 = w.assigned_ip6;
        s.plan = Some(plan);
        s.welcome = Some(w.clone());
        s.plan_rev += 1;
        Ok(())
    }

    /// Keeps the domains in the split-tunnel rules up to date beside the running
    /// tunnel: another network may resolve them differently, and a lookup that
    /// failed is tried again until it works.
    async fn keep_routes_fresh(self: Arc<Self>) {
        let mut wait = self.timing.lookup_retry;
        let mut retry = crate::lock(&self.state).plan.as_ref().is_some_and(|p| p.unresolved > 0);
        loop {
            tokio::select! {
                _ = self.cancel.cancelled() => return,
                _ = self.refresh_routes.notified() => wait = self.timing.lookup_retry,
                _ = clock::sleep(wait), if retry => wait = (wait * 2).min(MAX_LOOKUP_RETRY),
            }
            let Some(w) = crate::lock(&self.state).welcome.clone() else { continue };
            let plan = tokio::select! {
                _ = self.cancel.cancelled() => return,
                r = netplan::plan(&self.cfg, &w) => r,
            };
            let Ok(plan) = plan else { continue };
            retry = plan.unresolved > 0;
            let mut s = crate::lock(&self.state);
            // Superseded while we were looking things up; another round is due.
            if !s.welcome.as_ref().is_some_and(|now| same_network(now, &w)) {
                continue;
            }
            let Some(old) = &s.plan else { continue };
            // Not if more lookups fail than before: outdated addresses beat none.
            if plan.unresolved > old.unresolved {
                continue;
            }
            if old.routes != plan.routes {
                info!("split-tunnel domains resolve differently now; updating routes");
                s.plan_rev += 1;
            }
            s.plan = Some(plan);
        }
    }

    /// Connect, then keep the tunnel up until stopped. `ready` is called once the
    /// first connection is established (`plan()` is then available); if that
    /// fails, `run` returns without calling it and the error is in `status()`.
    pub async fn run(self: Arc<Self>, ready: impl FnOnce()) {
        // Dropped only after the outcome is recorded: a caller waiting on `ready`
        // reads `status()` as soon as it learns that it won't be called.
        let mut ready = Some(ready);
        match self.run_inner(&mut ready).await {
            Ok(()) => self.stop(),
            Err(e) => self.fail(&e),
        }
        drop(ready);
        info!("session closed");
    }

    /// `Ok` = stopped on purpose.
    async fn run_inner(self: &Arc<Self>, ready: &mut Option<impl FnOnce()>) -> Result<()> {
        let hops = dial::hops_of(&self.cfg)?;
        let names: Vec<&str> = hops.iter().map(|h| h.name.as_str()).collect();
        info!(mode = %self.cfg.mode, servers = %names.join(" → "), transport = %hops[0].transport, "connecting");
        // Before dialing: a busy port should be reported at once.
        let listener = match &self.http {
            Some(_) => Some(
                tokio::net::TcpListener::bind(&self.cfg.http_listen)
                    .await
                    .map_err(|e| Error::Config(format!("cannot listen on {}: {e}", self.cfg.http_listen)))?,
            ),
            None => None,
        };

        let mut net = self.net.clone();
        let mut dialed_on = NET_UNKNOWN;
        let mut attempt = 0usize;
        let first = self.connect(&hops, None, &mut net, &mut dialed_on, &mut attempt).await?;
        let Dialed::Link(mut link) = first else { return Ok(()) };
        let mut welcome = link.welcome.clone();
        tokio::select! {
            _ = self.cancel.cancelled() => return Ok(()),
            r = self.apply_welcome(&welcome) => r?,
        }

        let (out_tx, mut out_rx) = mpsc::channel::<Frame>(OUT_QUEUE);
        // Whether the server carries IPv6 (may change across reconnects).
        let v6 = Arc::new(AtomicBool::new(welcome.assigned_ip6.is_some()));
        if netplan::needs_tun(&self.cfg) {
            tokio::spawn(self.clone().tun_reader(out_tx.clone(), v6.clone()));
        }
        if let (Some(h), Some(l)) = (&self.http, listener) {
            info!("HTTP proxy listening on {}", self.cfg.http_listen);
            tokio::spawn(h.clone().serve(l, out_tx, self.cancel.clone()));
        }

        if netplan::has_domain_rules(&self.cfg) {
            tokio::spawn(self.clone().keep_routes_fresh());
        }
        // The network the plan's lookups were made on.
        let mut planned_on = dialed_on;

        info!(ip = %welcome.assigned_ip, ip6 = ?welcome.assigned_ip6, "connected");
        self.set_phase(Phase::Connected);
        if let Some(ready) = ready.take() {
            ready();
        }

        attempt = 0;
        loop {
            let started = Instant::now();
            let end = self.bridge(link, &mut out_rx, &mut net, &mut dialed_on).await;
            // Streams that were open on the dead link cannot be resumed.
            if let Some(h) = &self.http {
                h.link_lost();
            }
            if planned_on == NET_UNKNOWN {
                planned_on = dialed_on;
            }
            let mut switched = matches!(end, End::NetworkChanged);
            match end {
                End::Cancelled => return Ok(()),
                End::NetworkChanged => {
                    info!("network changed; reconnecting");
                    attempt = 0;
                }
                End::Lost(why) => {
                    warn!("connection lost ({why}); reconnecting");
                    if started.elapsed() >= self.timing.stable_after {
                        attempt = 0;
                    }
                }
            }
            let ip = Some(welcome.assigned_ip);
            let Dialed::Link(l) = self.connect(&hops, ip, &mut net, &mut dialed_on, &mut attempt).await? else {
                return Ok(());
            };
            link = l;
            // The link may have died before Android noticed the network was gone.
            switched |= dialed_on != planned_on;
            planned_on = dialed_on;
            if !same_network(&welcome, &link.welcome) {
                warn!(ip = %link.welcome.assigned_ip, "the server changed our address; rebuilding the VPN interface");
                welcome = link.welcome.clone();
                v6.store(welcome.assigned_ip6.is_some(), Ordering::Relaxed);
                tokio::select! {
                    _ = self.cancel.cancelled() => return Ok(()),
                    r = self.apply_welcome(&welcome) => r?,
                }
                // The new plan may lack a rule whose lookup just failed.
                self.refresh_routes.notify_one();
            } else if switched {
                self.refresh_routes.notify_one();
            }
            crate::lock(&self.state).reconnects += 1;
            self.set_phase(Phase::Connected);
            info!("reconnected");
        }
    }

    /// Dial until it works. For the very first connection of a session someone is
    /// waiting for (no `held` address yet, not `patient`), a failure is an `Err`;
    /// otherwise only a configuration error is, as retrying cannot fix it.
    async fn connect(
        &self,
        hops: &[ServerEntry],
        held: Option<Ipv4Addr>,
        net: &mut watch::Receiver<i64>,
        dialed_on: &mut i64,
        attempt: &mut usize,
    ) -> Result<Dialed> {
        let persist = held.is_some() || self.patient;
        let phase = if held.is_some() { Phase::Reconnecting } else { Phase::Connecting };
        let timeout = self.timing.dial + self.timing.dial_per_hop * (hops.len() as u32 - 1);
        loop {
            self.set_phase(phase);
            // Without a network there is nothing to dial; sleep until one appears.
            if *net.borrow_and_update() == NET_NONE {
                if !persist {
                    return Err(Error::Transport("no network connection".into()));
                }
                self.set_phase(Phase::WaitingNetwork);
                info!("no network; waiting");
                tokio::select! {
                    _ = self.cancel.cancelled() => return Ok(Dialed::Cancelled),
                    r = net.wait_for(|n| *n != NET_NONE) => { let _ = r; }
                }
                *attempt = 0;
                self.set_phase(phase);
            }
            let delay = *self.timing.backoff.get(*attempt).or(self.timing.backoff.last()).unwrap_or(&Duration::ZERO);
            *attempt += 1;
            tokio::select! {
                _ = self.cancel.cancelled() => return Ok(Dialed::Cancelled),
                _ = switched(net) => { *attempt = 0; continue; }
                _ = clock::sleep(delay) => {}
            }
            *dialed_on = *net.borrow_and_update();
            let requested = held.or(self.cfg.requested_ip);
            let result = tokio::select! {
                _ = self.cancel.cancelled() => return Ok(Dialed::Cancelled),
                _ = moved(net, dialed_on) => { *attempt = 0; continue; }
                r = dial::dial(&self.cfg, hops, requested, timeout, &self.good_address, &self.cancel) => r,
            };
            let e = match result {
                Ok(link) => return Ok(Dialed::Link(link)),
                Err(e) => e,
            };
            // Even with someone waiting, one lost handshake is no reason to give up.
            let again = matches!(e, Error::Transport(_)) && *attempt == 1;
            if matches!(e, Error::Config(_)) || !(persist || again) {
                return Err(e);
            }
            if matches!(e, Error::Auth(_)) {
                // The server is up and said no. It may change its mind (a peer
                // re-enabled, a server upgraded), but there is no hurry.
                *attempt = self.timing.backoff.len();
            }
            warn!("connecting failed: {e}");
            let mut s = crate::lock(&self.state);
            if !self.cancel.is_cancelled() {
                s.error = Some(e.to_string());
            }
        }
    }

    /// Move frames over one connection until it ends.
    async fn bridge(
        &self,
        link: Link,
        out_rx: &mut mpsc::Receiver<Frame>,
        net: &mut watch::Receiver<i64>,
        dialed_on: &mut i64,
    ) -> End {
        let Link { mut writer, mut reader, welcome, relays: _relays } = link;
        let t = &self.timing;
        let has_tun = netplan::needs_tun(&self.cfg);
        let member = self.cfg.join_vpn || matches!(self.cfg.mode, SessionMode::Vpn);
        let health = Health::default();

        // Up- and downlink are separate futures so a slow send never stalls
        // receiving (see the desktop engine's `bridge_connection`).
        let uplink = async {
            let mut keepalive = ticker(t.keepalive);
            let mut peers = ticker(t.peers);
            let mut since_ping = 0u64;
            let mut echo_seq = 0u16;
            loop {
                let mut echo = false;
                let frame = tokio::select! {
                    _ = keepalive.tick() => { echo = has_tun; Frame::Ping }
                    _ = health.probe.notified() => Frame::Ping,
                    _ = health.probe_packets.notified() => { echo = has_tun; Frame::Ping }
                    _ = peers.tick(), if member => Frame::GetPeers,
                    f = out_rx.recv() => match f {
                        Some(f) => f,
                        None => std::future::pending().await, // all producers stopped
                    },
                };
                if self.http.as_ref().is_some_and(|h| !h.admit(&frame)) {
                    continue;
                }
                let n = payload_len(&frame);
                since_ping += n;
                let mut batch = vec![frame];
                if echo {
                    echo_seq = echo_seq.wrapping_add(1);
                    health.echo_sent(echo_seq);
                    batch.push(Frame::Packet(echo_request(welcome.assigned_ip, welcome.gateway, echo_seq)));
                }
                if since_ping >= PING_EVERY {
                    batch.push(Frame::Ping);
                }
                for frame in batch {
                    if matches!(frame, Frame::Ping) {
                        since_ping = 0;
                    }
                    health.sent(&frame);
                    match tokio::time::timeout(t.send, writer.send(&frame)).await {
                        Ok(Ok(())) => {}
                        Ok(Err(e)) => return format!("send: {e}"),
                        Err(_) => return "send timed out".to_string(),
                    }
                }
                self.up.fetch_add(n, Ordering::Relaxed);
            }
        };
        let downlink = async {
            loop {
                let frame = match reader.recv().await {
                    Ok(f) => f,
                    Err(e) => return format!("receive: {e}"),
                };
                health.received(&frame);
                let echo = match &frame {
                    Frame::Packet(p) => echo_reply(p, welcome.gateway),
                    _ => None,
                };
                if let Some(seq) = echo {
                    health.echoed(seq);
                    self.echo.answered();
                } else {
                    self.down.fetch_add(payload_len(&frame), Ordering::Relaxed);
                    self.deliver(frame).await;
                }
                health.delivered();
            }
        };
        let watchdog = async {
            let step = (t.probe_after / 4).max(Duration::from_millis(10));
            let mut probed = None;
            let mut sleep = SleepDetector::new();
            let mut woke = None;
            loop {
                tokio::time::sleep(step).await;
                if sleep.slept(Duration::from_secs(5)) {
                    // Mappings and sessions may have expired meanwhile. Find out now.
                    woke = Some((Instant::now(), health.answers()));
                    health.probe_packets.notify_one();
                }
                if health.is_delivering() {
                    continue; // we are not reading, so silence means nothing
                }
                if let Some((at, answers)) = woke {
                    if health.answers() != answers {
                        woke = None;
                    } else if at.elapsed() >= t.dead_after_sleep {
                        return "no reply after waking up".to_string();
                    }
                }
                if let Some(since) = health.unanswered() {
                    if since.elapsed() >= t.dead_after {
                        return format!("no reply for {}s", since.elapsed().as_secs());
                    }
                    if since.elapsed() >= t.probe_after && probed != Some(since) {
                        probed = Some(since);
                        health.probe.notify_one();
                    }
                }
                // Pongs prove that the connection works, not that packets are
                // still routed to us: the server drops a client's route when an
                // OLDER session of that client times out. So check that, too.
                let Some(since) = health.unanswered_packets().filter(|_| has_tun) else { continue };
                if since.elapsed() >= t.probe_after && health.first_packet_probe() {
                    health.probe_packets.notify_one();
                }
                if since.elapsed() >= t.dead_after + health.queueing_delay() && self.echo.missed() {
                    return "packets are not coming back".to_string();
                }
            }
        };

        tokio::select! {
            _ = self.cancel.cancelled() => End::Cancelled,
            why = uplink => End::Lost(why),
            why = downlink => End::Lost(why),
            why = watchdog => End::Lost(why),
            _ = moved(net, dialed_on) => End::NetworkChanged,
        }
        // Returning drops the link: sockets close and `_relays` stops chain relays.
    }

    async fn deliver(&self, frame: Frame) {
        match frame {
            Frame::Packet(pkt) => {
                let tun = self.tun.borrow().clone();
                if let Some(tun) = tun {
                    if let Err(e) = tun.write(&pkt).await {
                        debug!("tun write: {e}");
                    }
                }
            }
            Frame::PeerList { peers } => {
                let mut s = crate::lock(&self.state);
                if !self.cancel.is_cancelled() {
                    s.peers = peers;
                }
            }
            f => {
                if let Some(h) = &self.http {
                    h.deliver(f).await;
                }
            }
        }
    }

    /// Read packets from whichever VPN interface is current.
    async fn tun_reader(self: Arc<Self>, out: mpsc::Sender<Frame>, v6: Arc<AtomicBool>) {
        let mut rx = self.tun.subscribe();
        let mut buf = vec![0u8; 65536];
        loop {
            let tun = rx.borrow_and_update().clone();
            let pump = async {
                let Some(tun) = tun else { return std::future::pending().await };
                loop {
                    let n = match tun.read(&mut buf).await {
                        Ok(n) => n,
                        Err(e) => return e,
                    };
                    let pkt = &buf[..n];
                    if is_ipv6(pkt) && !v6.load(Ordering::Relaxed) {
                        if let Some(reply) = icmp6_unreachable(pkt) {
                            let _ = tun.write(&reply).await;
                        }
                        continue;
                    }
                    if out.send(Frame::Packet(pkt.to_vec())).await.is_err() {
                        return Error::Closed;
                    }
                }
            };
            tokio::select! {
                _ = self.cancel.cancelled() => return,
                r = rx.changed() => if r.is_err() { return },
                e = pump => {
                    // Normal while the app swaps in a rebuilt interface; fatal if
                    // no replacement shows up.
                    debug!("tun read: {e}");
                    tokio::select! {
                        _ = self.cancel.cancelled() => return,
                        r = rx.changed() => if r.is_err() { return },
                        _ = tokio::time::sleep(TUN_SWAP_GRACE) => {
                            self.fail(&Error::Transport(format!("the VPN interface was closed: {e}")));
                            return;
                        }
                    }
                }
            }
        }
    }
}

/// Resolves when Android reports another network. Never resolves if the reporter
/// is gone (only in tests).
async fn switched(net: &mut watch::Receiver<i64>) {
    if net.changed().await.is_err() {
        std::future::pending::<()>().await;
    }
}

/// Resolves when the physical network is no longer the one we dialed on.
async fn moved(net: &mut watch::Receiver<i64>, dialed_on: &mut i64) {
    loop {
        switched(net).await;
        let now = *net.borrow_and_update();
        // The first report only tells us which network we already use.
        if *dialed_on == NET_UNKNOWN {
            *dialed_on = now;
        }
        if now != *dialed_on || now == NET_NONE {
            return;
        }
    }
}

fn ticker(period: Duration) -> tokio::time::Interval {
    let mut iv = tokio::time::interval(period);
    iv.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Delay);
    iv
}

fn payload_len(f: &Frame) -> u64 {
    match f {
        Frame::Packet(p) => p.len() as u64,
        Frame::StreamData { data, .. } => data.len() as u64,
        _ => 0,
    }
}

/// Whether the VPN interface built for `a` is still right for `b`.
fn same_network(a: &Welcome, b: &Welcome) -> bool {
    a.assigned_ip == b.assigned_ip
        && a.prefix_len == b.prefix_len
        && a.mtu == b.mtu
        && a.dns == b.dns
        && a.assigned_ip6 == b.assigned_ip6
        && a.prefix6 == b.prefix6
        && a.dns6 == b.dns6
}

/// Tracks whether the peer still answers, on one link.
///
/// The desktop engine calls a tunnel dead after one second of one-way traffic.
/// On a phone that is too eager (radio wake-ups, unanswered multicast, one-way
/// UDP), so instead: if something we sent goes unanswered, ask, and give up only
/// if that goes unanswered too. An idle link is covered by the keepalive.
#[derive(Default)]
struct Health {
    h: Mutex<HealthState>,
    /// Asks the uplink for a Ping / for a Ping plus an echo through the gateway.
    probe: Notify,
    probe_packets: Notify,
}

#[derive(Default)]
struct HealthState {
    /// When the oldest still-unanswered frame / packet was sent.
    unanswered: Option<Instant>,
    unanswered_packets: Option<Instant>,
    /// Whether the current run of unanswered packets has been probed yet.
    packets_probed: bool,
    /// Echoes on their way, oldest first.
    echoes: VecDeque<(u16, Instant)>,
    /// When each unanswered Ping was sent. Its age is the current round trip,
    /// including everything queued ahead of it.
    pings: VecDeque<Instant>,
    /// Since when we have been handing data to a (slow) local app.
    delivering: Option<Instant>,
    /// Number of frames received.
    answers: u64,
}

impl Health {
    fn sent(&self, f: &Frame) {
        let now = Instant::now();
        let mut h = crate::lock(&self.h);
        h.unanswered.get_or_insert(now);
        match f {
            Frame::Packet(_) if h.unanswered_packets.is_none() => {
                h.unanswered_packets = Some(now);
                h.packets_probed = false;
            }
            Frame::Ping => h.pings.push_back(now),
            _ => {}
        }
    }
    /// True once per run of unanswered packets.
    fn first_packet_probe(&self) -> bool {
        !std::mem::replace(&mut crate::lock(&self.h).packets_probed, true)
    }
    fn echo_sent(&self, seq: u16) {
        let mut h = crate::lock(&self.h);
        if h.echoes.len() >= 64 {
            h.echoes.pop_front(); // a gateway that never answers
        }
        h.echoes.push_back((seq, Instant::now()));
    }
    /// An echo came back. The server answers in order, but drops Pongs when it is
    /// busy: any still missing from before this echo will never come.
    fn echoed(&self, seq: u16) {
        let h = &mut *crate::lock(&self.h);
        if let Some(i) = h.echoes.iter().position(|(s, _)| *s == seq) {
            let (_, at) = h.echoes[i];
            h.echoes.drain(..=i);
            h.pings.retain(|p| *p > at);
        }
    }
    fn received(&self, f: &Frame) {
        let mut h = crate::lock(&self.h);
        h.delivering = Some(Instant::now());
        h.answers += 1;
        h.unanswered = None;
        match f {
            Frame::Packet(_) => h.unanswered_packets = None,
            Frame::Pong => {
                h.pings.pop_front();
            }
            _ => {}
        }
    }
    fn delivered(&self) {
        let h = &mut *crate::lock(&self.h);
        // Time spent delivering must not count as silence.
        let spent = h.delivering.take().map_or(Duration::ZERO, |t| t.elapsed());
        for t in [&mut h.unanswered, &mut h.unanswered_packets].into_iter().flatten() {
            *t = (*t + spent).min(Instant::now());
        }
    }
    fn is_delivering(&self) -> bool {
        crate::lock(&self.h).delivering.is_some()
    }
    fn answers(&self) -> u64 {
        crate::lock(&self.h).answers
    }
    fn unanswered(&self) -> Option<Instant> {
        crate::lock(&self.h).unanswered
    }
    fn unanswered_packets(&self) -> Option<Instant> {
        crate::lock(&self.h).unanswered_packets
    }
    fn queueing_delay(&self) -> Duration {
        crate::lock(&self.h).pings.front().map_or(Duration::ZERO, |t| t.elapsed())
    }
}

/// Whether a missing echo means anything: some servers may not answer pings.
#[derive(Default)]
struct EchoTrust(Mutex<Option<u32>>);

impl EchoTrust {
    fn answered(&self) {
        *crate::lock(&self.0) = Some(0);
    }
    /// Record that an echo went missing. True if that should end the link: the
    /// gateway has answered before, and has not just failed several links in a row.
    fn missed(&self) -> bool {
        match &mut *crate::lock(&self.0) {
            Some(n) if *n < MAX_ECHO_FAILURES => {
                *n += 1;
                true
            }
            _ => false,
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn packets_are_probed_once_per_silence_even_while_pongs_arrive() {
        let h = Health::default();
        let pkt = Frame::Packet(vec![0x45]);
        h.sent(&pkt);
        assert!(h.first_packet_probe());
        for _ in 0..3 {
            h.sent(&Frame::Ping);
            h.received(&Frame::Pong);
            h.delivered();
            h.sent(&pkt);
            assert!(h.unanswered_packets().is_some() && !h.first_packet_probe());
        }
        h.received(&pkt);
        h.delivered();
        assert!(h.unanswered_packets().is_none());
        h.sent(&pkt);
        assert!(h.first_packet_probe());
    }

    #[test]
    fn dropped_pongs_do_not_inflate_the_round_trip() {
        let h = Health::default();
        let pause = || std::thread::sleep(Duration::from_millis(2));
        for _ in 0..5 {
            h.sent(&Frame::Ping); // their Pongs were all dropped
            pause();
        }
        h.sent(&Frame::Ping);
        h.echo_sent(1);
        pause();
        h.sent(&Frame::Ping);
        assert!(h.queueing_delay() >= Duration::from_millis(12));
        h.echoed(1);
        assert_eq!(crate::lock(&h.h).pings.len(), 1);
        h.received(&Frame::Pong);
        assert_eq!(h.queueing_delay(), Duration::ZERO);
        h.echoed(9); // unknown: ignored
    }
}
