//! Per-connection session handling, the virtual-IP router, and the shared
//! server-side TUN reader that switches packets between peers / egress.

use crate::config::ServerConfig;
use dashmap::DashMap;
use entrotunnel_core::config::SessionMode;
use entrotunnel_core::protocol::{self, Frame, PeerInfo, TargetAddr, Welcome};
use entrotunnel_core::transport::Accepted;
use entrotunnel_core::tun::TunDevice;
use entrotunnel_core::PROTOCOL_VERSION;
use serde::Serialize;
use std::collections::{HashMap, VecDeque};
use std::net::{Ipv4Addr, Ipv6Addr};
use std::path::PathBuf;
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::{Arc, Mutex, RwLock};
use std::time::{Duration, Instant};
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::TcpStream;
use tokio::sync::{mpsc, OwnedSemaphorePermit, Semaphore};
use tokio_util::sync::CancellationToken;
use tracing::{debug, info, warn};
use uuid::Uuid;

/// Public info about a connected peer (for the admin API).
#[derive(Debug, Clone, Serialize)]
pub struct Online {
    pub name: String,
    pub mode: SessionMode,
    pub addr: String,
    /// Part of the VPN peer LAN: `mode == Vpn` or the client opted in via
    /// `Hello.join_vpn`. Only members are listed to other clients on `GetPeers`.
    pub vpn_member: bool,
    /// The peer's assigned virtual IPv6, when the server runs dual-stack.
    pub ip6: Option<Ipv6Addr>,
}

/// Per-session byte counters (lock-free; read by the metrics aggregator).
#[derive(Default)]
pub struct Counters {
    pub up: AtomicU64,   // bytes client → server
    pub down: AtomicU64, // bytes server → client
}

struct Entry {
    tx: mpsc::Sender<Frame>,
    info: Online,
    token: String,
    counters: Arc<Counters>,
    connected: Instant,
}

/// One online peer plus its live traffic (snapshot for the metrics API).
pub struct LiveEntry {
    pub ip: Ipv4Addr,
    pub name: String,
    pub token: String,
    pub mode: SessionMode,
    pub addr: String,
    pub up: u64,
    pub down: u64,
    pub connected_secs: u64,
}

/// The live sessions of each virtual IP, oldest first.
///
/// A peer can have several: a client that reconnects (say, after changing networks)
/// is back long before its old connection times out here, and a proxy chain opens a
/// relay session beside the client's VPN session. The v4 map is the source of truth;
/// `peers6` only translates v6 destinations.
#[derive(Default)]
pub struct Router {
    peers: DashMap<Ipv4Addr, Vec<Entry>>,
    /// Never shrinks: a peer's v6 address is derived from its v4 one.
    peers6: DashMap<Ipv6Addr, Ipv4Addr>,
}

/// The session that speaks for a peer: the newest one that can receive packets, or
/// else the newest.
fn current(sessions: &[Entry]) -> Option<&Entry> {
    let takes_packets = |e: &&Entry| !e.info.mode.is_stream() || e.info.vpn_member;
    sessions.iter().rev().find(takes_packets).or(sessions.last())
}

impl Router {
    pub fn new() -> Arc<Self> {
        Arc::new(Self::default())
    }

    fn register(
        &self,
        ip: Ipv4Addr,
        ip6: Option<Ipv6Addr>,
        tx: mpsc::Sender<Frame>,
        info: Online,
        token: String,
        counters: Arc<Counters>,
    ) {
        let session = Entry { tx, info, token, counters, connected: Instant::now() };
        self.peers.entry(ip).or_default().push(session);
        if let Some(v6) = ip6 {
            self.peers6.insert(v6, ip);
        }
    }

    /// Remove the session that `tx` belongs to, and no other.
    fn unregister(&self, ip: Ipv4Addr, tx: &mpsc::Sender<Frame>) {
        self.peers.remove_if_mut(&ip, |_, sessions| {
            sessions.retain(|e| !e.tx.same_channel(tx));
            sessions.is_empty()
        });
    }

    /// Try to hand a frame to the session owning `ip`. Returns false if no live
    /// session or its queue is full (packet dropped, as with a real NIC).
    pub fn deliver(&self, ip: Ipv4Addr, frame: Frame) -> bool {
        match self.peers.get(&ip) {
            Some(s) => current(&s).is_some_and(|e| e.tx.try_send(frame).is_ok()),
            None => false,
        }
    }

    /// Deliver an IPv6 packet to the session owning the destination v6 address.
    pub fn deliver6(&self, ip6: Ipv6Addr, frame: Frame) -> bool {
        let ip = self.peers6.get(&ip6).map(|ip| *ip);
        ip.is_some_and(|ip| self.deliver(ip, frame))
    }

    pub fn online(&self) -> Vec<(Ipv4Addr, Online)> {
        self.peers
            .iter()
            .filter_map(|p| Some((*p.key(), current(p.value())?.info.clone())))
            .collect()
    }

    /// Snapshot of online peers with their live traffic counters.
    pub fn live(&self) -> Vec<LiveEntry> {
        self.peers
            .iter()
            .filter_map(|p| {
                let e = current(p.value())?;
                let sum = |f: fn(&Counters) -> &AtomicU64| {
                    p.value().iter().map(|e| f(&e.counters).load(Ordering::Relaxed)).sum()
                };
                Some(LiveEntry {
                    ip: *p.key(),
                    name: e.info.name.clone(),
                    token: e.token.clone(),
                    mode: e.info.mode,
                    addr: e.info.addr.clone(),
                    up: sum(|c| &c.up),
                    down: sum(|c| &c.down),
                    connected_secs: e.connected.elapsed().as_secs(),
                })
            })
            .collect()
    }
}

/// Cumulative traffic for one peer that has since disconnected (kept by token so
/// totals survive reconnects within this process's lifetime).
struct PeerAgg {
    name: String,
    ip: Ipv4Addr,
    mode: SessionMode,
    up: u64,
    down: u64,
}

/// One throughput sample: bytes transferred during the interval ending at `t`
/// seconds after server start.
#[derive(Clone, Serialize)]
pub struct TrafficSample {
    pub t: u64,
    pub up: u64,
    pub down: u64,
}

/// Per-peer line in the stats API: cumulative bytes since server start, whether
/// the peer is currently connected, and in which mode.
#[derive(Clone, Serialize)]
pub struct PeerStat {
    pub name: String,
    pub token: String,
    pub ip: String,
    pub mode: Option<String>,
    pub online: bool,
    pub addr: Option<String>,
    pub up: u64,
    pub down: u64,
    pub connected_secs: u64,
}

const MAX_SAMPLES: usize = 180; // ~15 min at a 5s sampling interval

/// In-memory server metrics since process start (never written to disk).
pub struct Metrics {
    start: Instant,
    total_up: AtomicU64,
    total_down: AtomicU64,
    /// Cumulative per-peer totals for *disconnected* sessions, keyed by token.
    agg: DashMap<String, PeerAgg>,
    /// Per-interval throughput ring buffer.
    timeline: Mutex<VecDeque<TrafficSample>>,
    /// Last cumulative (up, down) read by the sampler, to compute deltas.
    last: Mutex<(u64, u64)>,
}

impl Metrics {
    pub fn new() -> Arc<Self> {
        Arc::new(Metrics {
            start: Instant::now(),
            total_up: AtomicU64::new(0),
            total_down: AtomicU64::new(0),
            agg: DashMap::new(),
            timeline: Mutex::new(VecDeque::new()),
            last: Mutex::new((0, 0)),
        })
    }

    pub fn uptime_secs(&self) -> u64 {
        self.start.elapsed().as_secs()
    }

    #[inline]
    fn add_up(&self, n: u64) {
        self.total_up.fetch_add(n, Ordering::Relaxed);
    }
    #[inline]
    fn add_down(&self, n: u64) {
        self.total_down.fetch_add(n, Ordering::Relaxed);
    }

    pub fn totals(&self) -> (u64, u64) {
        (
            self.total_up.load(Ordering::Relaxed),
            self.total_down.load(Ordering::Relaxed),
        )
    }

    /// Fold a finished session's counters into the cumulative per-peer totals.
    fn fold_session(&self, token: &str, name: &str, ip: Ipv4Addr, mode: SessionMode, up: u64, down: u64) {
        let mut e = self.agg.entry(token.to_string()).or_insert(PeerAgg {
            name: name.to_string(),
            ip,
            mode,
            up: 0,
            down: 0,
        });
        e.name = name.to_string();
        e.ip = ip;
        e.mode = mode;
        e.up += up;
        e.down += down;
    }

    /// Append one throughput sample (called periodically by the sampler task).
    pub fn sample(&self) {
        let (cu, cd) = self.totals();
        let mut last = self.last.lock().unwrap();
        let du = cu.saturating_sub(last.0);
        let dd = cd.saturating_sub(last.1);
        *last = (cu, cd);
        drop(last);
        let mut tl = self.timeline.lock().unwrap();
        tl.push_back(TrafficSample {
            t: self.uptime_secs(),
            up: du,
            down: dd,
        });
        while tl.len() > MAX_SAMPLES {
            tl.pop_front();
        }
    }

    pub fn timeline(&self) -> Vec<TrafficSample> {
        self.timeline.lock().unwrap().iter().cloned().collect()
    }

    /// Merge cumulative (disconnected) totals with live online sessions into the
    /// per-peer list for the stats API. Live counters are added on top of any
    /// folded history for the same token — no double counting, since a session
    /// is only folded once, on disconnect.
    pub fn peer_stats(&self, live: &[LiveEntry]) -> Vec<PeerStat> {
        let mut out: HashMap<String, PeerStat> = HashMap::new();
        for e in self.agg.iter() {
            let a = e.value();
            out.insert(
                e.key().clone(),
                PeerStat {
                    name: a.name.clone(),
                    token: e.key().clone(),
                    ip: a.ip.to_string(),
                    mode: Some(a.mode.to_string()),
                    online: false,
                    addr: None,
                    up: a.up,
                    down: a.down,
                    connected_secs: 0,
                },
            );
        }
        for l in live {
            let s = out.entry(l.token.clone()).or_insert(PeerStat {
                name: l.name.clone(),
                token: l.token.clone(),
                ip: l.ip.to_string(),
                mode: None,
                online: false,
                addr: None,
                up: 0,
                down: 0,
                connected_secs: 0,
            });
            s.name = l.name.clone();
            s.ip = l.ip.to_string();
            s.mode = Some(l.mode.to_string());
            s.online = true;
            s.addr = Some(l.addr.clone());
            s.up += l.up;
            s.down += l.down;
            s.connected_secs = l.connected_secs;
        }
        let mut v: Vec<PeerStat> = out.into_values().collect();
        v.sort_by(|a, b| (b.up + b.down).cmp(&(a.up + a.down)));
        v
    }
}

/// Shared state passed to connection handlers and the web admin.
#[derive(Clone)]
pub struct AppState {
    pub config: Arc<RwLock<ServerConfig>>,
    pub config_path: Arc<PathBuf>,
    pub router: Arc<Router>,
    pub tun: Option<Arc<TunDevice>>,
    pub metrics: Arc<Metrics>,
    /// True when the server set up IPv6 NAT66 (so it advertises v6 to clients).
    pub ipv6: bool,
}

/// Derive a client's virtual IPv6 from the ULA subnet and its pinned v4 address.
/// The (unique-per-peer) v4 goes in the low 32 bits, so it's stable and never
/// collides: `10.66.0.2` in `fd66::/64` → `fd66::a42:2`.
fn derive_ipv6(subnet6: &ipnet::Ipv6Net, v4: Ipv4Addr) -> Ipv6Addr {
    let mut o = subnet6.network().octets();
    o[12..16].copy_from_slice(&u32::from(v4).to_be_bytes());
    Ipv6Addr::from(o)
}

/// Read packets off the server TUN and route them to the owning peer session.
/// The Linux kernel does the actual NAT/forwarding; this just demultiplexes
/// by destination IP (peer-to-peer VPN traffic and egress replies alike).
pub async fn run_tun_router(tun: Arc<TunDevice>, router: Arc<Router>) {
    let mut buf = vec![0u8; 65535];
    loop {
        match tun.recv(&mut buf).await {
            Ok(n) if n >= 20 => {
                let pkt = &buf[..n];
                match pkt[0] >> 4 {
                    4 => {
                        let dst = Ipv4Addr::new(pkt[16], pkt[17], pkt[18], pkt[19]);
                        let _ = router.deliver(dst, Frame::Packet(pkt.to_vec()));
                    }
                    6 if n >= 40 => {
                        // IPv6 destination address is bytes 24..40 of the header.
                        let mut o = [0u8; 16];
                        o.copy_from_slice(&pkt[24..40]);
                        let dst = Ipv6Addr::from(o);
                        let _ = router.deliver6(dst, Frame::Packet(pkt.to_vec()));
                    }
                    _ => {}
                }
            }
            Ok(_) => {}
            Err(e) => {
                tracing::error!("server TUN read failed: {e}");
                break;
            }
        }
    }
}

// ---- upload buffering ----
//
// The protocol has no flow control per stream, so when a target is slower than the
// client, the only way to slow the client down is to read less from its session,
// which holds up everything else on it. Dropping data would corrupt the stream, and
// not reading at all makes clients take the link for dead (after 9-10 s). So: a
// stream buffers freely up to `SOFT_LIMIT`; beyond that the session is read at
// `HELD_PACE` at least, and the excess is buffered as well, up to `HARD_LIMIT`.

const SOFT_LIMIT: usize = 4 << 20;
const HARD_LIMIT: usize = 32 << 20;
/// Bytes per second. Fast enough that the client's kernel, which gets to send more
/// only in steps of up to about 1 MB then, never waits long.
const HELD_PACE: usize = 256 * 1024;
/// Counted on top of each chunk's length, so that tiny chunks cannot add up to far
/// more memory than the limits say.
const CHUNK_OVERHEAD: usize = 64;

/// How long a target may accept not a single byte before its stream is closed...
///
/// ...while it holds up the session. Not shorter, because a slow reader's kernel, too,
/// accepts data only in steps: some 300 KB, more right after it was fast.
const HELD_UP_LIMIT: Duration = Duration::from_secs(if cfg!(test) { 4 } else { 30 });
/// ...while it blocks the session completely (`HARD_LIMIT` reached).
const BLOCKED_LIMIT: Duration = Duration::from_secs(if cfg!(test) { 2 } else { 7 });
/// ...the same, if the target may be the next hop of a proxy chain. That one stops
/// reading while a target of its own blocks it, and must get to give up first.
const HOP_BLOCKED_LIMIT: Duration = Duration::from_secs(if cfg!(test) { 3 } else { 15 });
/// The stream id that clients use for a chain (`CARRIER_ID` in `client-core`).
/// Ordinary proxies also have a stream 1; being patient with it does no harm.
const CHAIN_STREAM: u32 = 1;
/// ...once the client is gone, or has been told that the stream is over. (Otherwise, it may take all the time it wants.)
const LINGER_LIMIT: Duration = Duration::from_secs(if cfg!(test) { 3 } else { 60 });
/// After the target has closed, how long to wait for data still on its way.
const LATE_DATA: Duration = Duration::from_secs(if cfg!(test) { 1 } else { 5 });

/// Free space of one stream, in bytes, below either limit.
#[derive(Clone)]
struct Room {
    soft: Arc<Semaphore>,
    hard: Arc<Semaphore>,
    blocked_limit: Duration,
}

impl Room {
    fn new(id: u32) -> Self {
        Room {
            soft: Arc::new(Semaphore::new(SOFT_LIMIT)),
            hard: Arc::new(Semaphore::new(HARD_LIMIT)),
            blocked_limit: if id == CHAIN_STREAM { HOP_BLOCKED_LIMIT } else { BLOCKED_LIMIT },
        }
    }

    /// Resolves when a target that has accepted nothing since `since` is to be given
    /// up. Every stream is timed from its own last progress.
    async fn stuck(&self, since: Instant, client_gone: impl Fn() -> bool) {
        loop {
            tokio::time::sleep(BLOCKED_LIMIT / 20).await;
            let time = since.elapsed();
            // Whoever waits for room has already taken all there is.
            if time >= HELD_UP_LIMIT && self.soft.available_permits() == 0
                || time >= self.blocked_limit && self.hard.available_permits() == 0
                || time >= LINGER_LIMIT && client_gone()
            {
                return;
            }
        }
    }
}

/// A piece of upload data, and the room it takes up until it is dropped.
struct Chunk {
    data: Vec<u8>,
    _hard: OwnedSemaphorePermit,
    _soft: Option<OwnedSemaphorePermit>,
}

/// The session's end of one proxied stream. Dropping it closes the stream once
/// everything pushed has been delivered.
struct RemoteStream {
    tx: mpsc::UnboundedSender<Chunk>,
    room: Room,
}

impl RemoteStream {
    /// Queue client data for the target, waiting as described above. False if the
    /// stream is over (the client has been or is being told).
    async fn push(&self, data: Vec<u8>) -> bool {
        let size = data.len() + CHUNK_OVERHEAD;
        let admit = async {
            let _hard = self.room.hard.clone().acquire_many_owned(size.min(HARD_LIMIT) as u32).await.ok()?;
            let soft = self.room.soft.clone().acquire_many_owned(size.min(SOFT_LIMIT) as u32);
            let patience = Duration::from_secs_f64(size as f64 / HELD_PACE as f64);
            let _soft = tokio::time::timeout(patience, soft).await.ok().and_then(Result::ok);
            Some(Chunk { data, _hard, _soft })
        };
        tokio::select! {
            chunk = admit => chunk.is_some_and(|c| self.tx.send(c).is_ok()),
            _ = self.tx.closed() => false,
        }
    }
}

/// Dial the proxy target for an HTTP-proxy stream and pump bytes both ways.
fn open_remote_stream(id: u32, target: TargetAddr, session_out: mpsc::Sender<Frame>) -> RemoteStream {
    let (tx, rx) = mpsc::unbounded_channel();
    let room = Room::new(id);
    let r = room.clone();
    tokio::spawn(async move {
        // `rx` is gone by the time the client is told, which may take a while if
        // its queue is full: the session's reader must not wait for that.
        if let Some(error) = pump_remote_stream(id, target, &session_out, rx, r).await {
            let _ = session_out.send(Frame::StreamClose { id, error: Some(error) }).await;
        }
    });
    RemoteStream { tx, room }
}

/// Returns an error for the client unless it knows already that the stream is over.
async fn pump_remote_stream(
    id: u32,
    target: TargetAddr,
    out: &mpsc::Sender<Frame>,
    mut to_remote: mpsc::UnboundedReceiver<Chunk>,
    room: Room,
) -> Option<String> {
    let addr = match &target {
        TargetAddr::Domain(h, p) => format!("{h}:{p}"),
        TargetAddr::Ip(sa) => sa.to_string(),
    };
    let remote = tokio::select! {
        r = TcpStream::connect(&addr) => match r {
            Ok(s) => s,
            Err(e) => return Some(format!("dial {addr}: {e}")),
        },
        _ = room.stuck(Instant::now(), || false) => {
            return Some(format!("dial {addr}: no answer, and too much data is waiting"));
        }
    };
    let _ = remote.set_nodelay(true);
    limit_unsent(&remote);
    let (mut rd, mut wr) = remote.into_split();
    let target_done = CancellationToken::new();

    // remote → client, until the target is done sending
    let down = async {
        let mut buf = vec![0u8; 16384];
        while let Ok(n) = rd.read(&mut buf).await {
            if n == 0 || out.send(Frame::StreamData { id, data: buf[..n].to_vec() }).await.is_err() {
                break;
            }
        }
        let _ = out.send(Frame::StreamClose { id, error: None }).await;
        target_done.cancel();
    };
    // client → remote, until either side is done
    let up = async {
        loop {
            let chunk = tokio::select! {
                biased;
                c = to_remote.recv() => c,
                // The client was told that the stream is over. What it had already
                // sent still arrives; it need not answer (older clients don't).
                _ = async { target_done.cancelled().await; tokio::time::sleep(LATE_DATA).await } => None,
            };
            let Some(chunk) = chunk else { return Up::Done };
            let mut rest = &chunk.data[..];
            while !rest.is_empty() {
                let written = tokio::select! {
                    r = wr.write(rest) => r,
                    _ = room.stuck(Instant::now(), || {
                        to_remote.is_closed() || target_done.is_cancelled()
                    }) => return Up::Stuck,
                };
                match written {
                    Ok(n) if n > 0 => rest = &rest[n..],
                    _ => return Up::Failed,
                }
            }
        }
    };
    tokio::pin!(down);
    let end = {
        tokio::pin!(up);
        tokio::select! {
            end = &mut up => end,
            _ = &mut down => up.await,
        }
    };
    drop(to_remote); // nothing more can be delivered; releases a waiting `push`
    if target_done.is_cancelled() {
        return None;
    }
    match end {
        Up::Done => None, // the client closed the stream
        Up::Failed => {
            // The target may have answered before hanging up. Pass that on, and
            // the end of the stream with it.
            down.await;
            None
        }
        Up::Stuck => {
            warn!("proxied stream {id}: {addr} is not accepting data; closing it");
            Some("the target is not accepting data".into())
        }
    }
}

/// How the client → target direction ended.
enum Up {
    Done,
    /// The connection to the target broke.
    Failed,
    /// See [`Room::stuck`].
    Stuck,
}

/// Keep little unsent data in the kernel. By default a socket whose buffer has
/// grown to megabytes becomes writable again only when a third of it has drained;
/// a slow target takes too long for that (see `HELD_UP_LIMIT`). Data in flight is not
/// limited, so throughput does not suffer.
#[cfg(target_os = "linux")]
fn limit_unsent(s: &TcpStream) {
    use std::os::fd::AsRawFd;
    let bytes: libc::c_int = 128 * 1024;
    // SAFETY: a valid fd, and a pointer to and the size of a live c_int.
    let r = unsafe {
        libc::setsockopt(
            s.as_raw_fd(),
            libc::IPPROTO_TCP,
            libc::TCP_NOTSENT_LOWAT,
            (&bytes as *const libc::c_int).cast(),
            std::mem::size_of_val(&bytes) as libc::socklen_t,
        )
    };
    if r != 0 {
        debug!("TCP_NOTSENT_LOWAT: {}", std::io::Error::last_os_error());
    }
}
/// Servers run on Linux. (On macOS the same option makes writers wait longer.)
#[cfg(not(target_os = "linux"))]
fn limit_unsent(_: &TcpStream) {}

/// Tell the client that a stream is over. Not awaited by the session's reader: the
/// queue to a client that is busy sending may be full.
fn close_stream(out: &mpsc::Sender<Frame>, id: u32, error: &str) {
    let (out, error) = (out.clone(), Some(error.to_string()));
    tokio::spawn(async move { out.send(Frame::StreamClose { id, error }).await });
}

/// Handle one accepted client connection through to disconnect.
pub async fn handle_connection(state: AppState, accepted: Accepted) {
    let Accepted {
        peer_addr,
        sink,
        stream,
    } = accepted;
    let (mut writer, mut reader) = protocol::frames(sink, stream);

    let hello = match reader.recv().await {
        Ok(Frame::Hello(h)) => h,
        Ok(other) => {
            warn!(%peer_addr, "first frame was not Hello: {other:?}");
            return;
        }
        Err(e) => {
            debug!(%peer_addr, "handshake read failed: {e}");
            return;
        }
    };

    if hello.version != PROTOCOL_VERSION {
        let _ = writer
            .send(&Frame::Reject {
                reason: format!(
                    "protocol version mismatch (server {PROTOCOL_VERSION}, client {})",
                    hello.version
                ),
            })
            .await;
        return;
    }

    // Resolve the peer record by token.
    let peer = {
        let cfg = state.config.read().unwrap();
        cfg.find_peer(&hello.token).cloned()
    };
    let peer = match peer {
        Some(p) if p.enabled => p,
        Some(_) => {
            let _ = writer
                .send(&Frame::Reject {
                    reason: "peer is disabled".into(),
                })
                .await;
            return;
        }
        None => {
            warn!(%peer_addr, "rejected unknown token");
            let _ = writer
                .send(&Frame::Reject {
                    reason: "unknown token".into(),
                })
                .await;
            return;
        }
    };

    if matches!(hello.mode, SessionMode::GlobalProxy) && !peer.allow_global {
        let _ = writer
            .send(&Frame::Reject {
                reason: "global proxy not allowed for this peer".into(),
            })
            .await;
        return;
    }

    let (prefix_len, gateway, mtu, dns, subnet6, cfg_gateway6, prefix6, cfg_dns6) = {
        let cfg = state.config.read().unwrap();
        let (subnet6, prefix6) = cfg
            .subnet6_net()
            .map(|n| (Some(n), n.prefix_len()))
            .unwrap_or((None, 0));
        (
            cfg.prefix_len().unwrap_or(24),
            cfg.network.gateway,
            cfg.network.mtu,
            cfg.network.dns.clone(),
            subnet6,
            cfg.network.gateway6,
            prefix6,
            cfg.network.dns6.clone(),
        )
    };
    let assigned = peer.ip;
    // IPv6 (NAT66): derive the peer's v6 from its pinned v4 — but only advertise it
    // when the server actually brought up v6 egress (`state.ipv6`).
    let (assigned_ip6, gateway6, prefix6, dns6) = match (state.ipv6, &subnet6) {
        (true, Some(net6)) => (
            Some(derive_ipv6(net6, assigned)),
            cfg_gateway6,
            prefix6,
            cfg_dns6,
        ),
        _ => (None, None, 0, Vec::new()),
    };
    // VPN membership: `Vpn` mode is always a member; any other mode can opt in via
    // `join_vpn` (e.g. a proxy client that also wants to reach peers by IP).
    let vpn_member = matches!(hello.mode, SessionMode::Vpn) || hello.join_vpn;

    let (tx, mut rx) = mpsc::channel::<Frame>(1024);
    let counters = Arc::new(Counters::default());
    state.router.register(
        assigned,
        assigned_ip6,
        tx.clone(),
        Online {
            name: peer.name.clone(),
            mode: hello.mode,
            addr: peer_addr.to_string(),
            vpn_member,
            ip6: assigned_ip6,
        },
        peer.token.clone(),
        counters.clone(),
    );

    let welcome = Welcome {
        session_id: Uuid::new_v4(),
        assigned_ip: assigned,
        prefix_len,
        gateway,
        mtu,
        dns,
        assigned_ip6,
        prefix6,
        gateway6,
        dns6,
    };
    if writer.send(&Frame::Welcome(welcome)).await.is_err() {
        state.router.unregister(assigned, &tx);
        return;
    }
    info!(peer = %peer.name, ip = %assigned, mode = %hello.mode, from = %peer_addr, "session established");

    // Outbound writer task (frames queued by the router or this handler).
    // Counts server→client payload bytes for the metrics view.
    let counters_w = counters.clone();
    let metrics_w = state.metrics.clone();
    let writer_task = tokio::spawn(async move {
        while let Some(frame) = rx.recv().await {
            let n = match &frame {
                Frame::Packet(p) => p.len() as u64,
                Frame::StreamData { data, .. } => data.len() as u64,
                _ => 0,
            };
            if writer.send(&frame).await.is_err() {
                break;
            }
            if n > 0 {
                counters_w.down.fetch_add(n, Ordering::Relaxed);
                metrics_w.add_down(n);
            }
        }
        let _ = writer.close().await;
    });

    let tun = state.tun.clone();
    // HTTP-proxy mode: id → sender feeding the remote-dialing task.
    let mut streams: HashMap<u32, RemoteStream> = HashMap::new();
    loop {
        match reader.recv().await {
            Ok(Frame::Packet(pkt)) => {
                counters.up.fetch_add(pkt.len() as u64, Ordering::Relaxed);
                state.metrics.add_up(pkt.len() as u64);
                // Packet path: native packet modes, plus any session that joined
                // the VPN (a proxy-mode client carries peer LAN packets too).
                if !hello.mode.is_stream() || vpn_member {
                    if let Some(t) = &tun {
                        let _ = t.send(&pkt).await;
                    }
                }
            }
            Ok(Frame::Ping) => {
                let _ = tx.try_send(Frame::Pong);
            }
            Ok(Frame::Pong) => {}
            Ok(Frame::GetPeers) => {
                // The other VPN members on this server (in `Vpn` mode or joined via
                // `join_vpn`). Exclude this session itself so the count is "peers I
                // can reach". Proxy-mode sessions that did not join are not listed.
                let peers: Vec<PeerInfo> = state
                    .router
                    .online()
                    .into_iter()
                    .filter(|(ip, o)| *ip != assigned && o.vpn_member)
                    .map(|(ip, o)| PeerInfo { ip, name: o.name, ip6: o.ip6 })
                    .collect();
                let _ = tx.try_send(Frame::PeerList { peers });
            }
            Ok(Frame::StreamOpen { id, target }) => {
                // Clients don't confirm a close by the target, so clear those here.
                streams.retain(|_, s| !s.tx.is_closed());
                if peer.allow_http_proxy {
                    streams.insert(id, open_remote_stream(id, target, tx.clone()));
                } else {
                    close_stream(&tx, id, "http proxy not allowed for this peer");
                }
            }
            Ok(Frame::StreamData { id, data }) => {
                counters.up.fetch_add(data.len() as u64, Ordering::Relaxed);
                state.metrics.add_up(data.len() as u64);
                if let Some(s) = streams.get(&id) {
                    if !s.push(data).await {
                        streams.remove(&id);
                    }
                }
            }
            Ok(Frame::StreamClose { id, .. }) => {
                streams.remove(&id);
            }
            Ok(_) => {}
            Err(_) => break,
        }
    }

    state.router.unregister(assigned, &tx);
    writer_task.abort();
    // Preserve this session's traffic in the cumulative per-peer totals.
    state.metrics.fold_session(
        &peer.token,
        &peer.name,
        assigned,
        hello.mode,
        counters.up.load(Ordering::Relaxed),
        counters.down.load(Ordering::Relaxed),
    );
    info!(peer = %peer.name, ip = %assigned, "session closed");
}

#[cfg(test)]
mod tests {
    use super::*;
    use entrotunnel_core::config::TransportKind;
    use entrotunnel_core::protocol::{FrameReader, FrameWriter, Hello};
    use entrotunnel_core::transport::{self, ClientSecurity, Endpoint, Listener, ServerSecurity};
    use tokio::net::TcpListener;

    const T: Duration = Duration::from_secs(30);

    /// A running server (no TUN) on a loopback port, with one peer.
    struct Server {
        state: AppState,
        port: u16,
        token: String,
        ip: Ipv4Addr,
    }

    impl Server {
        async fn start() -> Self {
            let config = ServerConfig::template();
            let peer = config.peers[0].clone();
            let state = AppState {
                config: Arc::new(RwLock::new(config)),
                config_path: Arc::new(PathBuf::new()),
                router: Router::new(),
                tun: None,
                metrics: Metrics::new(),
                ipv6: false,
            };
            let port = std::net::TcpListener::bind("127.0.0.1:0").unwrap().local_addr().unwrap().port();
            let sec = ServerSecurity { noise_psk: [7; 32], tls_cert_pem: String::new(), tls_key_pem: String::new() };
            let listener = Listener::bind(([127, 0, 0, 1], port).into(), TransportKind::Tcp, Arc::new(sec), false)
                .await
                .unwrap();
            let s = state.clone();
            tokio::spawn(async move {
                while let Ok(incoming) = listener.accept().await {
                    let s = s.clone();
                    tokio::spawn(async move { handle_connection(s, incoming.finish().await.unwrap()).await });
                }
            });
            Server { state, port, token: peer.token, ip: peer.ip }
        }

        async fn connect(&self, mode: SessionMode) -> (FrameWriter, FrameReader) {
            let ep = Endpoint {
                host: "127.0.0.1".into(),
                port: self.port,
                kind: TransportKind::Tcp,
                ws_path: String::new(),
                server_name: String::new(),
            };
            let sec = ClientSecurity { noise_psk: [7; 32], tls_skip_verify: false, tls_pinned_cert_pem: None };
            let (sink, stream) = transport::connect(&ep, &sec).await.unwrap();
            let (mut w, mut r) = protocol::frames(sink, stream);
            let hello = Hello {
                version: PROTOCOL_VERSION,
                token: self.token.clone(),
                mode,
                requested_ip: None,
                client_name: None,
                join_vpn: false,
            };
            w.send(&Frame::Hello(hello)).await.unwrap();
            assert!(matches!(r.recv().await.unwrap(), Frame::Welcome(_)));
            (w, r)
        }

        /// Wait until the peer has at least one finished session, and only `live` running.
        async fn wait_closed(&self, live: usize) {
            let done = async {
                while self.state.metrics.agg.is_empty() || self.state.router.online().len() != live {
                    tokio::time::sleep(Duration::from_millis(5)).await;
                }
            };
            let _ = tokio::time::timeout(Duration::from_secs(3), done).await;
        }
    }

    async fn next(r: &mut FrameReader) -> Frame {
        tokio::time::timeout(T, r.recv()).await.expect("no frame arrived").unwrap()
    }

    /// The next frame that isn't an answer to a keepalive.
    async fn next_event(r: &mut FrameReader) -> Frame {
        loop {
            match next(r).await {
                Frame::Pong => {}
                f => return f,
            }
        }
    }

    async fn target() -> (TcpListener, TargetAddr) {
        let l = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = TargetAddr::Ip(l.local_addr().unwrap());
        (l, addr)
    }

    /// Data that shows any gap, repetition or reordering.
    fn pattern(len: usize) -> Vec<u8> {
        (0..len as u32 / 4).flat_map(|i| i.to_be_bytes()).collect()
    }

    /// A phone changes networks: it reconnects, and only later does its old
    /// connection die on the server.
    #[tokio::test]
    async fn an_old_session_does_not_take_the_new_ones_route_along() {
        let srv = Server::start().await;
        let (old, _old_r) = srv.connect(SessionMode::GlobalProxy).await;
        let (new, mut new_r) = srv.connect(SessionMode::GlobalProxy).await;
        drop((old, _old_r));
        srv.wait_closed(1).await;
        assert!(srv.state.router.deliver(srv.ip, Frame::Packet(vec![1])), "the live session lost its route");
        assert!(matches!(next(&mut new_r).await, Frame::Packet(p) if p == [1]));
        assert_eq!(srv.state.router.online().len(), 1);

        // Its own end does remove it.
        drop((new, new_r));
        srv.wait_closed(0).await;
        assert!(srv.state.router.online().is_empty(), "the route outlived its session");
    }

    #[tokio::test]
    async fn uploads_to_a_slow_target_arrive_intact() {
        let srv = Server::start().await;
        let (mut w, mut r) = srv.connect(SessionMode::HttpProxy).await;
        let (listener, addr) = target().await;
        let data = pattern(24 << 20);
        let received = tokio::spawn(async move {
            let (mut s, _) = listener.accept().await.unwrap();
            tokio::time::sleep(Duration::from_millis(1500)).await;
            let mut got = Vec::new();
            s.read_to_end(&mut got).await.unwrap();
            got
        });
        w.send(&Frame::StreamOpen { id: 1, target: addr }).await.unwrap();
        for chunk in data.chunks(16384) {
            w.send(&Frame::StreamData { id: 1, data: chunk.to_vec() }).await.unwrap();
        }
        w.send(&Frame::StreamClose { id: 1, error: None }).await.unwrap();
        w.send(&Frame::Ping).await.unwrap();
        assert!(matches!(next(&mut r).await, Frame::Pong));
        let got = tokio::time::timeout(T, received).await.unwrap().unwrap();
        assert_eq!(got.len(), data.len());
        assert!(got == data, "the upload was damaged");
    }

    /// Accepts connections that it never reads from.
    async fn stuck_target() -> TargetAddr {
        let (l, addr) = target().await;
        tokio::spawn(async move {
            let mut held = Vec::new();
            while let Ok((s, _)) = l.accept().await {
                held.push(s);
            }
        });
        addr
    }

    /// Stuck targets cost their own streams, not the session, which stays responsive
    /// throughout, however many they are.
    #[tokio::test]
    async fn stuck_targets_only_lose_their_own_streams() {
        let srv = Server::start().await;
        let (mut w, mut r) = srv.connect(SessionMode::HttpProxy).await;
        for id in 1..=4 {
            w.send(&Frame::StreamOpen { id, target: stuck_target().await }).await.unwrap();
        }
        // Until all have been given up; how much that takes depends on the kernel.
        let stop = CancellationToken::new();
        let stopped = stop.clone();
        let sender = tokio::spawn(async move {
            let mut longest = Duration::ZERO;
            let started = Instant::now();
            for i in 0u32.. {
                if stopped.is_cancelled() {
                    break;
                }
                if i % 64 == 0 {
                    w.send(&Frame::Ping).await.unwrap();
                }
                let t = Instant::now();
                w.send(&Frame::StreamData { id: 1 + i % 4, data: vec![0; 16384] }).await.unwrap();
                longest = longest.max(t.elapsed());
            }
            assert!(started.elapsed() >= HELD_UP_LIMIT);
            (w, longest)
        });
        let mut closed = Vec::new();
        let (mut last, mut silence) = (Instant::now(), Duration::ZERO);
        while closed.len() < 4 {
            let frame = next(&mut r).await;
            silence = silence.max(last.elapsed());
            last = Instant::now();
            match frame {
                Frame::Pong => {}
                Frame::StreamClose { id, error: Some(e) } if e.contains("not accepting") => closed.push(id),
                f => panic!("{f:?}"),
            }
        }
        stop.cancel();
        closed.sort();
        assert_eq!(closed, [1, 2, 3, 4]);
        let (mut w, longest) = sender.await.unwrap();
        // Clients give up after 9 s (no answer) and 10 s (unable to send).
        assert!(longest < Duration::from_secs(7) && silence < Duration::from_secs(7), "{longest:?} {silence:?}");

        let (ok, ok_addr) = target().await;
        w.send(&Frame::StreamOpen { id: 5, target: ok_addr }).await.unwrap();
        w.send(&Frame::StreamData { id: 5, data: b"hi".to_vec() }).await.unwrap();
        let (mut s, _) = ok.accept().await.unwrap();
        let mut buf = [0; 2];
        s.read_exact(&mut buf).await.unwrap();
        s.write_all(&buf).await.unwrap();
        assert!(matches!(next_event(&mut r).await, Frame::StreamData { id: 5, data } if data == b"hi"));
    }

    /// Fast at first, which makes all buffers grow, then slow for much longer than a
    /// stuck target is given.
    #[cfg(target_os = "linux")] // see `limit_unsent`
    #[tokio::test]
    async fn slow_is_not_stuck() {
        let srv = Server::start().await;
        let (mut w, mut r) = srv.connect(SessionMode::HttpProxy).await;
        let (listener, addr) = target().await;
        w.send(&Frame::StreamOpen { id: 1, target: addr }).await.unwrap();
        let (mut s, _) = listener.accept().await.unwrap();
        tokio::spawn(async move {
            for _ in 0..8192 {
                w.send(&Frame::StreamData { id: 1, data: vec![0; 16384] }).await.unwrap();
            }
        });
        let mut buf = vec![0; 65536];
        for _ in 0..256 {
            s.read_exact(&mut buf).await.unwrap(); // 16 MB, fast
        }
        let t = Instant::now();
        while t.elapsed() < HELD_UP_LIMIT * 4 {
            s.read_exact(&mut buf).await.expect("the server gave up on a slow target");
            tokio::time::sleep(Duration::from_millis(100)).await;
        }
        let event = tokio::time::timeout(Duration::from_millis(10), r.recv()).await;
        assert!(event.is_err(), "{event:?}");
    }

    /// A target that is busy for a while, with less than a buffer waiting for it, is
    /// in nobody's way.
    #[tokio::test]
    async fn a_pausing_target_is_waited_for() {
        let srv = Server::start().await;
        let (mut w, mut r) = srv.connect(SessionMode::HttpProxy).await;
        let (listener, addr) = target().await;
        w.send(&Frame::StreamOpen { id: 1, target: addr }).await.unwrap();
        let (mut s, _) = listener.accept().await.unwrap();
        let data = pattern(3 << 20);
        for chunk in data.chunks(16384) {
            w.send(&Frame::StreamData { id: 1, data: chunk.to_vec() }).await.unwrap();
        }
        tokio::time::sleep(HELD_UP_LIMIT + LINGER_LIMIT + Duration::from_secs(1)).await;
        w.send(&Frame::Ping).await.unwrap();
        assert!(matches!(next(&mut r).await, Frame::Pong));
        let mut got = vec![0; data.len()];
        tokio::time::timeout(T, s.read_exact(&mut got)).await.unwrap().unwrap();
        assert!(got == data);
    }

    /// Desktop clients don't answer when the target closes first.
    #[tokio::test]
    async fn a_stream_closed_by_the_target_is_released() {
        let srv = Server::start().await;
        let (mut w, mut r) = srv.connect(SessionMode::HttpProxy).await;
        let (listener, addr) = target().await;
        w.send(&Frame::StreamOpen { id: 1, target: addr }).await.unwrap();
        let (mut s, _) = listener.accept().await.unwrap();
        s.shutdown().await.unwrap();
        assert!(matches!(next_event(&mut r).await, Frame::StreamClose { id: 1, error: None }));
        // Still open for what the client had already sent...
        w.send(&Frame::StreamData { id: 1, data: b"late".to_vec() }).await.unwrap();
        let mut got = Vec::new();
        // ...then the server lets go.
        tokio::time::timeout(T, s.read_to_end(&mut got)).await.expect("the server kept the connection").unwrap();
        assert_eq!(got, b"late");
    }

    /// The target ends its answer early, then neither reads nor closes.
    #[tokio::test]
    async fn a_half_closed_stuck_target_is_released() {
        let srv = Server::start().await;
        let (mut w, mut r) = srv.connect(SessionMode::HttpProxy).await;
        let (listener, addr) = target().await;
        w.send(&Frame::StreamOpen { id: 1, target: addr }).await.unwrap();
        let (mut s, _) = listener.accept().await.unwrap();
        s.shutdown().await.unwrap();
        for _ in 0..240 {
            w.send(&Frame::StreamData { id: 1, data: vec![0; 16384] }).await.unwrap();
        }
        assert!(matches!(next_event(&mut r).await, Frame::StreamClose { id: 1, error: None }));
        tokio::time::sleep(LINGER_LIMIT * 2).await;
        let mut got = Vec::new();
        let _ = tokio::time::timeout(T, s.read_to_end(&mut got)).await.expect("the server kept the connection");
        assert!(got.len() < 240 * 16384);
    }

    /// Also after the client has left, when nothing is pushed any more.
    #[tokio::test]
    async fn a_stuck_target_is_released_after_the_session_ended() {
        let srv = Server::start().await;
        let (mut w, r) = srv.connect(SessionMode::HttpProxy).await;
        let (listener, addr) = target().await;
        w.send(&Frame::StreamOpen { id: 1, target: addr }).await.unwrap();
        let (mut s, _) = listener.accept().await.unwrap();
        for _ in 0..200 {
            w.send(&Frame::StreamData { id: 1, data: vec![0; 16384] }).await.unwrap();
        }
        drop((w, r));
        tokio::time::sleep(LINGER_LIMIT * 2).await;
        let mut got = Vec::new();
        let _ = tokio::time::timeout(T, s.read_to_end(&mut got)).await.expect("the server kept the connection");
        assert!(got.len() < 200 * 16384);
    }

    /// A chain through the peer's own VPN server opens a relay session beside it.
    #[tokio::test]
    async fn a_relay_session_leaves_the_vpn_route_alone() {
        let srv = Server::start().await;
        let (_vpn_w, mut vpn_r) = srv.connect(SessionMode::Vpn).await;
        let relay = srv.connect(SessionMode::HttpProxy).await;
        assert!(srv.state.router.deliver(srv.ip, Frame::Packet(vec![1])));
        assert!(matches!(next(&mut vpn_r).await, Frame::Packet(p) if p == [1]));
        drop(relay);
        srv.wait_closed(1).await;
        assert!(srv.state.router.deliver(srv.ip, Frame::Packet(vec![2])));
        assert!(matches!(next(&mut vpn_r).await, Frame::Packet(p) if p == [2]));
    }

    /// Whichever of a peer's sessions ends, the remaining one takes over.
    #[test]
    fn a_peer_stays_online_until_its_last_session_ends() {
        let router = Router::default();
        let (ip, ip6) = (Ipv4Addr::new(10, 66, 0, 2), "fd66::2".parse().unwrap());
        let add = |mode, down| {
            let (tx, rx) = mpsc::channel(1);
            let info = Online { name: "p".into(), mode, addr: String::new(), vpn_member: false, ip6: Some(ip6) };
            let counters = Arc::new(Counters { up: 0.into(), down: AtomicU64::new(down) });
            router.register(ip, Some(ip6), tx.clone(), info, "t".into(), counters);
            (tx, rx)
        };
        let mode = || router.online().first().map(|(_, o)| o.mode);
        let (vpn, mut vpn_rx) = add(SessionMode::Vpn, 1);
        let (http, _http_rx) = add(SessionMode::HttpProxy, 10);
        assert_eq!((mode(), router.live()[0].down), (Some(SessionMode::Vpn), 11));
        assert!(router.deliver6(ip6, Frame::Ping) && vpn_rx.try_recv().is_ok());
        let (newer, mut newer_rx) = add(SessionMode::GlobalProxy, 100);
        assert!(router.deliver(ip, Frame::Ping) && newer_rx.try_recv().is_ok());
        router.unregister(ip, &newer);
        assert!(router.deliver(ip, Frame::Ping) && vpn_rx.try_recv().is_ok());
        router.unregister(ip, &vpn);
        assert_eq!((mode(), router.live().len()), (Some(SessionMode::HttpProxy), 1));
        router.unregister(ip, &http);
        assert!(mode().is_none() && !router.deliver6(ip6, Frame::Ping));
    }

    /// The target answers early and hangs up while the client is still sending.
    #[tokio::test]
    async fn the_client_learns_that_the_target_hung_up() {
        let srv = Server::start().await;
        let (mut w, mut r) = srv.connect(SessionMode::HttpProxy).await;
        let (listener, addr) = target().await;
        w.send(&Frame::StreamOpen { id: 1, target: addr }).await.unwrap();
        let (mut s, _) = listener.accept().await.unwrap();
        s.write_all(b"413").await.unwrap();
        assert!(matches!(next_event(&mut r).await, Frame::StreamData { data, .. } if data == b"413"));
        let sender = tokio::spawn(async move {
            for _ in 0..200 {
                w.send(&Frame::StreamData { id: 1, data: vec![0; 16384] }).await.unwrap();
                tokio::time::sleep(Duration::from_millis(1)).await;
            }
            w
        });
        tokio::time::sleep(Duration::from_millis(20)).await;
        drop(s); // unread data pending: this resets the connection
        assert!(matches!(next_event(&mut r).await, Frame::StreamClose { id: 1, .. }));
        sender.await.unwrap();
    }

    /// What a client sent before closing still gets delivered.
    #[tokio::test]
    async fn closing_a_stream_flushes_it_first() {
        let srv = Server::start().await;
        let (mut w, _r) = srv.connect(SessionMode::HttpProxy).await;
        let (listener, addr) = target().await;
        w.send(&Frame::StreamOpen { id: 1, target: addr }).await.unwrap();
        w.send(&Frame::StreamData { id: 1, data: b"last words".to_vec() }).await.unwrap();
        w.send(&Frame::StreamClose { id: 1, error: None }).await.unwrap();
        let mut got = Vec::new();
        let (mut s, _) = listener.accept().await.unwrap();
        tokio::time::timeout(T, s.read_to_end(&mut got)).await.unwrap().unwrap();
        assert_eq!(got, b"last words");
    }
}
