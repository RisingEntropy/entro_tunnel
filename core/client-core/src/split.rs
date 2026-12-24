//! Per-app split tunnelling, "exclude" mode (macOS + Windows).
//!
//! In global-proxy mode every packet enters the TUN. For each new flow the
//! [`Splitter`] asks the OS which program owns the local socket. Flows of the
//! configured programs are taken out here and relayed from this machine over the
//! physical NIC; all other packets go on to the server untouched.
//!
//! * **TCP** — the real connection is dialed *before* the program's SYN is
//!   answered, so an unreachable destination looks unreachable to the program (it
//!   can then try another address). Once up, a userspace TCP stack ([`ipstack`])
//!   terminates the program's side and the two are spliced.
//! * **UDP** — a plain NAT: one physical socket per program socket, whatever the
//!   destination, and replies from anyone are accepted. Calls and games need that.
//!
//! Anything that cannot be attributed (ICMP, fragments, connections that were
//! already open, sockets closed before we looked) stays in the tunnel. So does what
//! only makes sense there: the VPN's own subnet, and queries to the DNS servers the
//! tunnel set up (mostly made by the OS resolver, on every program's behalf).

use crate::procs::{self, Owners, Proto};
use crate::tun::TunDevice;
use entrotunnel_core::protocol::Welcome;
use entrotunnel_core::{Error, Result};
use etherparse::PacketBuilder;
use ipstack::{IpStack, IpStackConfig, IpStackStream, TcpConfig};
use std::collections::{HashMap, HashSet};
use std::io;
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr, SocketAddr};
use std::num::NonZeroU32;
use std::path::PathBuf;
use std::pin::Pin;
use std::sync::atomic::{AtomicBool, AtomicU32, AtomicU8, Ordering};
use std::sync::{Arc, Mutex};
use std::task::{Context, Poll};
use std::time::{Duration, Instant};
use tokio::io::{AsyncRead, AsyncReadExt, AsyncWrite, AsyncWriteExt, ReadBuf};
use tokio::net::{TcpSocket, TcpStream, UdpSocket};
use tokio::sync::mpsc;
use tokio::task::JoinHandle;
use tokio_util::sync::{CancellationToken, DropGuard, PollSender};
use tracing::{debug, info, warn};

const DIAL_TIMEOUT: Duration = Duration::from_secs(20);
/// Idle connections are the program's business; this only reaps the abandoned.
const TCP_IDLE: Duration = Duration::from_secs(2 * 3600);
/// Late packets of a finished connection still belong to it for this long.
const TCP_LINGER: Duration = Duration::from_secs(60);
/// A program that closed its side does not wait forever for a silent server.
const TCP_HALF_CLOSED: Duration = Duration::from_secs(180);
/// The program's own keepalives end at our stack; these keep NATs on the real path
/// open and notice a dead server.
const TCP_KEEPALIVE: (Duration, Duration) = (Duration::from_secs(45), Duration::from_secs(15));
const UDP_IDLE: Duration = Duration::from_secs(120);
/// Ports get reused, so ask again now and then who owns one.
const UDP_RECHECK: Duration = Duration::from_secs(5);
/// Same, when the OS could not say: it may just not know the socket yet.
const UDP_RETRY: Duration = Duration::from_secs(1);
const PRUNE_EVERY: Duration = Duration::from_secs(30);
const QUEUE: usize = 4096;
const TCP_BUFFER: usize = 65535;

type Lookup = Box<dyn FnMut(Proto, SocketAddr, SocketAddr) -> Vec<PathBuf> + Send>;

/// Bring up splitting for `apps`, or `None` if it is not needed or possible.
/// Call before the tunnel's routes are installed: that is when the OS can still
/// say which NIC leads to the internet. The returned task holds the TUN and ends
/// once the splitter is dropped.
pub(crate) async fn start(
    apps: &[String],
    welcome: &Welcome,
    tun: &Arc<TunDevice>,
) -> Option<(Splitter, JoinHandle<()>)> {
    if apps.is_empty() {
        return None;
    }
    let (nic, way_out) = match physical_nic().await {
        Ok(found) => found,
        Err(e) => {
            warn!("split tunnelling is off, all programs use the tunnel: {e}");
            return None;
        }
    };
    let (out, mut packets) = mpsc::channel::<Vec<u8>>(QUEUE);
    let mut owners = Owners::default();
    let lookup = Box::new(move |proto, local, remote| owners.of(proto, local, remote));
    let mut splitter = Splitter::new(resolved(apps), welcome.mtu, nic, out, lookup);
    splitter.inside = Inside::of(welcome);
    splitter._way_out = way_out;
    let (tun, end) = (tun.clone(), splitter.end.clone());
    let writer = tokio::spawn(async move {
        end.run_until_cancelled(async {
            while let Some(pkt) = packets.recv().await {
                let _ = tun.send(&pkt).await;
            }
        })
        .await;
    });
    Some((splitter, writer))
}

/// `apps`, plus where links among them lead: Windows reports running programs by
/// their real path (Scoop's `current` folder is a junction). On macOS
/// [`procs::matches`] sees to that itself.
fn resolved(apps: &[String]) -> Vec<String> {
    let mut all = apps.to_vec();
    if cfg!(windows) {
        // Not network shares: a dead one would hold up the connection.
        for app in apps.iter().filter(|a| !a.starts_with(r"\\")) {
            if let Ok(real) = std::fs::canonicalize(app) {
                all.push(real.to_string_lossy().into_owned());
            }
        }
    }
    all
}

/// Destinations that exist only inside the tunnel.
#[derive(Default)]
struct Inside {
    subnets: Vec<ipnet::IpNet>,
    dns: Vec<IpAddr>,
}

impl Inside {
    fn of(w: &Welcome) -> Self {
        let v4 = ipnet::IpNet::new(w.assigned_ip.into(), w.prefix_len).ok();
        let v6 = w.assigned_ip6.and_then(|ip| ipnet::IpNet::new(ip.into(), w.prefix6.max(1)).ok());
        Inside {
            subnets: v4.into_iter().chain(v6).collect(),
            dns: w.dns.iter().map(|&ip| ip.into()).chain(w.dns6.iter().map(|&ip| ip.into())).collect(),
        }
    }
    fn has(&self, dst: SocketAddr) -> bool {
        self.subnets.iter().any(|n| n.contains(&dst.ip())) || (dst.port() == 53 && self.dns.contains(&dst.ip()))
    }
}

pub(crate) struct Splitter {
    apps: Vec<String>,
    lookup: Lookup,
    nic: NonZeroU32,
    mtu: u16,
    /// Packets for the TUN, i.e. towards the programs.
    out: mpsc::Sender<Vec<u8>>,
    /// Packets for the TCP stack.
    stack: mpsc::Sender<Vec<u8>>,
    /// Dialed connections waiting for the stack to finish the program's handshake.
    dialed: Dialed,
    tcp: HashMap<(SocketAddr, SocketAddr), TcpFlow>,
    udp: HashMap<SocketAddr, UdpFlow>,
    announced: HashSet<PathBuf>,
    pruned: Instant,
    inside: Inside,
    end: CancellationToken,
    _end: DropGuard,
    _way_out: WayOut,
}

type Dialed = Arc<Mutex<HashMap<(SocketAddr, SocketAddr), (TcpStream, Arc<TcpState>)>>>;

/// A bypassing TCP connection. Tunnelled ones are not tracked.
struct TcpFlow {
    state: Arc<TcpState>,
    seen: Instant,
}

/// Shared between the packet side and the relay of a connection.
#[derive(Default)]
struct TcpState {
    /// `DIALING` → `OPEN` → `DONE` or `BROKEN`.
    phase: AtomicU8,
    /// The sequence number after the program's last packet, and what that packet
    /// acknowledged: what a valid reset in either direction has to carry.
    next: AtomicU32,
    acked: AtomicU32,
    /// The program reset the connection.
    aborted: CancellationToken,
}
const DIALING: u8 = 0;
const OPEN: u8 = 1;
const DONE: u8 = 2;
/// The direct side failed: whatever the program still sends is answered by a reset.
const BROKEN: u8 = 3;

impl TcpState {
    fn phase(&self) -> u8 {
        self.phase.load(Ordering::Acquire)
    }
    fn set(&self, phase: u8) {
        self.phase.store(phase, Ordering::Release);
    }
}

struct UdpFlow {
    /// `None`: this program uses the tunnel.
    nat: Option<Nat>,
    seen: Instant,
    /// When to look up the owner again.
    recheck: Instant,
}

struct Nat {
    socket: Arc<UdpSocket>,
    /// Stops the receive loop when the flow is dropped.
    _end: DropGuard,
}

impl Splitter {
    fn new(apps: Vec<String>, mtu: u16, nic: NonZeroU32, out: mpsc::Sender<Vec<u8>>, lookup: Lookup) -> Self {
        let end = CancellationToken::new();
        let (stack, stack_rx) = mpsc::channel(QUEUE);
        let dialed = Dialed::default();
        let device = Device { rx: stack_rx, tx: PollSender::new(out.clone()) };
        let relays = Relays { dialed: dialed.clone(), stack: stack.clone(), out: out.clone(), end: end.clone() };
        tokio::spawn(end.clone().run_until_cancelled_owned(run_stack(device, mtu, relays)));
        Splitter {
            apps,
            lookup,
            nic,
            mtu,
            out,
            stack,
            dialed,
            tcp: HashMap::new(),
            udp: HashMap::new(),
            announced: HashSet::new(),
            pruned: Instant::now(),
            inside: Inside::default(),
            _end: end.clone().drop_guard(),
            end,
            _way_out: WayOut::default(),
        }
    }

    /// Check, once the tunnel's routes are in place, that the physical NIC still
    /// leads out. If not, better no split tunnelling than cutting programs off.
    pub(crate) fn verify(&self) -> bool {
        let peer: SocketAddr = (Ipv4Addr::new(1, 1, 1, 1), 53).into();
        // Connecting a UDP socket looks up the route and sends nothing.
        let route = direct_socket(self.nic, peer, socket2::Type::DGRAM).and_then(|s| s.connect(&peer.into()));
        match &route {
            Ok(()) => info!(apps = self.apps.len(), "split tunnelling on: the chosen programs bypass the tunnel"),
            Err(e) => warn!("split tunnelling is off, all programs use the tunnel: no direct way out: {e}"),
        }
        route.is_ok()
    }

    /// Offer a packet read from the TUN. `true`: it belongs to a bypassing program
    /// and has been dealt with; `false`: send it through the tunnel.
    pub(crate) fn take(&mut self, pkt: &[u8]) -> bool {
        let Some(p) = Parsed::of(pkt) else { return false };
        if self.inside.has(p.dst) {
            return false;
        }
        self.prune();
        match p.proto {
            Proto::Tcp => self.take_tcp(&p, pkt),
            Proto::Udp => self.take_udp(&p),
        }
    }

    /// Whether the packet's program bypasses the tunnel; `None` if unknown.
    fn bypasses(&mut self, p: &Parsed) -> Option<bool> {
        let owners = (self.lookup)(p.proto, p.src, p.dst);
        let hit = owners.iter().find(|exe| self.apps.iter().any(|app| procs::matches(app, exe)));
        if let Some(exe) = hit {
            if self.announced.insert(exe.clone()) {
                info!("bypassing the tunnel: {}", exe.display());
            }
        }
        (!owners.is_empty()).then_some(hit.is_some())
    }

    fn take_tcp(&mut self, p: &Parsed, pkt: &[u8]) -> bool {
        let key = (p.src, p.dst);
        if let Some(flow) = self.tcp.get_mut(&key) {
            flow.seen = Instant::now();
            let (state, phase) = (&flow.state, flow.state.phase());
            // A SYN after the end is a new connection; one while dialing is a resend.
            if phase == DIALING {
                return true;
            }
            if !p.syn || phase == OPEN {
                state.next.store(p.next_seq(), Ordering::Release);
                state.acked.store(p.ack, Ordering::Release);
                if phase == BROKEN {
                    if !p.rst {
                        let _ = self.out.try_send(p.answer_reset(p.ack));
                    }
                    return true;
                }
                if p.rst {
                    state.aborted.cancel();
                    state.set(DONE);
                }
                // If the queue is full, dropping is right: TCP will resend.
                let _ = self.stack.try_send(pkt.to_vec());
                return true;
            }
        } else if !p.syn {
            return false;
        }
        if self.bypasses(p) != Some(true) {
            self.tcp.remove(&key);
            return false;
        }

        let state = Arc::new(TcpState::default());
        self.tcp.insert(key, TcpFlow { state: state.clone(), seen: Instant::now() });
        let (nic, dst, syn) = (self.nic, p.dst, pkt.to_vec());
        let (dialed, stack, out) = (self.dialed.clone(), self.stack.clone(), self.out.clone());
        let reset = p.refuse();
        tokio::spawn(self.end.clone().run_until_cancelled_owned(async move {
            match dial(nic, dst).await {
                Ok(conn) => {
                    dialed.lock().unwrap().insert(key, (conn, state.clone()));
                    state.set(OPEN);
                    let _ = stack.send(syn).await;
                }
                Err(e) => {
                    debug!("direct connection to {dst}: {e}");
                    state.set(DONE);
                    let _ = out.send(reset).await;
                }
            }
        }));
        true
    }

    fn take_udp(&mut self, p: &Parsed) -> bool {
        let now = Instant::now();
        if self.udp.get(&p.src).is_none_or(|f| now >= f.recheck) {
            let answer = self.bypasses(p);
            let recheck = now + if answer.is_some() { UDP_RECHECK } else { UDP_RETRY };
            match (self.udp.get_mut(&p.src), answer) {
                // Nothing new, or no telling: leave a working flow alone.
                (Some(f), None) => f.recheck = recheck,
                (Some(f), Some(bypass)) if bypass == f.nat.is_some() => f.recheck = recheck,
                _ => {
                    let nat = match answer {
                        Some(true) => match self.open_nat(p.src) {
                            Ok(nat) => Some(nat),
                            Err(e) => {
                                // Not into the tunnel: the user asked for this program not to be.
                                debug!("direct UDP socket: {e}");
                                return true;
                            }
                        },
                        _ => None,
                    };
                    self.udp.insert(p.src, UdpFlow { nat, seen: now, recheck });
                }
            }
        }
        let Some(flow) = self.udp.get_mut(&p.src) else { return false };
        flow.seen = now;
        let Some(nat) = &flow.nat else { return false };
        // Straight to the (non-blocking) socket: tokio's `try_send_to` refuses until
        // the reactor has polled a new socket, which would lose the first datagram.
        if let Err(e) = socket2::SockRef::from(&*nat.socket).send_to(p.payload, &p.dst.into()) {
            debug!("direct UDP to {}: {e}", p.dst);
        }
        true
    }

    fn open_nat(&self, program: SocketAddr) -> io::Result<Nat> {
        let socket = Arc::new(UdpSocket::from_std(direct_socket(self.nic, program, socket2::Type::DGRAM)?.into())?);
        let end = self.end.child_token();
        let (rx, out, mtu) = (socket.clone(), self.out.clone(), self.mtu);
        tokio::spawn(end.clone().run_until_cancelled_owned(async move {
            let mut buf = vec![0u8; 65535];
            loop {
                match rx.recv_from(&mut buf).await {
                    Ok((n, from)) => {
                        // Like any lossy link; there is no one to fragment it for us.
                        if let Some(pkt) = udp_packet(from, program, &buf[..n]).filter(|p| p.len() <= mtu as usize) {
                            let _ = out.try_send(pkt);
                        }
                    }
                    // Windows: some peer's port is closed. Says nothing about the others.
                    Err(e) if e.kind() == io::ErrorKind::ConnectionReset => {}
                    Err(e) => {
                        debug!("direct UDP receive: {e}");
                        tokio::time::sleep(Duration::from_millis(20)).await;
                    }
                }
            }
        }));
        Ok(Nat { socket, _end: end.drop_guard() })
    }

    fn prune(&mut self) {
        if self.pruned.elapsed() < PRUNE_EVERY {
            return;
        }
        self.pruned = Instant::now();
        self.udp.retain(|_, f| f.seen.elapsed() < UDP_IDLE);
        self.tcp.retain(|_, f| {
            let ended = matches!(f.state.phase(), DONE | BROKEN);
            let limit = if ended { TCP_LINGER } else { TCP_IDLE + TCP_LINGER };
            f.seen.elapsed() < limit
        });
        // Programs that gave up between our dial and their handshake.
        let tcp = &mut self.tcp;
        self.dialed.lock().unwrap().retain(|key, _| match tcp.get(key) {
            Some(f) if f.seen.elapsed() < TCP_LINGER => true,
            _ => {
                tcp.remove(key);
                false
            }
        });
    }
}

struct Relays {
    dialed: Dialed,
    stack: mpsc::Sender<Vec<u8>>,
    out: mpsc::Sender<Vec<u8>>,
    end: CancellationToken,
}

/// Terminate the programs' connections and join each to its dialed twin.
async fn run_stack(device: Device, mtu: u16, relays: Relays) {
    let mut tcp = TcpConfig::default();
    tcp.timeout = TCP_IDLE;
    tcp.max_unacked_bytes = TCP_BUFFER as u32;
    tcp.read_buffer_size = TCP_BUFFER;
    // Without it programs fall back to 536-byte segments. 60 = IPv6 + TCP headers.
    tcp.options = Some(vec![ipstack::TcpOptions::MaximumSegmentSize(mtu.saturating_sub(60))]);
    let mut config = IpStackConfig::default();
    config.mtu_unchecked(mtu).with_tcp_config(tcp);
    let mut stack = IpStack::new(config, device);
    loop {
        let mut program = match stack.accept().await {
            Ok(IpStackStream::Tcp(s)) => s,
            Ok(_) => continue,
            Err(e) => {
                warn!("split tunnelling: TCP stack stopped: {e}");
                return;
            }
        };
        let (src, dst) = (program.local_addr(), program.peer_addr());
        let Some((mut direct, state)) = relays.dialed.lock().unwrap().remove(&(src, dst)) else { continue };
        let (to_stack, out) = (relays.stack.clone(), relays.out.clone());
        tokio::spawn(relays.end.clone().run_until_cancelled_owned(async move {
            let ended = tokio::select! {
                biased;
                _ = state.aborted.cancelled() => Err(io::ErrorKind::ConnectionAborted.into()),
                r = relay(&mut program, &mut direct) => r,
            };
            let Err(e) = ended else { return state.set(DONE) };
            debug!("direct connection to {dst}: {e}");
            // An error on one side is an error on the other, not a normal close.
            let _ = socket2::SockRef::from(&direct).set_linger(Some(Duration::ZERO));
            if !state.aborted.is_cancelled() {
                state.set(BROKEN);
                let (next, acked) = (state.next.load(Ordering::Acquire), state.acked.load(Ordering::Acquire));
                let _ = out.send(tcp_reset(dst, src, acked, next)).await;
                // The stack cannot abort a connection, only be told that it was.
                let _ = to_stack.send(tcp_reset(src, dst, next, acked)).await;
            }
        }));
    }
}

/// Copy both ways until both are finished, or one fails.
async fn relay<P: AsyncRead + AsyncWrite + Unpin>(program: &mut P, direct: &mut TcpStream) -> io::Result<()> {
    let (mut from_program, mut to_program) = tokio::io::split(program);
    let (mut from_server, mut to_server) = direct.split();
    let program_done = AtomicBool::new(false);
    let up = async {
        let mut buf = vec![0u8; TCP_BUFFER];
        loop {
            match from_program.read(&mut buf).await? {
                0 => break,
                n => to_server.write_all(&buf[..n]).await?,
            }
        }
        program_done.store(true, Ordering::Release);
        // Already gone if the server closed first.
        let _ = to_server.shutdown().await;
        Ok(())
    };
    let down = async {
        let mut buf = vec![0u8; TCP_BUFFER];
        loop {
            match tokio::time::timeout(TCP_HALF_CLOSED, from_server.read(&mut buf)).await {
                Ok(Ok(0)) => break,
                Ok(Ok(n)) => to_program.write_all(&buf[..n]).await?,
                Ok(Err(e)) => return Err(e),
                Err(_) if program_done.load(Ordering::Acquire) => return Err(io::ErrorKind::TimedOut.into()),
                Err(_) => {}
            }
        }
        to_program.shutdown().await
    };
    tokio::try_join!(up, down).map(|_| ())
}

/// The TCP stack's "network card": whole packets over channels.
struct Device {
    rx: mpsc::Receiver<Vec<u8>>,
    tx: PollSender<Vec<u8>>,
}

impl AsyncRead for Device {
    fn poll_read(mut self: Pin<&mut Self>, cx: &mut Context<'_>, buf: &mut ReadBuf<'_>) -> Poll<io::Result<()>> {
        loop {
            match std::task::ready!(self.rx.poll_recv(cx)) {
                Some(pkt) if pkt.len() <= buf.remaining() => buf.put_slice(&pkt),
                Some(_) => continue, // larger than the MTU: not from our TUN
                None => {}
            }
            return Poll::Ready(Ok(()));
        }
    }
}

impl AsyncWrite for Device {
    fn poll_write(mut self: Pin<&mut Self>, cx: &mut Context<'_>, buf: &[u8]) -> Poll<io::Result<usize>> {
        let closed = |_| io::Error::from(io::ErrorKind::BrokenPipe);
        std::task::ready!(self.tx.poll_reserve(cx)).map_err(closed)?;
        self.tx.send_item(buf.to_vec()).map_err(closed)?;
        Poll::Ready(Ok(buf.len()))
    }
    fn poll_flush(self: Pin<&mut Self>, _: &mut Context<'_>) -> Poll<io::Result<()>> {
        Poll::Ready(Ok(()))
    }
    fn poll_shutdown(self: Pin<&mut Self>, _: &mut Context<'_>) -> Poll<io::Result<()>> {
        Poll::Ready(Ok(()))
    }
}

// ---- packets -------------------------------------------------------------------

struct Parsed<'a> {
    proto: Proto,
    src: SocketAddr,
    dst: SocketAddr,
    /// Opens a connection (SYN without ACK).
    syn: bool,
    rst: bool,
    /// Takes up a sequence number besides the data.
    fin: bool,
    seq: u32,
    ack: u32,
    /// TCP data length.
    len: u32,
    /// UDP payload (empty for TCP).
    payload: &'a [u8],
}

impl<'a> Parsed<'a> {
    /// `None` for anything but unfragmented TCP / UDP.
    fn of(pkt: &'a [u8]) -> Option<Self> {
        let (number, src, dst, body): (u8, IpAddr, IpAddr, &[u8]) = match pkt.first()? >> 4 {
            4 => {
                let head = pkt.get(..20)?;
                let fragment = u16::from_be_bytes([head[6], head[7]]) & 0x3fff; // MF + offset
                if fragment != 0 {
                    return None;
                }
                let total = u16::from_be_bytes([head[2], head[3]]) as usize;
                let addr = |i: usize| Ipv4Addr::new(head[i], head[i + 1], head[i + 2], head[i + 3]).into();
                (head[9], addr(12), addr(16), pkt.get((head[0] & 15) as usize * 4..total)?)
            }
            6 => {
                let head = pkt.get(..40)?;
                let addr = |i: usize| Ipv6Addr::from(<[u8; 16]>::try_from(&head[i..i + 16]).unwrap()).into();
                let len = u16::from_be_bytes([head[4], head[5]]) as usize;
                (head[6], addr(8), addr(24), pkt.get(40..40 + len)?)
            }
            _ => return None,
        };
        let port = |i: usize| Some(u16::from_be_bytes([*body.get(i)?, *body.get(i + 1)?]));
        let (src, dst) = (SocketAddr::new(src, port(0)?), SocketAddr::new(dst, port(2)?));
        match number {
            6 => {
                let flags = *body.get(13)?;
                let number = |i: usize| Some(u32::from_be_bytes(body.get(i..i + 4)?.try_into().ok()?));
                let len = body.len().checked_sub((*body.get(12)? >> 4) as usize * 4)? as u32;
                Some(Parsed {
                    proto: Proto::Tcp,
                    src,
                    dst,
                    syn: flags & 0x12 == 0x02,
                    rst: flags & 0x04 != 0,
                    fin: flags & 0x01 != 0,
                    seq: number(4)?,
                    ack: number(8)?,
                    len,
                    payload: &[],
                })
            }
            17 => Some(Parsed {
                proto: Proto::Udp,
                src,
                dst,
                syn: false,
                rst: false,
                fin: false,
                seq: 0,
                ack: 0,
                len: 0,
                payload: body.get(8..)?,
            }),
            _ => None,
        }
    }

    /// The sequence number that follows this segment.
    fn next_seq(&self) -> u32 {
        self.seq.wrapping_add(self.len).wrapping_add(self.syn as u32 + self.fin as u32)
    }

    /// "Connection refused" in answer to a SYN.
    fn refuse(&self) -> Vec<u8> {
        self.answer_reset(0)
    }

    fn answer_reset(&self, seq: u32) -> Vec<u8> {
        tcp_reset(self.dst, self.src, seq, self.next_seq())
    }
}

fn tcp_reset(from: SocketAddr, to: SocketAddr, seq: u32, ack: u32) -> Vec<u8> {
    let mut pkt = Vec::new();
    if let Some(ip) = ip_header(from.ip(), to.ip()) {
        let _ = ip.tcp(from.port(), to.port(), seq, 0).rst().ack(ack).write(&mut pkt, &[]);
    }
    pkt
}

fn ip_header(from: IpAddr, to: IpAddr) -> Option<etherparse::PacketBuilderStep<etherparse::IpHeaders>> {
    match (from, to) {
        (IpAddr::V4(a), IpAddr::V4(b)) => Some(PacketBuilder::ipv4(a.octets(), b.octets(), 64)),
        (IpAddr::V6(a), IpAddr::V6(b)) => Some(PacketBuilder::ipv6(a.octets(), b.octets(), 64)),
        _ => None,
    }
}

fn udp_packet(from: SocketAddr, to: SocketAddr, payload: &[u8]) -> Option<Vec<u8>> {
    let mut pkt = Vec::with_capacity(payload.len() + 48);
    ip_header(from.ip(), to.ip())?.udp(from.port(), to.port()).write(&mut pkt, payload).ok()?;
    Some(pkt)
}

// ---- the physical NIC ------------------------------------------------------------

async fn dial(nic: NonZeroU32, dst: SocketAddr) -> io::Result<TcpStream> {
    let socket = TcpSocket::from_std_stream(direct_socket(nic, dst, socket2::Type::STREAM)?.into());
    let conn = tokio::time::timeout(DIAL_TIMEOUT, socket.connect(dst))
        .await
        .unwrap_or_else(|_| Err(io::ErrorKind::TimedOut.into()))?;
    let _ = conn.set_nodelay(true);
    let keepalive = socket2::TcpKeepalive::new().with_time(TCP_KEEPALIVE.0).with_interval(TCP_KEEPALIVE.1);
    let _ = socket2::SockRef::from(&conn).set_tcp_keepalive(&keepalive);
    Ok(conn)
}

/// A socket of `like`'s address family that uses `nic` whatever the routing table
/// says. Never returns an unbound one: its traffic would loop into the TUN.
fn direct_socket(nic: NonZeroU32, like: SocketAddr, kind: socket2::Type) -> io::Result<socket2::Socket> {
    let socket = socket2::Socket::new(socket2::Domain::for_address(like), kind, None)?;
    socket.set_nonblocking(true)?;
    bind_nic(&socket, nic, like.is_ipv4())?;
    if kind == socket2::Type::DGRAM {
        let any: IpAddr = if like.is_ipv4() { Ipv4Addr::UNSPECIFIED.into() } else { Ipv6Addr::UNSPECIFIED.into() };
        socket.bind(&SocketAddr::new(any, 0).into())?;
        // One socket carries all of a program socket's peers; best effort.
        let _ = socket.set_recv_buffer_size(1 << 20);
    }
    Ok(socket)
}

#[cfg(target_os = "macos")]
fn bind_nic(socket: &socket2::Socket, nic: NonZeroU32, v4: bool) -> io::Result<()> {
    if v4 {
        socket.bind_device_by_index_v4(Some(nic))
    } else {
        socket.bind_device_by_index_v6(Some(nic))
    }
}

#[cfg(windows)]
fn bind_nic(socket: &socket2::Socket, nic: NonZeroU32, v4: bool) -> io::Result<()> {
    use std::os::windows::io::AsRawSocket;
    use windows_sys::Win32::Networking::WinSock as ws;
    // The IPv4 option takes the index in network byte order, the IPv6 one does not.
    let (level, option, index) = if v4 {
        (ws::IPPROTO_IP, ws::IP_UNICAST_IF, nic.get().to_be())
    } else {
        (ws::IPPROTO_IPV6, ws::IPV6_UNICAST_IF, nic.get())
    };
    let value = index.to_ne_bytes();
    // SAFETY: a live socket and a 4-byte option value.
    let r = unsafe { ws::setsockopt(socket.as_raw_socket() as ws::SOCKET, level, option, value.as_ptr(), 4) };
    if r == 0 { Ok(()) } else { Err(io::Error::from_raw_os_error(unsafe { ws::WSAGetLastError() })) }
}

/// Keeps the physical NIC usable for sockets bound to it, until dropped.
///
/// Once the tunnel's more specific routes exist, macOS finds no route at all for
/// such sockets: the ordinary default route is not "scoped" to the NIC. This holds
/// one that is. Other programs that bind to the NIC (or its address) by themselves
/// get to use it too; without it they would have no connection while the tunnel is
/// up. Windows needs nothing of the kind.
#[derive(Default)]
struct WayOut(#[cfg(target_os = "macos")] Vec<Vec<String>>);

#[cfg(target_os = "macos")]
impl Drop for WayOut {
    fn drop(&mut self) {
        for args in &self.0 {
            let _ = std::process::Command::new(ROUTE).args(args).output();
        }
    }
}

#[cfg(target_os = "macos")]
const ROUTE: &str = "/sbin/route";

/// `route`'s output. Its exit code says nothing: it is 0 even for a failure.
#[cfg(target_os = "macos")]
async fn route(args: &[&str]) -> io::Result<String> {
    let out = tokio::process::Command::new(ROUTE).arg("-n").args(args).output().await?;
    Ok(String::from_utf8_lossy(&out.stdout).into_owned())
}

#[cfg(target_os = "macos")]
fn field<'a>(route: &'a str, name: &str) -> Option<&'a str> {
    route.lines().find_map(|l| l.trim().strip_prefix(name)).map(str::trim)
}

#[cfg(target_os = "macos")]
impl WayOut {
    async fn add(&mut self, family: &str) -> io::Result<()> {
        let default = route(&["get", family, "default"]).await?;
        let (Some(gateway), Some(nic)) = (field(&default, "gateway:"), field(&default, "interface:")) else {
            return Ok(()); // no such connectivity
        };
        let scoped = |r: &str| field(r, "flags:").is_some_and(|f| f.contains("IFSCOPE"));
        let get = ["get", family, "default", "-ifscope", nic];
        // Left over from a crash, possibly with another network's gateway. Checked
        // first, so that this can never touch the ordinary default route.
        if scoped(&route(&get).await?) {
            route(&["delete", family, "default", "-ifscope", nic]).await?;
        }
        route(&["add", family, "default", gateway, "-ifscope", nic]).await?;
        if scoped(&route(&get).await?) {
            self.0.push(["-n", "delete", family, "default", "-ifscope", nic].map(String::from).to_vec());
        }
        Ok(())
    }
}

/// The NIC that currently leads to the internet, prepared for direct sockets.
#[cfg(target_os = "macos")]
async fn physical_nic() -> Result<(NonZeroU32, WayOut)> {
    let default = route(&["get", "default"]).await?;
    let name = field(&default, "interface:")
        .and_then(|n| std::ffi::CString::new(n).ok())
        .ok_or_else(|| Error::Transport("no default route".into()))?;
    // SAFETY: a valid C string.
    let nic = NonZeroU32::new(unsafe { libc::if_nametoindex(name.as_ptr()) })
        .ok_or_else(|| Error::Io(io::Error::last_os_error()))?;
    let mut way_out = WayOut::default();
    way_out.add("-inet").await?;
    way_out.add("-inet6").await?;
    Ok((nic, way_out))
}

#[cfg(windows)]
async fn physical_nic() -> Result<(NonZeroU32, WayOut)> {
    use windows_sys::Win32::NetworkManagement::IpHelper::GetBestInterface;
    let mut index = 0u32;
    // Any public address will do; nothing is sent.
    let probe = u32::from_ne_bytes([1, 1, 1, 1]);
    // SAFETY: a valid out-pointer.
    match unsafe { GetBestInterface(probe, &mut index) } {
        0 => NonZeroU32::new(index)
            .map(|nic| (nic, WayOut::default()))
            .ok_or_else(|| Error::Transport("no default route".into())),
        e => Err(Error::Io(io::Error::from_raw_os_error(e as i32))),
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use etherparse::{SlicedPacket, TransportSlice};
    use tokio::io::{AsyncReadExt, AsyncWriteExt};
    use tokio::net::TcpListener;

    /// A program's address on the TUN.
    const PROGRAM: ([u8; 4], u16) = ([10, 66, 0, 2], 40000);
    const APP: &str = if cfg!(windows) { r"C:\Apps\game.exe" } else { "/Applications/Game.app" };
    const EXE: &str = if cfg!(windows) { r"C:\Apps\game.exe" } else { "/Applications/Game.app/Contents/MacOS/Game" };

    /// A splitter whose "physical NIC" is loopback and whose every socket belongs
    /// to `owner`.
    fn splitter(owner: &'static [&'static str]) -> (Splitter, mpsc::Receiver<Vec<u8>>) {
        let (out, rx) = mpsc::channel(QUEUE);
        let nic = NonZeroU32::new(1).unwrap(); // loopback on macOS and Windows
        let lookup = Box::new(move |_, _, _| owner.iter().map(PathBuf::from).collect());
        (Splitter::new(vec![APP.into()], 1380, nic, out, lookup), rx)
    }

    async fn next(rx: &mut mpsc::Receiver<Vec<u8>>) -> Vec<u8> {
        tokio::time::timeout(Duration::from_secs(5), rx.recv()).await.expect("no packet").unwrap()
    }

    /// Just enough of a TCP peer to stand in for the program's kernel.
    struct Program {
        port: u16,
        to: SocketAddr,
        seq: u32,
        ack: u32,
    }

    impl Program {
        fn new(to: SocketAddr) -> Self {
            Program { port: PROGRAM.1, to, seq: 1000, ack: 0 }
        }
        fn packet(&self, syn: bool, fin: bool, data: &[u8]) -> Vec<u8> {
            let IpAddr::V4(to) = self.to.ip() else { unreachable!() };
            let mut b = PacketBuilder::ipv4(PROGRAM.0, to.octets(), 64).tcp(self.port, self.to.port(), self.seq, 65000);
            b = if syn { b.syn() } else { b.ack(self.ack) };
            if fin {
                b = b.fin();
            }
            let mut pkt = Vec::new();
            b.write(&mut pkt, data).unwrap();
            pkt
        }
        async fn connect(&mut self, s: &mut Splitter, rx: &mut mpsc::Receiver<Vec<u8>>) {
            assert!(s.take(&self.packet(true, false, &[])));
            assert!(s.take(&self.packet(true, false, &[])), "a resent SYN is ours too");
            let pkt = next(rx).await;
            let Some(TransportSlice::Tcp(t)) = SlicedPacket::from_ip(&pkt).unwrap().transport else { panic!() };
            assert!(t.syn() && t.ack() && t.acknowledgment_number() == self.seq + 1);
            assert!(t.options_iterator().any(|o| o == Ok(etherparse::TcpOptionElement::MaximumSegmentSize(1320))));
            (self.seq, self.ack) = (self.seq + 1, t.sequence_number() + 1);
            assert!(s.take(&self.packet(false, false, &[])));
        }
        fn send(&mut self, s: &mut Splitter, data: &[u8]) {
            assert!(s.take(&self.packet(false, false, data)));
            self.seq += data.len() as u32;
        }
        /// Receive, acknowledging in order, until `len` bytes or the peer's FIN.
        async fn receive(&mut self, s: &mut Splitter, rx: &mut mpsc::Receiver<Vec<u8>>, len: usize) -> Vec<u8> {
            let mut got = Vec::new();
            while got.len() < len {
                let pkt = next(rx).await;
                let Some(TransportSlice::Tcp(t)) = SlicedPacket::from_ip(&pkt).unwrap().transport else { panic!() };
                if t.sequence_number() == self.ack && !t.payload().is_empty() {
                    got.extend_from_slice(t.payload());
                    self.ack = self.ack.wrapping_add(t.payload().len() as u32);
                    s.take(&self.packet(false, false, &[]));
                }
            }
            got
        }
    }

    #[tokio::test]
    async fn excluded_tcp_goes_direct() {
        let server = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = server.local_addr().unwrap();
        const BIG: usize = 3_000_000;
        tokio::spawn(async move {
            let (mut c, _) = server.accept().await.unwrap();
            let mut hello = [0u8; 5];
            c.read_exact(&mut hello).await.unwrap();
            assert_eq!(&hello, b"hello");
            c.write_all(&(0..BIG).map(|i| i as u8).collect::<Vec<_>>()).await.unwrap();
            let mut rest = Vec::new();
            c.read_to_end(&mut rest).await.unwrap(); // the program's close arrives
            assert_eq!(rest, b"bye");
            c.write_all(b"closed").await.unwrap();
        });
        let (mut s, mut rx) = splitter(&[EXE]);
        let mut p = Program::new(addr);
        p.connect(&mut s, &mut rx).await;
        p.send(&mut s, b"hello");
        let got = p.receive(&mut s, &mut rx, BIG).await;
        assert!(got.iter().enumerate().all(|(i, b)| *b == i as u8));
        p.send(&mut s, b"bye");
        assert!(s.take(&p.packet(false, true, &[])));
        p.seq += 1;
        // Half-closed: the answer still gets through.
        assert_eq!(p.receive(&mut s, &mut rx, 6).await, b"closed");
    }

    fn tcp(pkt: &[u8]) -> Parsed<'_> {
        Parsed::of(pkt).filter(|p| p.proto == Proto::Tcp).unwrap()
    }

    /// A connected program and the server's end of it.
    async fn connected() -> (Splitter, mpsc::Receiver<Vec<u8>>, Program, TcpStream) {
        let server = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let (mut s, mut rx) = splitter(&[EXE]);
        let mut p = Program::new(server.local_addr().unwrap());
        p.connect(&mut s, &mut rx).await;
        (s, rx, p, server.accept().await.unwrap().0)
    }

    #[tokio::test]
    async fn a_reset_by_the_server_reaches_the_program() {
        let (mut s, mut rx, mut p, server) = connected().await;
        socket2::SockRef::from(&server).set_linger(Some(Duration::ZERO)).unwrap();
        drop(server);
        let first = next(&mut rx).await;
        assert!(tcp(&first).rst && tcp(&first).seq == p.ack, "a reset the program will accept");
        // Nothing sent from now on is silently swallowed.
        while rx.try_recv().is_ok() {}
        p.send(&mut s, b"more");
        loop {
            let pkt = next(&mut rx).await;
            if tcp(&pkt).rst {
                break assert_eq!(tcp(&pkt).seq, p.ack);
            }
        }
    }

    #[tokio::test]
    async fn writing_to_a_closed_server_ends_in_a_reset() {
        let (mut s, mut rx, mut p, server) = connected().await;
        drop(server); // an ordinary close
        while !tcp(&next(&mut rx).await).fin {}
        p.ack += 1;
        for _ in 0..50 {
            p.send(&mut s, b"anyone there?");
            tokio::time::sleep(Duration::from_millis(20)).await;
            while let Ok(pkt) = rx.try_recv() {
                if tcp(&pkt).rst {
                    return;
                }
            }
        }
        panic!("the program was never told");
    }

    #[tokio::test]
    async fn a_reset_by_the_program_reaches_the_server() {
        let (mut s, mut rx, mut p, mut server) = connected().await;
        p.send(&mut s, b"half an upl");
        let mut buf = [0u8; 32];
        assert_eq!(server.read(&mut buf).await.unwrap(), 11);
        assert!(s.take(&tcp_reset((PROGRAM.0, p.port).into(), p.to, p.seq, p.ack)));
        let end = tokio::time::timeout(Duration::from_secs(5), server.read(&mut buf)).await.unwrap();
        assert_eq!(end.unwrap_err().kind(), io::ErrorKind::ConnectionReset);
        // The same ports can be used again right away.
        while rx.try_recv().is_ok() {}
        let server = TcpListener::bind(p.to).await;
        if let Ok(server) = server {
            let mut again = Program { seq: 900_000, ..Program::new(p.to) };
            again.connect(&mut s, &mut rx).await;
            server.accept().await.unwrap();
        }
    }

    #[tokio::test]
    async fn the_vpn_itself_stays_in_the_tunnel() {
        let (mut s, _rx) = splitter(&[EXE]);
        s.inside = Inside { subnets: vec!["10.66.0.0/24".parse().unwrap()], dns: vec!["8.8.8.8".parse().unwrap()] };
        let udp = |to: &str| udp_packet((PROGRAM.0, 5000).into(), to.parse().unwrap(), b"x").unwrap();
        assert!(!s.take(&udp("10.66.0.5:7777")));
        assert!(!s.take(&udp("8.8.8.8:53")));
        assert!(!s.take(&Program::new("10.66.0.1:80".parse().unwrap()).packet(true, false, &[])));
        assert!(s.take(&udp("127.0.0.1:53")), "a DNS server of the program's own choosing");
    }

    #[tokio::test]
    async fn a_udp_port_changing_hands_is_noticed() {
        let peer = UdpSocket::bind("127.0.0.1:0").await.unwrap();
        let owner = Arc::new(Mutex::new(Some(EXE)));
        let (out, _rx) = mpsc::channel(QUEUE);
        let asked = owner.clone();
        let lookup = Box::new(move |_, _, _| asked.lock().unwrap().iter().map(PathBuf::from).collect());
        let mut s = Splitter::new(vec![APP.into()], 1380, NonZeroU32::new(1).unwrap(), out, lookup);
        let src: SocketAddr = PROGRAM.into();
        let pkt = udp_packet(src, peer.local_addr().unwrap(), b"x").unwrap();
        let due = |s: &mut Splitter| s.udp.get_mut(&src).unwrap().recheck = Instant::now();
        assert!(s.take(&pkt));
        *owner.lock().unwrap() = None; // no telling: keep going
        due(&mut s);
        assert!(s.take(&pkt));
        *owner.lock().unwrap() = Some("/usr/bin/other");
        assert!(s.take(&pkt), "not looked up for every packet");
        due(&mut s);
        assert!(!s.take(&pkt));
    }

    #[tokio::test]
    async fn an_unreachable_server_refuses() {
        let addr = TcpListener::bind("127.0.0.1:0").await.unwrap().local_addr().unwrap(); // closed again
        let (mut s, mut rx) = splitter(&[EXE]);
        let p = Program::new(addr);
        assert!(s.take(&p.packet(true, false, &[])));
        let pkt = next(&mut rx).await;
        let Some(TransportSlice::Tcp(t)) = SlicedPacket::from_ip(&pkt).unwrap().transport else { panic!() };
        assert!(t.rst() && t.acknowledgment_number() == p.seq + 1);
        assert_eq!((t.source_port(), t.destination_port()), (addr.port(), p.port));
    }

    #[tokio::test]
    async fn other_programs_and_unknown_flows_use_the_tunnel() {
        let addr: SocketAddr = "127.0.0.1:9".parse().unwrap();
        for owner in [&["/usr/bin/curl"][..], &[]] {
            let (mut s, _rx) = splitter(owner);
            let p = Program::new(addr);
            assert!(!s.take(&p.packet(true, false, &[])));
            assert!(!s.take(&p.packet(false, false, b"data")));
            assert!(!s.take(&udp_packet((PROGRAM.0, 5000).into(), addr, b"x").unwrap()));
        }
        // Of an excluded program, but opened before we were looking.
        let (mut s, _rx) = splitter(&[EXE]);
        assert!(!s.take(&Program::new(addr).packet(false, false, b"data")));
        // Not packets we understand.
        for junk in [&[][..], &[0x45], &[0x45; 19], &[0x4f; 24], &[0x60; 39], &[0xff; 60]] {
            assert!(!s.take(junk));
        }
    }

    #[tokio::test]
    async fn excluded_udp_keeps_one_outside_port() {
        let (a, b) = (UdpSocket::bind("127.0.0.1:0").await.unwrap(), UdpSocket::bind("127.0.0.1:0").await.unwrap());
        let (mut s, mut rx) = splitter(&[EXE]);
        let program: SocketAddr = PROGRAM.into();
        for peer in [&a, &b] {
            assert!(s.take(&udp_packet(program, peer.local_addr().unwrap(), b"ping").unwrap()));
        }
        let mut buf = [0u8; 16];
        let wait = Duration::from_secs(5);
        let (n, from_a) = tokio::time::timeout(wait, a.recv_from(&mut buf)).await.unwrap().unwrap();
        assert_eq!(&buf[..n], b"ping");
        let (_, from_b) = tokio::time::timeout(wait, b.recv_from(&mut buf)).await.unwrap().unwrap();
        assert_eq!(from_a, from_b);
        a.send_to(b"pong", from_a).await.unwrap();
        let pkt = next(&mut rx).await;
        let sliced = SlicedPacket::from_ip(&pkt).unwrap();
        let Some(TransportSlice::Udp(u)) = sliced.transport else { panic!() };
        assert_eq!(u.payload(), b"pong");
        let p = Parsed::of(&pkt).unwrap();
        assert_eq!((p.src, p.dst), (a.local_addr().unwrap(), program));
    }

    #[tokio::test]
    async fn nothing_outlives_the_splitter() {
        let server = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let (mut s, mut rx) = splitter(&[EXE]);
        let mut p = Program::new(server.local_addr().unwrap());
        p.connect(&mut s, &mut rx).await;
        let (mut c, _) = server.accept().await.unwrap();
        assert!(s.take(&udp_packet((PROGRAM.0, 5000).into(), server.local_addr().unwrap(), b"x").unwrap()));
        drop(s);
        let end = tokio::time::timeout(Duration::from_secs(5), c.read(&mut [0u8; 8])).await.unwrap();
        assert!(matches!(end, Ok(0) | Err(_)));
        // Every task holding the way back to the TUN is gone.
        tokio::time::timeout(Duration::from_secs(5), async { while rx.recv().await.is_some() {} }).await.unwrap();
    }
}
