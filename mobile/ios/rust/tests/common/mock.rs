//! A server that speaks the real transports and frames but has no network behind
//! it: it reflects packets, and misbehaves on demand.
#![allow(dead_code)]

use entrotunnel_core::config::{parse_psk, TransportKind};
use entrotunnel_core::crypto::tls::generate_self_signed;
use entrotunnel_core::protocol::{self, Frame, Hello, PeerInfo, TargetAddr, Welcome};
use entrotunnel_core::transport::{Accepted, Listener, ServerSecurity};
use serde_json::{json, Value};
use std::collections::{HashMap, HashSet};
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr, SocketAddr};
use std::sync::atomic::{AtomicBool, AtomicUsize, Ordering};
use std::sync::{Arc, Mutex};
use std::time::Duration;
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::sync::mpsc;
use tokio_util::sync::CancellationToken;

/// 32 bytes of 0x01; for tests only.
pub const PSK: &str = "AQEBAQEBAQEBAQEBAQEBAQEBAQEBAQEBAQEBAQEBAQE=";
pub const TOKEN: &str = "test-token";
pub const GATEWAY: Ipv4Addr = Ipv4Addr::new(10, 66, 0, 1);

/// How the server treats sessions; can change at any time.
#[derive(Clone)]
pub struct Behavior {
    pub assigned_ip: Ipv4Addr,
    pub dns: Vec<Ipv4Addr>,
    pub assigned_ip6: Option<Ipv6Addr>,
    pub dns6: Vec<Ipv6Addr>,
    /// Answer every Hello with this reason.
    pub reject: Option<String>,
    /// The gateway answers pings.
    pub gateway_answers: bool,
    /// Send packets for other addresses back to where they came from.
    pub reflect: bool,
    /// New sessions get no route, as if an older one had just taken it away.
    pub orphan: bool,
    pub peers: Vec<PeerInfo>,
}

impl Default for Behavior {
    fn default() -> Self {
        Behavior {
            assigned_ip: Ipv4Addr::new(10, 66, 0, 2),
            dns: vec![Ipv4Addr::new(192, 0, 2, 53)],
            assigned_ip6: None,
            dns6: Vec::new(),
            reject: None,
            gateway_answers: true,
            reflect: true,
            orphan: false,
            peers: Vec::new(),
        }
    }
}

struct Session {
    kill: CancellationToken,
    silent: Arc<AtomicBool>,
}

#[derive(Default)]
struct State {
    behavior: Mutex<Behavior>,
    /// Like the real server's router: one entry per address, last one wins.
    routes: Mutex<HashMap<IpAddr, mpsc::Sender<Frame>>>,
    sessions: Mutex<Vec<Session>>,
    hellos: Mutex<Vec<Hello>>,
    /// Packets received, without the client's own echo probes.
    packets: Mutex<Vec<Vec<u8>>>,
    probes: Mutex<usize>,
    live: AtomicUsize,
}

pub struct Mock {
    pub kind: TransportKind,
    pub addr: SocketAddr,
    state: Arc<State>,
    accepting: tokio::task::JoinHandle<()>,
    runtime: Option<tokio::runtime::Runtime>,
}

impl Mock {
    pub fn start(kind: TransportKind) -> Self {
        Self::with(kind, Behavior::default())
    }

    pub fn with(kind: TransportKind, behavior: Behavior) -> Self {
        // Another process may take the port between the check and the bind.
        for _ in 0..20 {
            if let Ok(mock) = Self::bind(kind, SocketAddr::from(([127, 0, 0, 1], free_port())), behavior.clone()) {
                return mock;
            }
        }
        panic!("no free port");
    }

    pub fn bind(kind: TransportKind, addr: SocketAddr, behavior: Behavior) -> entrotunnel_core::Result<Self> {
        let runtime = tokio::runtime::Builder::new_multi_thread().worker_threads(1).enable_all().build()?;
        let (cert, key) = generate_self_signed(vec!["localhost".into()])?;
        let security = ServerSecurity { noise_psk: parse_psk(PSK)?, tls_cert_pem: cert, tls_key_pem: key };
        let listener = runtime.block_on(Listener::bind(addr, kind, Arc::new(security), true))?;
        let state = Arc::new(State { behavior: Mutex::new(behavior), ..State::default() });
        let shared = state.clone();
        let accepting = runtime.spawn(async move {
            while let Ok(incoming) = listener.accept().await {
                let state = shared.clone();
                tokio::spawn(async move {
                    if let Ok(Ok(accepted)) = tokio::time::timeout(Duration::from_secs(5), incoming.finish()).await {
                        serve(state, accepted).await;
                    }
                });
            }
        });
        Ok(Mock { kind, addr, state, accepting, runtime: Some(runtime) })
    }

    /// This server as an entry of a client profile.
    pub fn entry(&self, name: &str) -> Value {
        json!({
            "name": name, "host": "127.0.0.1", "port": self.addr.port(), "transport": self.kind.to_string(),
            "token": TOKEN, "noise_psk": PSK, "tls_skip_verify": true
        })
    }

    pub fn change(&self, change: impl FnOnce(&mut Behavior)) {
        change(&mut self.state.behavior.lock().unwrap());
    }

    /// Close all connections.
    pub fn drop_sessions(&self) {
        for s in self.state.sessions.lock().unwrap().drain(..) {
            s.kill.cancel();
        }
    }

    /// Keep the current connections open, but never say anything on them again.
    pub fn go_silent(&self) {
        for s in self.state.sessions.lock().unwrap().iter() {
            s.silent.store(true, Ordering::SeqCst);
        }
    }

    /// Lose the routes to the current sessions, which otherwise stay alive.
    pub fn evict(&self) {
        self.state.routes.lock().unwrap().clear();
    }

    pub fn hellos(&self) -> Vec<Hello> {
        self.state.hellos.lock().unwrap().clone()
    }

    pub fn packets(&self) -> Vec<Vec<u8>> {
        self.state.packets.lock().unwrap().clone()
    }

    /// Number of echo requests the client sent on its own.
    pub fn probes(&self) -> usize {
        *self.state.probes.lock().unwrap()
    }

    /// Number of sessions that have not ended yet.
    pub fn live(&self) -> usize {
        self.state.live.load(Ordering::SeqCst)
    }

    /// Send a packet to the client that owns `ip`.
    pub fn push(&self, ip: IpAddr, packet: Vec<u8>) -> bool {
        self.state.routes.lock().unwrap().get(&ip).is_some_and(|tx| tx.try_send(Frame::Packet(packet)).is_ok())
    }
}

impl Drop for Mock {
    fn drop(&mut self) {
        if let Some(runtime) = self.runtime.take() {
            // Close the port before the connections: clients come back at once.
            self.accepting.abort();
            let _ = runtime.block_on(&mut self.accepting);
            runtime.shutdown_background();
        }
    }
}

/// A port that is free for TCP and UDP and was not handed out before.
pub fn free_port() -> u16 {
    static USED: Mutex<Option<HashSet<u16>>> = Mutex::new(None);
    loop {
        let tcp = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
        let port = tcp.local_addr().unwrap().port();
        if std::net::UdpSocket::bind(("127.0.0.1", port)).is_ok()
            && USED.lock().unwrap().get_or_insert_default().insert(port)
        {
            return port;
        }
    }
}

async fn serve(state: Arc<State>, accepted: Accepted) {
    let (mut writer, mut reader) = protocol::frames(accepted.sink, accepted.stream);
    let Ok(Frame::Hello(hello)) = reader.recv().await else { return };
    let token_ok = hello.token == TOKEN;
    state.hellos.lock().unwrap().push(hello.clone());
    let b = state.behavior.lock().unwrap().clone();
    if let Some(reason) = b.reject.or((!token_ok).then(|| "unknown token".into())) {
        let _ = writer.send(&Frame::Reject { reason }).await;
        return;
    }

    let (tx, mut rx) = mpsc::channel::<Frame>(1024);
    let addresses: Vec<IpAddr> =
        [Some(IpAddr::V4(b.assigned_ip)), b.assigned_ip6.map(IpAddr::V6)].into_iter().flatten().collect();
    state.live.fetch_add(1, Ordering::SeqCst);
    let kill = CancellationToken::new();
    let silent = Arc::new(AtomicBool::new(false));
    state.sessions.lock().unwrap().push(Session { kill: kill.clone(), silent: silent.clone() });
    if !b.orphan {
        state.routes.lock().unwrap().extend(addresses.iter().map(|ip| (*ip, tx.clone())));
    }
    let welcome = Welcome {
        session_id: uuid::Uuid::new_v4(),
        assigned_ip: b.assigned_ip,
        prefix_len: 24,
        gateway: GATEWAY,
        mtu: 1380,
        dns: b.dns,
        assigned_ip6: b.assigned_ip6,
        prefix6: if b.assigned_ip6.is_some() { 64 } else { 0 },
        gateway6: None,
        dns6: b.dns6,
    };
    // If this fails, so does the first read below.
    let _ = writer.send(&Frame::Welcome(welcome)).await;

    let mute = silent.clone();
    let sender = tokio::spawn(async move {
        while let Some(frame) = rx.recv().await {
            if !mute.load(Ordering::SeqCst) && writer.send(&frame).await.is_err() {
                break;
            }
        }
    });
    let mut streams: HashMap<u32, mpsc::Sender<Vec<u8>>> = HashMap::new();
    let receive = async {
        while let Ok(frame) = reader.recv().await {
            if silent.load(Ordering::SeqCst) {
                continue;
            }
            match frame {
                Frame::Packet(p) => on_packet(&state, p),
                Frame::Ping => drop(tx.try_send(Frame::Pong)),
                Frame::GetPeers => {
                    let peers = state.behavior.lock().unwrap().peers.clone();
                    let _ = tx.try_send(Frame::PeerList { peers });
                }
                Frame::StreamOpen { id, target } => {
                    streams.insert(id, relay(id, target, tx.clone()));
                }
                Frame::StreamData { id, data } => {
                    if let Some(s) = streams.get(&id) {
                        let _ = s.send(data).await;
                    }
                }
                Frame::StreamClose { id, .. } => drop(streams.remove(&id)),
                _ => {}
            }
        }
    };
    tokio::select! {
        _ = receive => {}
        _ = kill.cancelled() => {}
    }
    sender.abort();
    // As in the real server, this also removes the entry of a newer session.
    let mut routes = state.routes.lock().unwrap();
    for ip in addresses {
        routes.remove(&ip);
    }
    state.live.fetch_sub(1, Ordering::SeqCst);
}

fn on_packet(state: &State, mut p: Vec<u8>) {
    let b = state.behavior.lock().unwrap().clone();
    let v4 = p[0] >> 4 == 4;
    let echo = v4 && p[16..20] == GATEWAY.octets() && p[9] == 1 && p[20] == 8;
    if echo && p[28..].starts_with(b"etprobe") {
        *state.probes.lock().unwrap() += 1;
    } else {
        state.packets.lock().unwrap().push(p.clone());
    }
    if !(if echo { b.gateway_answers } else { b.reflect }) {
        return;
    }
    let to: IpAddr = if v4 {
        let (source, dest) = p[12..20].split_at_mut(4);
        source.swap_with_slice(dest);
        Ipv4Addr::new(p[16], p[17], p[18], p[19]).into()
    } else {
        let (source, dest) = p[8..40].split_at_mut(16);
        source.swap_with_slice(dest);
        Ipv6Addr::from(<[u8; 16]>::try_from(&p[24..40]).unwrap()).into()
    };
    if echo {
        p[20] = 0;
        let sum = u32::from(u16::from_be_bytes([p[22], p[23]])) + 0x0800;
        p[22..24].copy_from_slice(&((sum + (sum >> 16)) as u16).to_be_bytes());
    }
    if let Some(tx) = state.routes.lock().unwrap().get(&to) {
        let _ = tx.try_send(Frame::Packet(p));
    }
}

/// Dial `target` for a chain and pump bytes both ways.
fn relay(id: u32, target: TargetAddr, out: mpsc::Sender<Frame>) -> mpsc::Sender<Vec<u8>> {
    let (tx, mut rx) = mpsc::channel::<Vec<u8>>(256);
    tokio::spawn(async move {
        let Ok(stream) = tokio::net::TcpStream::connect(target.to_string()).await else {
            let _ = out.send(Frame::StreamClose { id, error: Some("dial failed".into()) }).await;
            return;
        };
        let (mut read, mut write) = stream.into_split();
        let down = tokio::spawn(async move {
            let mut buf = vec![0u8; 16 * 1024];
            while let Ok(n @ 1..) = read.read(&mut buf).await {
                if out.send(Frame::StreamData { id, data: buf[..n].to_vec() }).await.is_err() {
                    return;
                }
            }
            let _ = out.send(Frame::StreamClose { id, error: None }).await;
        });
        while let Some(data) = rx.recv().await {
            if write.write_all(&data).await.is_err() {
                break;
            }
        }
        down.abort();
    });
    tx
}
