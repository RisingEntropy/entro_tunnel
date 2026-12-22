//! End-to-end tests of the Android engine on the dev machine.
//!
//! The server side is a small stand-in built from the project's own listeners
//! (real sockets, real TCP+Noise / WSS / QUIC handshakes); the VPN interface is a
//! datagram socketpair, which behaves like a TUN fd: one read = one packet.

use entrotunnel_client::config::{ClientConfig, ConnectionSettings, Profile};
use entrotunnel_core::config::{generate_psk, parse_psk, SessionMode, TransportKind};
use entrotunnel_core::crypto::tls::generate_self_signed;
use entrotunnel_core::protocol::{self, Frame, Hello, PeerInfo, TargetAddr, Welcome};
use entrotunnel_core::transport::{Listener, ServerSecurity};
use entrotunnel_jni::session::{Session, Timing, NET_NONE, NET_UNKNOWN};
use serde_json::json;
use std::collections::HashMap;
use std::net::{Ipv4Addr, SocketAddr};
use std::os::fd::OwnedFd;
use std::os::unix::net::UnixDatagram;
use std::sync::atomic::{AtomicBool, AtomicUsize, Ordering::SeqCst};
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant};
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::{TcpListener, TcpStream};
use tokio::sync::{mpsc, watch};
use tokio_util::sync::CancellationToken;

// ---- stand-in server ---------------------------------------------------------

struct Server {
    port: u16,
    kind: TransportKind,
    psk: String,
    /// Address handed to clients.
    ip: Mutex<Ipv4Addr>,
    /// Refuse new sessions with this reason.
    reject: Mutex<Option<String>>,
    /// Keep connections open but neither read nor answer (a half-open link).
    frozen: AtomicBool,
    /// Swallow packets but still answer Pings (one-way traffic).
    sink: AtomicBool,
    hellos: Mutex<Vec<Hello>>,
    /// Every packet received.
    packets: Mutex<Vec<Vec<u8>>>,
    kill: Mutex<CancellationToken>,
    /// Sessions refuse to die when killed: they linger like a peer that never
    /// saw our FIN, until `reap`.
    linger: AtomicBool,
    reap: tokio::sync::Notify,
    /// Bytes per second read from clients (0 = unlimited).
    slow: AtomicUsize,
    /// The real server's `Router`: virtual IP → session.
    router: Mutex<HashMap<Ipv4Addr, mpsc::Sender<Frame>>>,
    /// Streams currently open on the server.
    streams: AtomicUsize,
}

impl Server {
    async fn start(kind: TransportKind) -> Arc<Self> {
        let psk = generate_psk();
        let (cert, key) = generate_self_signed(vec!["localhost".into()]).unwrap();
        let sec = Arc::new(ServerSecurity {
            noise_psk: parse_psk(&psk).unwrap(),
            tls_cert_pem: cert,
            tls_key_pem: key,
        });
        // Pick a port that is free for both TCP and UDP.
        let port = loop {
            let t = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
            let p = t.local_addr().unwrap().port();
            if std::net::UdpSocket::bind(("127.0.0.1", p)).is_ok() {
                break p;
            }
        };
        let addr: SocketAddr = ([127, 0, 0, 1], port).into();
        let listener = Listener::bind(addr, kind, sec, true).await.unwrap();
        let s = Arc::new(Server {
            port,
            kind,
            psk,
            ip: Mutex::new(Ipv4Addr::new(10, 66, 0, 9)),
            reject: Mutex::new(None),
            frozen: AtomicBool::new(false),
            sink: AtomicBool::new(false),
            hellos: Mutex::new(vec![]),
            packets: Mutex::new(vec![]),
            kill: Mutex::new(CancellationToken::new()),
            linger: AtomicBool::new(false),
            reap: tokio::sync::Notify::new(),
            slow: AtomicUsize::new(0),
            router: Mutex::new(HashMap::new()),
            streams: AtomicUsize::new(0),
        });
        let me = s.clone();
        tokio::spawn(async move {
            while let Ok(inc) = listener.accept().await {
                let me = me.clone();
                let kill = me.kill.lock().unwrap().clone();
                tokio::spawn(async move {
                    tokio::select! { _ = kill.cancelled() => {}, _ = me.clone().serve(inc) => {} }
                    if me.linger.load(SeqCst) {
                        me.reap.notified().await;
                    }
                    // As the real server does: by IP, whoever owns it by now.
                    let ip = *me.ip.lock().unwrap();
                    me.router.lock().unwrap().remove(&ip);
                });
            }
        });
        s
    }

    /// Drop every live connection.
    fn drop_all(&self) {
        let mut k = self.kill.lock().unwrap();
        k.cancel();
        *k = CancellationToken::new();
    }

    async fn serve(self: Arc<Self>, inc: entrotunnel_core::transport::Incoming) {
        let Ok(a) = inc.finish().await else { return };
        let (mut w, mut r) = protocol::frames(a.sink, a.stream);
        let Ok(Frame::Hello(h)) = r.recv().await else { return };
        self.hellos.lock().unwrap().push(h);
        let reject = self.reject.lock().unwrap().clone();
        if let Some(reason) = reject {
            let _ = w.send(&Frame::Reject { reason }).await;
            tokio::time::sleep(Duration::from_millis(200)).await;
            return;
        }
        let ip = *self.ip.lock().unwrap();
        let welcome: Welcome = serde_json::from_value(json!({
            "session_id": "00000000-0000-0000-0000-000000000000",
            "assigned_ip": ip, "prefix_len": 24, "gateway": "10.66.0.1",
            "mtu": 1380, "dns": ["8.8.8.8"],
        }))
        .unwrap();
        w.send(&Frame::Welcome(welcome)).await.unwrap();

        let (tx, mut rx) = mpsc::channel::<Frame>(256);
        // `recv` is not cancel-safe, so it must not sit in the select below.
        let (in_tx, mut in_rx) = mpsc::channel(1);
        let _reader = AbortOnDrop(tokio::spawn(async move {
            while let Ok(f) = r.recv().await {
                if in_tx.send(f).await.is_err() { return; }
            }
        }));
        self.router.lock().unwrap().insert(ip, tx.clone());
        // Packets leave through the router, not straight back to this session.
        let route = |p: Vec<u8>| {
            if let Some(t) = self.router.lock().unwrap().get(&ip) { let _ = t.try_send(Frame::Packet(p)); }
        };
        let mut streams: HashMap<u32, mpsc::Sender<Vec<u8>>> = HashMap::new();
        loop {
            if self.frozen.load(SeqCst) {
                std::future::pending::<()>().await;
            }
            tokio::select! {
                Some(f) = rx.recv() => { if w.send(&f).await.is_err() { return } }
                _ = tokio::time::sleep(Duration::from_millis(20)) => {}
                f = in_rx.recv() => match f.ok_or(()) {
                    Err(()) => return,
                    _ if self.frozen.load(SeqCst) => {}
                    Ok(Frame::Ping) => { let _ = w.send(&Frame::Pong).await; }
                    Ok(Frame::Packet(p)) => {
                        if is_gateway_ping(&p) {
                            let mut e = p;
                            for i in 0..4 { e.swap(12 + i, 16 + i); }
                            e[20] = 0;
                            route(e);
                        } else {
                            self.packets.lock().unwrap().push(p.clone());
                            if !self.sink.load(SeqCst) { route(p); }
                        }
                    }
                    Ok(Frame::GetPeers) => {
                        let peers = vec![PeerInfo { ip: Ipv4Addr::new(10, 66, 0, 3), name: "mac".into(), ip6: None }];
                        let _ = w.send(&Frame::PeerList { peers }).await;
                    }
                    Ok(Frame::StreamOpen { id, target }) => {
                        let (stx, srx) = mpsc::channel(256);
                        streams.insert(id, stx);
                        tokio::spawn(relay(id, target, srx, tx.clone()));
                    }
                    Ok(Frame::StreamData { id, data }) => {
                        let rate = self.slow.load(SeqCst);
                        if rate > 0 { tokio::time::sleep(Duration::from_secs_f64(data.len() as f64 / rate as f64)).await; }
                        // The real server drops what does not fit, corrupting the stream.
                        if let Some(s) = streams.get(&id) { let _ = s.try_send(data); }
                    }
                    Ok(Frame::StreamClose { id, .. }) => { streams.remove(&id); }
                    Ok(_) => {}
                }
            }
            self.streams.store(streams.len(), SeqCst);
        }
    }

    fn hello_count(&self) -> usize {
        self.hellos.lock().unwrap().len()
    }
}

struct AbortOnDrop(tokio::task::JoinHandle<()>);
impl Drop for AbortOnDrop {
    fn drop(&mut self) {
        self.0.abort();
    }
}

fn is_gateway_ping(p: &[u8]) -> bool {
    p.len() == 44 && p[9] == 1 && p[16..20] == [10, 66, 0, 1] && p[20] == 8
}

/// Like `open_remote_stream` in server/src/session.rs. Note: when the CLIENT
/// closes first, no StreamClose is sent back.
async fn relay(id: u32, target: TargetAddr, mut rx: mpsc::Receiver<Vec<u8>>, tx: mpsc::Sender<Frame>) {
    if let Ok(sock) = TcpStream::connect(target.to_string()).await {
        let (mut rd, mut wr) = sock.into_split();
        let mut buf = vec![0u8; 16384];
        loop {
            tokio::select! {
                d = rx.recv() => match d { Some(d) => { if wr.write_all(&d).await.is_err() { break } } None => return },
                n = rd.read(&mut buf) => match n {
                    Ok(n) if n > 0 => { if tx.send(Frame::StreamData { id, data: buf[..n].to_vec() }).await.is_err() { break } }
                    _ => break,
                }
            }
        }
    }
    let _ = tx.send(Frame::StreamClose { id, error: None }).await;
}

// ---- client harness ----------------------------------------------------------

fn fast() -> Timing {
    let ms = Duration::from_millis;
    Timing {
        dial: ms(3000),
        dial_per_hop: ms(1000),
        keepalive: ms(400),
        peers: ms(200),
        probe_after: ms(300),
        dead_after: ms(1000),
        dead_after_sleep: ms(500),
        send: ms(2000),
        backoff: vec![ms(0), ms(50), ms(100)],
        stable_after: ms(500),
        http_buffer: 256 * 1024,
        http_stall: ms(500),
        lookup_retry: ms(100),
    }
}

fn config(servers: &[&Server], settings: serde_json::Value) -> ClientConfig {
    let servers: Vec<_> = servers
        .iter()
        .enumerate()
        .map(|(i, s)| {
            json!({
                "name": format!("s{i}"), "host": "127.0.0.1", "port": s.port, "transport": s.kind,
                "token": "tok", "noise_psk": s.psk, "tls_skip_verify": true, "server_name": "localhost",
            })
        })
        .collect();
    let profile: Profile = serde_json::from_value(json!({ "name": "p", "servers": servers })).unwrap();
    let settings: ConnectionSettings = serde_json::from_value(settings).unwrap();
    ClientConfig::compose(&profile, &settings)
}

struct Client {
    s: Arc<Session>,
    net: watch::Sender<i64>,
}

impl Client {
    /// Start a session; `Err` carries the reported error.
    async fn start(cfg: ClientConfig, timing: Timing) -> Result<Client, String> {
        Self::start_on(100, false, cfg, timing).await
    }
    async fn start_on(network: i64, patient: bool, cfg: ClientConfig, timing: Timing) -> Result<Client, String> {
        let net = watch::channel(network).0;
        Self::start_with(net, patient, cfg, timing).await
    }
    async fn start_with(net: watch::Sender<i64>, patient: bool, cfg: ClientConfig, timing: Timing) -> Result<Client, String> {
        let s = Session::new(cfg, timing, patient, net.subscribe());
        let (tx, rx) = tokio::sync::oneshot::channel::<()>();
        tokio::spawn(s.clone().run(move || {
            let _ = tx.send(());
        }));
        match rx.await {
            Ok(()) => Ok(Client { s, net }),
            Err(_) => Err(s.status()["error"].as_str().unwrap_or("cancelled").to_string()),
        }
    }
    /// Attach a fake TUN; returns the kernel's end of it.
    fn tun(&self) -> UnixDatagram {
        let (ours, theirs) = UnixDatagram::pair().unwrap();
        ours.set_read_timeout(Some(Duration::from_millis(100))).unwrap();
        self.s.set_tun(OwnedFd::from(theirs)).unwrap();
        ours
    }
    fn phase(&self) -> String {
        self.s.status()["phase"].as_str().unwrap().to_string()
    }
    async fn wait_phase(&self, want: &str) {
        until(&format!("phase {want}, status {}", self.s.status()), || self.phase() == want).await;
    }
}
impl Drop for Client {
    fn drop(&mut self) {
        self.s.stop();
    }
}

async fn until(what: &str, mut f: impl FnMut() -> bool) {
    let end = Instant::now() + Duration::from_secs(8);
    while !f() {
        assert!(Instant::now() < end, "timed out waiting for {what}");
        tokio::time::sleep(Duration::from_millis(10)).await;
    }
}

fn pkt(tag: u8) -> Vec<u8> {
    let mut p = vec![0x45u8; 60];
    p[20..].fill(tag);
    p
}

/// Send `p` into the tunnel until it comes back.
async fn roundtrip(tun: &UnixDatagram, p: &[u8]) {
    let end = Instant::now() + Duration::from_secs(8);
    let mut buf = [0u8; 2048];
    tun.set_nonblocking(true).unwrap();
    while Instant::now() < end {
        let _ = tun.send(p);
        for _ in 0..20 {
            tokio::time::sleep(Duration::from_millis(5)).await;
            while let Ok(n) = tun.recv(&mut buf) {
                if &buf[..n] == p {
                    return;
                }
            }
        }
    }
    panic!("packet never came back");
}

/// The engine closed its end of the TUN (Android then removes the VPN).
async fn tun_closed(tun: &UnixDatagram) {
    until("TUN to close", || tun.send(&[0u8; 20]).is_err_and(|e| e.kind() != std::io::ErrorKind::WouldBlock)).await;
}

// ---- packet modes --------------------------------------------------------------

async fn global_roundtrip(kind: TransportKind) {
    let srv = Server::start(kind).await;
    let c = Client::start(config(&[&srv], json!({ "mode": "global_proxy" })), fast()).await.unwrap();
    let (rev, plan) = c.s.plan().unwrap();
    assert_eq!((rev, plan.needs_tun, plan.mtu), (1, true, 1380));
    let tun = c.tun();
    roundtrip(&tun, &pkt(1)).await;

    // The same VPN interface keeps working across a dropped connection.
    srv.drop_all();
    until("reconnect", || srv.hello_count() == 2).await;
    roundtrip(&tun, &pkt(2)).await;
    c.wait_phase("connected").await;

    let st = c.s.status();
    assert!(st["up_bytes"].as_u64().unwrap() >= 120 && st["down_bytes"].as_u64().unwrap() >= 120);
    assert_eq!((st["reconnects"].as_u64(), st["plan_rev"].as_u64()), (Some(1), Some(1)));
    // It asked for the address it already had.
    assert_eq!(srv.hellos.lock().unwrap()[1].requested_ip, Some(Ipv4Addr::new(10, 66, 0, 9)));
    c.s.stop();
    tun_closed(&tun).await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn global_over_tcp_reconnects() {
    global_roundtrip(TransportKind::Tcp).await;
}
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn global_over_ws_reconnects() {
    global_roundtrip(TransportKind::Ws).await;
}
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn global_over_quic_reconnects() {
    global_roundtrip(TransportKind::Quic).await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn half_open_link_is_detected() {
    for kind in [TransportKind::Tcp, TransportKind::Ws, TransportKind::Quic] {
        let srv = Server::start(kind).await;
        let c = Client::start(config(&[&srv], json!({ "mode": "global_proxy" })), fast()).await.unwrap();
        let tun = c.tun();
        roundtrip(&tun, &pkt(1)).await;
        // The old connection goes silent without closing; new ones work.
        srv.frozen.store(true, SeqCst);
        tokio::time::sleep(Duration::from_millis(100)).await;
        srv.frozen.store(false, SeqCst);
        until("stall detection", || srv.hello_count() >= 2).await;
        roundtrip(&tun, &pkt(2)).await;
    }
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn one_way_traffic_and_idle_links_are_not_mistaken_for_dead() {
    let srv = Server::start(TransportKind::Tcp).await;
    let c = Client::start(config(&[&srv], json!({ "mode": "global_proxy" })), fast()).await.unwrap();
    let tun = c.tun();
    srv.sink.store(true, SeqCst);
    for _ in 0..25 {
        tun.send(&pkt(3)).unwrap(); // 2.5 s of unanswered traffic (dead_after = 1 s)
        tokio::time::sleep(Duration::from_millis(100)).await;
    }
    tokio::time::sleep(Duration::from_millis(2500)).await; // idle
    assert_eq!((srv.hello_count(), c.phase().as_str()), (1, "connected"));
    assert!(srv.packets.lock().unwrap().len() >= 25);
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn network_switch_redials_at_once_and_no_network_waits() {
    let srv = Server::start(TransportKind::Tcp).await;
    // Timers so slow that only the network signal can explain a reconnect.
    let slow = Timing { keepalive: Duration::from_secs(60), dead_after: Duration::from_secs(60), ..fast() };
    let c = Client::start(config(&[&srv], json!({ "mode": "global_proxy" })), slow).await.unwrap();
    let tun = c.tun();
    roundtrip(&tun, &pkt(1)).await;

    c.net.send_replace(100); // same network reported again: nothing happens
    tokio::time::sleep(Duration::from_millis(300)).await;
    assert_eq!(srv.hello_count(), 1);

    c.net.send_replace(200); // Wi-Fi → cellular
    until("redial", || srv.hello_count() == 2).await;
    roundtrip(&tun, &pkt(2)).await;

    c.net.send_replace(NET_NONE);
    c.wait_phase("waiting_network").await;
    tokio::time::sleep(Duration::from_millis(500)).await;
    assert_eq!(srv.hello_count(), 2, "must not dial without a network");
    c.net.send_replace(200); // back on the SAME network
    until("redial", || srv.hello_count() == 3).await;
    roundtrip(&tun, &pkt(3)).await;
    assert_eq!(c.phase(), "connected");
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn packets_sent_during_an_outage_arrive_afterwards() {
    let srv = Server::start(TransportKind::Tcp).await;
    let c = Client::start(config(&[&srv], json!({ "mode": "global_proxy" })), fast()).await.unwrap();
    let tun = c.tun();
    roundtrip(&tun, &pkt(1)).await;
    c.net.send_replace(NET_NONE);
    c.wait_phase("waiting_network").await;
    tun.send(&pkt(7)).unwrap();
    tokio::time::sleep(Duration::from_millis(200)).await;
    c.net.send_replace(100);
    until("queued packet", || srv.packets.lock().unwrap().contains(&pkt(7))).await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn new_address_after_reconnect_rebuilds_the_interface() {
    let srv = Server::start(TransportKind::Tcp).await;
    let c = Client::start(config(&[&srv], json!({ "mode": "global_proxy" })), fast()).await.unwrap();
    let old = c.tun();
    roundtrip(&old, &pkt(1)).await;
    *srv.ip.lock().unwrap() = Ipv4Addr::new(10, 66, 0, 77);
    srv.drop_all();
    until("new plan", || c.s.plan().unwrap().0 == 2).await;
    assert_eq!(c.s.plan().unwrap().1.addresses[0].ip.to_string(), "10.66.0.77");
    let new = c.tun();
    roundtrip(&new, &pkt(2)).await;
    tun_closed(&old).await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn refused_reconnect_holds_the_vpn_and_recovers() {
    let srv = Server::start(TransportKind::Tcp).await;
    let c = Client::start(config(&[&srv], json!({ "mode": "global_proxy" })), fast()).await.unwrap();
    let tun = c.tun();
    *srv.reject.lock().unwrap() = Some("peer is disabled".into());
    srv.drop_all();
    until("reason", || c.s.status()["error"].as_str().is_some_and(|e| e.contains("peer is disabled"))).await;
    assert_eq!(c.phase(), "reconnecting");
    tun.send(&pkt(1)).unwrap(); // the interface is still ours, so nothing leaks
    *srv.reject.lock().unwrap() = None;
    roundtrip(&tun, &pkt(2)).await;
    assert!(c.s.status()["error"].is_null());
}

/// The real server forgets a client's route when an OLDER session of the same
/// client finally times out. Pings are still answered, packets are not.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn lost_route_on_the_server_is_detected() {
    let srv = Server::start(TransportKind::Tcp).await;
    let c = Client::start(config(&[&srv], json!({ "mode": "global_proxy" })), fast()).await.unwrap();
    let tun = c.tun();
    roundtrip(&tun, &pkt(1)).await;
    srv.linger.store(true, SeqCst);
    srv.drop_all();
    until("reconnect", || srv.hello_count() == 2).await;
    roundtrip(&tun, &pkt(2)).await;
    srv.linger.store(false, SeqCst);
    srv.reap.notify_waiters(); // the old session times out, taking the route along
    until("route loss", || srv.router.lock().unwrap().is_empty()).await;
    until("recovery", || { let _ = tun.send(&pkt(3)); srv.hello_count() == 3 }).await;
    roundtrip(&tun, &pkt(4)).await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn waiting_for_the_first_connection() {
    let srv = Server::start(TransportKind::Tcp).await;
    let cfg = || config(&[&srv], json!({ "mode": "global_proxy" }));
    // Someone is watching: say so at once.
    let e = Client::start_on(NET_NONE, false, cfg(), fast()).await.err().unwrap();
    assert!(e.contains("no network"), "{e}");
    // Nobody is (always-on VPN): wait for the network, and for the server.
    *srv.reject.lock().unwrap() = Some("peer is disabled".into());
    let net = watch::channel(NET_NONE).0;
    let start = tokio::spawn(Client::start_with(net.clone(), true, cfg(), fast()));
    tokio::time::sleep(Duration::from_millis(300)).await;
    assert_eq!(srv.hello_count(), 0);
    net.send_replace(5);
    until("attempts", || srv.hello_count() >= 2).await;
    *srv.reject.lock().unwrap() = None;
    let c = tokio::time::timeout(Duration::from_secs(5), start).await.unwrap().unwrap().unwrap();
    roundtrip(&c.tun(), &pkt(1)).await;
}

/// A split-tunnel domain that cannot be looked up is retried beside the tunnel.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn failed_lookups_do_not_disturb_the_tunnel() {
    let srv = Server::start(TransportKind::Tcp).await;
    let settings = json!({ "mode": "global_proxy", "routes": [{ "target": "no-such-host.invalid", "via": "direct" }] });
    let c = Client::start(config(&[&srv], settings), fast()).await.unwrap();
    let tun = c.tun();
    tokio::time::sleep(Duration::from_millis(1500)).await;
    roundtrip(&tun, &pkt(1)).await;
    let st = c.s.status();
    assert_eq!((st["plan_rev"].as_u64(), st["warnings"].as_array().unwrap().len()), (Some(1), 1));
    assert_eq!(srv.hello_count(), 1);
}

/// Android's first report arrives a moment after the session has started.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn first_network_report_does_not_disturb_the_connection() {
    let srv = Server::start(TransportKind::Tcp).await;
    let net = watch::channel(NET_UNKNOWN).0;
    let c = Client::start_with(net, false, config(&[&srv], json!({ "mode": "global_proxy" })), fast()).await.unwrap();
    c.net.send_replace(7);
    tokio::time::sleep(Duration::from_millis(300)).await;
    assert_eq!((srv.hello_count(), c.phase().as_str()), (1, "connected"));
    c.net.send_replace(8);
    until("redial", || srv.hello_count() == 2).await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn ipv6_without_server_support_is_refused_locally() {
    let srv = Server::start(TransportKind::Tcp).await;
    let c = Client::start(config(&[&srv], json!({ "mode": "global_proxy" })), fast()).await.unwrap();
    let tun = c.tun();
    let mut p = vec![0x60, 0, 0, 0, 0, 20, 6, 64];
    p.extend_from_slice(&"fd66::2".parse::<std::net::Ipv6Addr>().unwrap().octets());
    p.extend_from_slice(&"2001:db8::1".parse::<std::net::Ipv6Addr>().unwrap().octets());
    p.extend_from_slice(&[9; 20]);
    tun.send(&p).unwrap();
    let mut buf = [0u8; 2048];
    let mut n = 0;
    until("ICMPv6 reply", || tun.recv(&mut buf).map(|r| n = r).is_ok()).await;
    assert_eq!((buf[6], buf[40], n), (58, 1, 48 + p.len()));
    roundtrip(&tun, &pkt(1)).await;
    assert!(srv.packets.lock().unwrap().iter().all(|p| p[0] >> 4 == 4));
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn vpn_mode_lists_peers() {
    let srv = Server::start(TransportKind::Tcp).await;
    let c = Client::start(config(&[&srv], json!({ "mode": "vpn" })), fast()).await.unwrap();
    let tun = c.tun();
    roundtrip(&tun, &pkt(1)).await;
    until("peers", || c.s.status()["peers"][0]["name"] == "mac").await;
}

// ---- HTTP proxy ----------------------------------------------------------------

fn free_port() -> u16 {
    std::net::TcpListener::bind("127.0.0.1:0").unwrap().local_addr().unwrap().port()
}

/// A TCP echo service, playing the destination website.
async fn echo() -> u16 {
    let l = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let port = l.local_addr().unwrap().port();
    tokio::spawn(async move {
        while let Ok((mut s, _)) = l.accept().await {
            tokio::spawn(async move {
                let (mut r, mut w) = s.split();
                let _ = tokio::io::copy(&mut r, &mut w).await;
            });
        }
    });
    port
}

async fn connect_via(proxy: u16, target: u16) -> TcpStream {
    let mut s = TcpStream::connect(("127.0.0.1", proxy)).await.unwrap();
    s.write_all(format!("CONNECT 127.0.0.1:{target} HTTP/1.1\r\n\r\n").as_bytes()).await.unwrap();
    let mut buf = [0u8; 256];
    let n = s.read(&mut buf).await.unwrap();
    assert!(buf[..n].starts_with(b"HTTP/1.1 200"));
    s
}

async fn echo_ok(s: &mut TcpStream, msg: &[u8]) {
    s.write_all(msg).await.unwrap();
    let mut buf = vec![0u8; msg.len()];
    tokio::time::timeout(Duration::from_secs(5), s.read_exact(&mut buf)).await.expect("echo timed out").unwrap();
    assert_eq!(buf, msg);
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn http_proxy_listener_survives_reconnects() {
    let (srv, web, port) = (Server::start(TransportKind::Ws).await, echo().await, free_port());
    let settings = json!({ "mode": "http_proxy", "http_listen": format!("127.0.0.1:{port}") });
    let c = Client::start(config(&[&srv], settings), fast()).await.unwrap();
    assert!(!c.s.plan().unwrap().1.needs_tun);
    let mut a = connect_via(port, web).await;
    echo_ok(&mut a, b"hello").await;
    echo_ok(&mut a, &vec![42u8; 300_000][..60_000]).await;

    srv.drop_all();
    // The old stream cannot be resumed; the app must be told, not left hanging.
    let mut buf = [0u8; 16];
    let n = tokio::time::timeout(Duration::from_secs(5), a.read(&mut buf)).await.expect("old stream hung");
    assert!(matches!(n, Ok(0) | Err(_)));
    // The same local port serves new connections.
    let mut b = connect_via(port, web).await;
    echo_ok(&mut b, b"again").await;

    // A connection opened while the tunnel is down waits and then works.
    c.net.send_replace(NET_NONE);
    c.wait_phase("waiting_network").await;
    let mut d = connect_via(port, web).await;
    c.net.send_replace(100);
    echo_ok(&mut d, b"queued").await;

    c.s.stop();
    // Open connections are closed, not left hanging.
    let n = tokio::time::timeout(Duration::from_secs(2), d.read(&mut buf)).await.expect("hung after stop");
    assert!(matches!(n, Ok(0) | Err(_)));
    until("port release", || std::net::TcpListener::bind(("127.0.0.1", port)).is_ok()).await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn closed_http_connections_leave_nothing_behind() {
    let (srv, web, port) = (Server::start(TransportKind::Tcp).await, echo().await, free_port());
    let c = Client::start(config(&[&srv], json!({ "mode": "http_proxy", "http_listen": format!("127.0.0.1:{port}") })), fast()).await.unwrap();
    for _ in 0..20 {
        echo_ok(&mut connect_via(port, web).await, b"x").await; // closed by the app
    }
    // Closed by the website.
    let l = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let short = l.local_addr().unwrap().port();
    tokio::spawn(async move { while let Ok((mut s, _)) = l.accept().await { let _ = s.write_all(b"bye").await; } });
    let mut got = String::new();
    connect_via(port, short).await.read_to_string(&mut got).await.unwrap();
    assert_eq!(got, "bye");
    until("cleanup", || c.s.http_streams() == 0 && srv.streams.load(SeqCst) == 0).await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn an_app_that_stops_reading_only_loses_its_own_connection() {
    let (srv, web, port) = (Server::start(TransportKind::Tcp).await, echo().await, free_port());
    let c = Client::start(config(&[&srv], json!({ "mode": "http_proxy", "http_listen": format!("127.0.0.1:{port}") })), fast()).await.unwrap();
    let l = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let flood = l.local_addr().unwrap().port();
    tokio::spawn(async move { while let Ok((mut s, _)) = l.accept().await {
        tokio::spawn(async move { let b = vec![0u8; 65536]; while s.write_all(&b).await.is_ok() {} });
    } });
    let _stalled = connect_via(port, flood).await; // never reads
    tokio::time::sleep(Duration::from_millis(1500)).await;
    let mut ok = connect_via(port, web).await;
    echo_ok(&mut ok, b"still alive").await;
    until("stalled stream to be closed", || c.s.http_streams() == 1).await;
    assert_eq!(srv.hello_count(), 1);
}

/// Nothing but the upload itself is moving, much slower than it is produced.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn slow_uploads_are_not_mistaken_for_a_dead_link() {
    let (srv, port) = (Server::start(TransportKind::Tcp).await, free_port());
    let c = Client::start(config(&[&srv], json!({ "mode": "http_proxy", "http_listen": format!("127.0.0.1:{port}") })), fast()).await.unwrap();
    let l = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let hole = l.local_addr().unwrap().port();
    tokio::spawn(async move { while let Ok((mut s, _)) = l.accept().await {
        tokio::spawn(async move { let mut b = [0u8; 65536]; while matches!(s.read(&mut b).await, Ok(n) if n > 0) {} });
    } });
    let mut up = connect_via(port, hole).await;
    srv.slow.store(200_000, SeqCst); // the socket buffers alone hold seconds' worth
    let _ = tokio::time::timeout(Duration::from_secs(4), up.write_all(&vec![1u8; 4_000_000])).await;
    assert_eq!((srv.hello_count(), c.phase().as_str()), (1, "connected"));
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn http_proxy_can_join_the_vpn_lan() {
    let (srv, web, port) = (Server::start(TransportKind::Tcp).await, echo().await, free_port());
    let settings = json!({ "mode": "http_proxy", "http_listen": format!("127.0.0.1:{port}"), "join_vpn": true });
    let c = Client::start(config(&[&srv], settings), fast()).await.unwrap();
    assert!(srv.hellos.lock().unwrap()[0].join_vpn);
    let tun = c.tun();
    roundtrip(&tun, &pkt(5)).await;
    echo_ok(&mut connect_via(port, web).await, b"both").await;
    until("peers", || c.s.status()["peers"][0]["ip"] == "10.66.0.3").await;
}

// ---- proxy chain -----------------------------------------------------------------

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn chain_relays_and_recovers_from_either_hop() {
    for (k0, k1) in [(TransportKind::Tcp, TransportKind::Ws), (TransportKind::Quic, TransportKind::Tcp)] {
        let (a, b) = (Server::start(k0).await, Server::start(k1).await);
        let c = Client::start(config(&[&a, &b], json!({ "mode": "global_proxy", "chain": ["s0", "s1"] })), fast())
            .await
            .unwrap();
        let tun = c.tun();
        roundtrip(&tun, &pkt(1)).await;
        assert_eq!(a.hellos.lock().unwrap()[0].mode, SessionMode::HttpProxy);
        assert_eq!(b.hellos.lock().unwrap()[0].mode, SessionMode::GlobalProxy);
        assert!(a.packets.lock().unwrap().is_empty(), "the relay must not see packets");
        a.drop_all();
        until("first-hop recovery", || b.hello_count() == 2).await;
        roundtrip(&tun, &pkt(2)).await;
        b.drop_all();
        until("last-hop recovery", || b.hello_count() == 3).await;
        roundtrip(&tun, &pkt(3)).await;
    }
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn http_proxy_works_over_a_chain() {
    let (a, b) = (Server::start(TransportKind::Quic).await, Server::start(TransportKind::Ws).await);
    let (web, port) = (echo().await, free_port());
    let settings = json!({ "mode": "http_proxy", "http_listen": format!("127.0.0.1:{port}"), "chain": ["s0", "s1"] });
    let _c = Client::start(config(&[&a, &b], settings), fast()).await.unwrap();
    echo_ok(&mut connect_via(port, web).await, &[7u8; 60_000]).await;
    a.drop_all();
    until("recovery", || b.hello_count() == 2).await;
    echo_ok(&mut connect_via(port, web).await, b"again").await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn unreachable_second_hop_is_reported_quickly() {
    let (a, b) = (Server::start(TransportKind::Tcp).await, Server::start(TransportKind::Ws).await);
    let mut cfg = config(&[&a, &b], json!({ "mode": "global_proxy", "chain": ["s0", "s1"] }));
    cfg.servers[1].port = free_port();
    let started = Instant::now();
    let e = Client::start(cfg, Timing::default()).await.err().unwrap();
    assert!(e.contains("could not reach the next one"), "{e}");
    // Two attempts, 1 s apart; neither may wait for the 20 s dial timeout.
    assert!(started.elapsed() < Duration::from_secs(5), "{:?}", started.elapsed());
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn invalid_chains_are_refused_instead_of_falling_back() {
    let (a, q) = (Server::start(TransportKind::Tcp).await, Server::start(TransportKind::Quic).await);
    for (settings, want) in [
        (json!({ "mode": "global_proxy", "chain": ["s0", "gone"] }), "not in this profile"),
        (json!({ "mode": "global_proxy", "chain": ["s0", "s1"] }), "first hop"),
        (json!({ "mode": "global_proxy", "chain": ["s1", "s0"], "join_vpn": true }), "cannot be combined"),
    ] {
        let e = Client::start(config(&[&a, &q], settings), fast()).await.err().unwrap();
        assert!(e.contains(want), "{e}");
    }
    assert_eq!(a.hello_count() + q.hello_count(), 0);
}

// ---- failures ----------------------------------------------------------------------

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn first_connection_failures_are_reported() {
    let srv = Server::start(TransportKind::Tcp).await;
    *srv.reject.lock().unwrap() = Some("unknown token".into());
    let e = Client::start(config(&[&srv], json!({ "mode": "vpn" })), fast()).await.err().unwrap();
    assert!(e.contains("unknown token"), "{e}");

    // Port of the local proxy already taken.
    let taken = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
    let listen = taken.local_addr().unwrap().to_string();
    let e = Client::start(config(&[&srv], json!({ "mode": "http_proxy", "http_listen": listen })), fast()).await.err().unwrap();
    assert!(e.contains("cannot listen"), "{e}");

    // Nobody listening.
    let mut cfg = config(&[&srv], json!({ "mode": "vpn" }));
    cfg.servers[0].port = free_port();
    assert!(Client::start(cfg, fast()).await.is_err());
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn stop_works_while_connecting_and_refuses_a_late_tun() {
    // Accepts TCP but never answers the handshake.
    let l = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
    let srv = Server::start(TransportKind::Tcp).await;
    let mut cfg = config(&[&srv], json!({ "mode": "global_proxy" }));
    cfg.servers[0].port = l.local_addr().unwrap().port();
    let net = watch::channel(1i64).0;
    let s = Session::new(cfg, Timing::default(), false, net.subscribe());
    let run = tokio::spawn(s.clone().run(|| panic!("cannot be ready")));
    tokio::time::sleep(Duration::from_millis(200)).await;
    s.stop();
    tokio::time::timeout(Duration::from_secs(1), run).await.expect("stop was not prompt").unwrap();
    assert!(s.status()["error"].is_null());
    let (ours, theirs) = UnixDatagram::pair().unwrap();
    assert!(s.set_tun(OwnedFd::from(theirs)).is_err());
    tun_closed(&ours).await;
}

// ---- real server (opt-in) --------------------------------------------------------------

/// `ET_TEST_TOML=/path/client.toml cargo test --release -- --ignored real_server`
///
/// Runs every server in that file in packet mode (a raw DNS query through the
/// tunnel) and HTTP mode (public IP as seen from outside). Prints no secrets.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
#[ignore = "needs ET_TEST_TOML"]
async fn real_server() {
    let path = std::env::var("ET_TEST_TOML").expect("ET_TEST_TOML");
    let base: ClientConfig = toml::from_str(&std::fs::read_to_string(path).unwrap()).unwrap();
    for srv in &base.servers {
        let mut cfg = base.clone();
        cfg.selected_server = Some(srv.name.clone());
        cfg.chain.clear();
        cfg.mode = SessionMode::GlobalProxy;
        let c = Client::start(cfg.clone(), Timing::default()).await.unwrap();
        let (_, plan) = c.s.plan().unwrap();
        let std::net::IpAddr::V4(me) = plan.addresses[0].ip else { panic!() };
        println!("{}: packet mode up, ipv6 policy {:?}", srv.name, plan.ipv6);
        let tun = c.tun();
        dns_query(&tun, me).await;
        println!("{}: DNS answer received through the tunnel", srv.name);
        // Simulate Wi-Fi → cellular and check the same interface still works.
        let t = Instant::now();
        c.net.send_replace(4242);
        until("reconnect", || c.s.status()["reconnects"] == 1).await;
        println!("{}: reconnected in {} ms", srv.name, t.elapsed().as_millis());
        dns_query(&tun, me).await;
        c.s.stop();
        drop(c);
        tokio::time::sleep(Duration::from_millis(500)).await;

        let port = free_port();
        cfg.mode = SessionMode::HttpProxy;
        cfg.http_listen = format!("127.0.0.1:{port}");
        let c = Client::start(cfg, Timing::default()).await.unwrap();
        let ip = public_ip(port).await;
        println!("{}: HTTP proxy egress matches server: {}", srv.name, ip == srv.host);
        assert_eq!(ip, srv.host);
        drop(c);
        tokio::time::sleep(Duration::from_millis(500)).await;
    }
}

/// Our address as a website sees it through the local proxy.
async fn public_ip(proxy: u16) -> String {
    let mut s = TcpStream::connect(("127.0.0.1", proxy)).await.unwrap();
    s.write_all(b"GET http://api.ipify.org/ HTTP/1.1\r\nHost: api.ipify.org\r\nConnection: close\r\n\r\n").await.unwrap();
    let mut body = String::new();
    tokio::time::timeout(Duration::from_secs(20), s.read_to_string(&mut body)).await.unwrap().unwrap();
    body.lines().last().unwrap_or("").trim().to_string()
}

/// Same file: relay through its first server into its second one.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
#[ignore = "needs ET_TEST_TOML"]
async fn real_server_chain() {
    let path = std::env::var("ET_TEST_TOML").expect("ET_TEST_TOML");
    let mut cfg: ClientConfig = toml::from_str(&std::fs::read_to_string(path).unwrap()).unwrap();
    cfg.chain = cfg.servers.iter().take(2).map(|s| s.name.clone()).collect();
    cfg.mode = SessionMode::GlobalProxy;
    let c = Client::start(cfg.clone(), Timing::default()).await.unwrap();
    let std::net::IpAddr::V4(me) = c.s.plan().unwrap().1.addresses[0].ip else { panic!() };
    let tun = c.tun();
    dns_query(&tun, me).await;
    c.net.send_replace(4242);
    until("reconnect", || c.s.status()["reconnects"] == 1).await;
    dns_query(&tun, me).await;
    drop(c);
    tokio::time::sleep(Duration::from_millis(500)).await;

    let port = free_port();
    let exit = cfg.servers[1].host.clone();
    cfg.mode = SessionMode::HttpProxy;
    cfg.http_listen = format!("127.0.0.1:{port}");
    let _c = Client::start(cfg, Timing::default()).await.unwrap();
    assert_eq!(public_ip(port).await, exit);
}

/// Ask 8.8.8.8 for `example.com` with a hand-made IPv4/UDP packet.
async fn dns_query(tun: &UnixDatagram, me: Ipv4Addr) {
    let mut q = vec![0xAB, 0xCD, 1, 0, 0, 1, 0, 0, 0, 0, 0, 0];
    q.extend_from_slice(b"\x07example\x03com\x00\x00\x01\x00\x01");
    let total = (28 + q.len()) as u16;
    let mut p = vec![0x45, 0];
    p.extend_from_slice(&total.to_be_bytes());
    p.extend_from_slice(&[0, 1, 0, 0, 64, 17, 0, 0]);
    p.extend_from_slice(&me.octets());
    p.extend_from_slice(&[8, 8, 8, 8]);
    let sum = p.chunks(2).fold(0u32, |a, c| a + u16::from_be_bytes([c[0], c[1]]) as u32);
    let sum = !(((sum & 0xffff) + (sum >> 16)) as u16);
    p[10..12].copy_from_slice(&sum.to_be_bytes());
    p.extend_from_slice(&[0x9C, 0x40, 0, 53]);
    p.extend_from_slice(&(8 + q.len() as u16).to_be_bytes());
    p.extend_from_slice(&[0, 0]); // UDP checksum is optional on IPv4
    p.extend_from_slice(&q);
    let mut buf = [0u8; 2048];
    for _ in 0..5 {
        tun.send(&p).unwrap();
        let end = Instant::now() + Duration::from_secs(3);
        while Instant::now() < end {
            if let Ok(n) = tun.recv(&mut buf) {
                // From 8.8.8.8:53, our transaction id, response bit set.
                if n > 40 && buf[12..16] == [8, 8, 8, 8] && buf[28..30] == [0xAB, 0xCD] && buf[30] & 0x80 != 0 {
                    return;
                }
            }
            tokio::time::sleep(Duration::from_millis(10)).await;
        }
    }
    panic!("no DNS answer through the tunnel");
}
