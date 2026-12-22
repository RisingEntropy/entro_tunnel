//! One tunnel as the host sees it: its runtime, callbacks, packet queues and
//! status. The connection itself is run by [`crate::engine`].

use crate::dial::Plan;
use crate::engine::Engine;
use crate::netcfg::NetworkConfig;
use crate::packet;
use crate::resolve::MAX_ROUTE_LOOKUPS;
use crate::timing::Timing;
use entrotunnel_core::protocol::{PeerInfo, Welcome};
use serde::Serialize;
use std::collections::VecDeque;
use std::ffi::{c_char, c_void, CString};
use std::net::{Ipv4Addr, Ipv6Addr};
use std::sync::atomic::{AtomicBool, AtomicU64, Ordering};
use std::sync::{Arc, Condvar, Mutex, MutexGuard, PoisonError};
use std::time::Duration;
use tokio::runtime::Runtime;
use tokio::sync::{mpsc, watch, Notify};
use tokio::task::JoinHandle;
use tokio::time::Instant;
use tokio_util::sync::CancellationToken;
use tracing::{error, info};

pub type PacketsFn = unsafe extern "C" fn(*mut c_void, *const *const u8, *const usize, *const i32, usize);
pub type EventFn = unsafe extern "C" fn(*mut c_void, *const c_char);

const WORKERS: usize = 2;
/// For name lookups; a lookup that hangs keeps its thread.
const BLOCKING_THREADS: usize = MAX_ROUTE_LOOKUPS + 4;
const STACK_BYTES: usize = 1024 * 1024;
const UPLINK_PACKETS: usize = 1024;
const DOWNLINK_PACKETS: usize = 256;
const PACKETS_PER_CALLBACK: usize = 64;
/// More than any MTU in use; bounds the memory held by the queues.
const MAX_PACKET: usize = 16 * 1024;
const STOPPED: &str = "the tunnel was stopped";

/// State under these locks stays valid at every step, so poisoning is harmless.
pub fn lock<T>(m: &Mutex<T>) -> MutexGuard<'_, T> {
    m.lock().unwrap_or_else(PoisonError::into_inner)
}

/// Lets one callback at a time through, until closed.
#[derive(Default)]
struct Gate {
    state: Mutex<GateState>,
    idle: Condvar,
}

#[derive(Default)]
struct GateState {
    closed: bool,
    running: bool,
}

impl Gate {
    fn run(&self, call: impl FnOnce()) {
        {
            let mut s = self.idle.wait_while(lock(&self.state), |s| s.running).unwrap_or_else(PoisonError::into_inner);
            if s.closed {
                return;
            }
            s.running = true;
        }
        call();
        lock(&self.state).running = false;
        self.idle.notify_all();
    }

    /// Does not wait, so that a callback may stop the tunnel.
    fn close(&self) {
        lock(&self.state).closed = true;
    }

    fn wait_idle(&self) {
        drop(self.idle.wait_while(lock(&self.state), |s| s.running).unwrap_or_else(PoisonError::into_inner));
    }
}

pub struct Callbacks {
    ctx: *mut c_void,
    on_packets: PacketsFn,
    on_event: EventFn,
    packets: Gate,
    events: Gate,
}

// SAFETY: the C contract requires callbacks and `ctx` to be usable from any thread.
unsafe impl Send for Callbacks {}
// SAFETY: as above; the gates serialize the calls.
unsafe impl Sync for Callbacks {}

impl Callbacks {
    pub fn new(ctx: *mut c_void, on_packets: PacketsFn, on_event: EventFn) -> Self {
        Callbacks { ctx, on_packets, on_event, packets: Gate::default(), events: Gate::default() }
    }

    fn deliver(&self, batch: &[Vec<u8>]) {
        for batch in batch.chunks(PACKETS_PER_CALLBACK) {
            let mut pointers = [std::ptr::null(); PACKETS_PER_CALLBACK];
            let mut lengths = [0; PACKETS_PER_CALLBACK];
            let mut families = [0; PACKETS_PER_CALLBACK];
            let mut count = 0;
            for p in batch {
                let Some(family) = packet::family(p) else { continue };
                pointers[count] = p.as_ptr();
                lengths[count] = p.len();
                families[count] = family;
                count += 1;
            }
            if count > 0 {
                self.packets.run(|| {
                    // SAFETY: the arrays have `count` valid entries that outlive the
                    // call; the gate guarantees that `ctx` is still alive.
                    unsafe {
                        (self.on_packets)(self.ctx, pointers.as_ptr(), lengths.as_ptr(), families.as_ptr(), count)
                    }
                });
            }
        }
    }

    fn event(&self, event: &Event) {
        // serde_json escapes NUL, so this conversion cannot fail.
        let Ok(json) = CString::new(event.to_json()) else { return };
        // SAFETY: `json` outlives the call; the gate guarantees that `ctx` is alive.
        self.events.run(|| unsafe { (self.on_event)(self.ctx, json.as_ptr()) });
    }
}

#[derive(Debug)]
pub enum Event {
    Connected,
    Reconnecting(String),
    Config(NetworkConfig),
    Fatal(String),
}

impl Event {
    fn to_json(&self) -> String {
        match self {
            Event::Connected => serde_json::json!({"type": "state", "state": "connected"}),
            Event::Reconnecting(reason) => {
                serde_json::json!({"type": "state", "state": "reconnecting", "reason": reason})
            }
            Event::Config(config) => serde_json::json!({"type": "config", "config": config}),
            Event::Fatal(e) => serde_json::json!({"type": "fatal", "error": e}),
        }
        .to_string()
    }
}

/// Packets from the OS, waiting for the link.
pub struct UplinkQueue {
    packets: Mutex<VecDeque<(Instant, Vec<u8>)>>,
    ready: Notify,
    max_age: Duration,
}

impl UplinkQueue {
    fn new(max_age: Duration) -> Self {
        UplinkQueue { packets: Mutex::default(), ready: Notify::new(), max_age }
    }

    fn push(&self, packet: &[u8]) -> bool {
        let now = Instant::now();
        {
            let mut q = lock(&self.packets);
            if q.len() >= UPLINK_PACKETS {
                // During an outage, make room at the expense of what is outdated.
                while q.front().is_some_and(|(at, _)| now - *at > self.max_age) {
                    q.pop_front();
                }
                if q.len() >= UPLINK_PACKETS {
                    return false;
                }
            }
            q.push_back((now, packet.to_vec()));
        }
        self.ready.notify_one();
        true
    }

    /// Cancel safe. For a single consumer.
    pub async fn pop(&self) -> Vec<u8> {
        loop {
            let next = lock(&self.packets).pop_front();
            match next {
                Some((_, packet)) => return packet,
                None => self.ready.notified().await,
            }
        }
    }

    /// Forget packets that waited too long for a link: their senders have
    /// retransmitted or given up.
    pub fn drop_outdated(&self) {
        let now = Instant::now();
        lock(&self.packets).retain(|(at, _)| now - *at <= self.max_age);
    }
}

/// The physical network, as reported by the host.
#[derive(Clone, Copy, Debug)]
pub struct Path {
    pub satisfied: bool,
    /// Counts the changes to a different network.
    pub changes: u64,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize)]
#[serde(rename_all = "lowercase")]
enum State {
    Idle,
    Connecting,
    Connected,
    Reconnecting,
    Stopped,
}

struct Status {
    state: State,
    assigned: Option<(Ipv4Addr, Option<Ipv6Addr>)>,
    reconnects: u64,
    connected_at: Option<Instant>,
    peers: Vec<PeerInfo>,
    unresolved_rules: Vec<String>,
    last_error: Option<String>,
}

#[derive(Serialize)]
pub struct StatusReport {
    state: State,
    assigned_ip: Option<Ipv4Addr>,
    assigned_ip6: Option<Ipv6Addr>,
    up_bytes: u64,
    down_bytes: u64,
    reconnects: u64,
    connected_secs: Option<u64>,
    peers: Vec<PeerInfo>,
    /// Domains of rules without effect, because they could not be resolved.
    unresolved_rules: Vec<String>,
    last_error: Option<String>,
}

/// What the host's threads and the core's tasks have in common.
pub struct Shared {
    pub timing: Timing,
    pub cancel: CancellationToken,
    pub uplink: UplinkQueue,
    pub path: watch::Sender<Path>,
    pub wake: Notify,
    /// Somebody looks at the status, so the peer list should be current.
    pub peers_wanted: Notify,
    callbacks: Callbacks,
    downlink: mpsc::Sender<Vec<u8>>,
    started: watch::Sender<bool>,
    /// The server carries IPv6; otherwise it is answered locally.
    carries_v6: AtomicBool,
    up_bytes: AtomicU64,
    down_bytes: AtomicU64,
    status: Mutex<Status>,
}

impl Shared {
    pub fn sent(&self, bytes: usize) {
        self.up_bytes.fetch_add(bytes as u64, Ordering::Relaxed);
    }

    /// A packet from the server. Waits while the host is busy.
    pub async fn received(&self, packet: Vec<u8>) {
        self.down_bytes.fetch_add(packet.len() as u64, Ordering::Relaxed);
        if *self.started.borrow() {
            // Fails only while the tunnel is being freed.
            let _ = self.downlink.send(packet).await;
        }
    }

    /// Change the status, unless the tunnel was stopped: that is final.
    fn update(&self, change: impl FnOnce(&mut Status)) {
        let mut s = lock(&self.status);
        if s.state != State::Stopped {
            change(&mut s);
        }
    }

    pub fn set_peers(&self, peers: Vec<PeerInfo>) {
        self.update(|s| s.peers = peers);
    }

    pub fn set_unresolved(&self, rules: Vec<String>) {
        self.update(|s| s.unresolved_rules = rules);
    }

    pub fn set_error(&self, error: &str) {
        self.update(|s| s.last_error = Some(error.into()));
    }

    pub fn set_connected(&self, welcome: &Welcome) {
        self.carries_v6.store(welcome.assigned_ip6.is_some(), Ordering::Relaxed);
        self.update(|s| {
            if s.state == State::Reconnecting {
                s.reconnects += 1;
            }
            s.state = State::Connected;
            s.assigned = Some((welcome.assigned_ip, welcome.assigned_ip6));
            s.connected_at = Some(Instant::now());
            s.last_error = None;
        });
    }

    pub fn set_reconnecting(&self, reason: &str) {
        self.update(|s| {
            s.state = State::Reconnecting;
            s.connected_at = None;
            s.last_error = Some(reason.into());
        });
    }

    /// End everything but the delivery of pending events.
    pub fn finish(&self, error: Option<&str>) {
        self.update(|s| {
            s.state = State::Stopped;
            s.connected_at = None;
            s.peers.clear();
            if let Some(e) = error {
                s.last_error = Some(e.into());
            }
        });
        self.cancel.cancel();
    }
}

async fn packet_pump(shared: Arc<Shared>, mut packets: mpsc::Receiver<Vec<u8>>) {
    let mut batch = Vec::new();
    loop {
        tokio::select! {
            _ = shared.cancel.cancelled() => return,
            _ = packets.recv_many(&mut batch, PACKETS_PER_CALLBACK) => {}
        }
        shared.callbacks.deliver(&batch);
        batch.clear();
    }
}

async fn event_pump(shared: Arc<Shared>, mut events: mpsc::UnboundedReceiver<Event>) {
    let mut started = shared.started.subscribe();
    // Until the host is ready, only the outcome of what happened matters.
    let (mut config, mut state) = (None, None);
    loop {
        tokio::select! {
            biased;
            _ = started.wait_for(|s| *s) => break,
            Some(event) = events.recv() => match event {
                Event::Config(_) => config = Some(event),
                _ => state = Some(event),
            },
        }
    }
    for event in config.iter().chain(&state) {
        shared.callbacks.event(event);
    }
    while let Some(event) = events.recv().await {
        shared.callbacks.event(&event);
    }
}

pub struct EtTunnel {
    shared: Arc<Shared>,
    plan: Plan,
    events: mpsc::UnboundedSender<Event>,
    runtime: Runtime,
    engine: Mutex<Option<JoinHandle<()>>>,
}

impl EtTunnel {
    pub fn new(plan: Plan, callbacks: Callbacks, timing: Timing) -> Result<Self, String> {
        let runtime = tokio::runtime::Builder::new_multi_thread()
            .worker_threads(WORKERS)
            .max_blocking_threads(BLOCKING_THREADS)
            .thread_stack_size(STACK_BYTES)
            .thread_name("entrotunnel")
            .enable_all()
            .build()
            .map_err(|e| format!("cannot start the runtime: {e}"))?;
        let (downlink, packets) = mpsc::channel(DOWNLINK_PACKETS);
        let (events, event_rx) = mpsc::unbounded_channel();
        let shared = Arc::new(Shared {
            cancel: CancellationToken::new(),
            uplink: UplinkQueue::new(timing.uplink_max_age),
            path: watch::Sender::new(Path { satisfied: true, changes: 0 }),
            wake: Notify::new(),
            peers_wanted: Notify::new(),
            callbacks,
            downlink,
            started: watch::Sender::new(false),
            carries_v6: AtomicBool::new(false),
            up_bytes: AtomicU64::new(0),
            down_bytes: AtomicU64::new(0),
            status: Mutex::new(Status {
                state: State::Idle,
                assigned: None,
                reconnects: 0,
                connected_at: None,
                peers: Vec::new(),
                unresolved_rules: Vec::new(),
                last_error: None,
            }),
            timing,
        });
        runtime.spawn(packet_pump(shared.clone(), packets));
        runtime.spawn(event_pump(shared.clone(), event_rx));
        Ok(EtTunnel { shared, plan, events, runtime, engine: Mutex::new(None) })
    }

    pub fn connect(&self, limit: Duration) -> Result<NetworkConfig, String> {
        {
            let mut s = lock(&self.shared.status);
            match s.state {
                State::Idle => s.state = State::Connecting,
                State::Stopped => return Err(STOPPED.into()),
                _ => return Err("the tunnel is already connecting or connected".into()),
            }
        }
        let mut engine = Engine::new(self.shared.clone(), self.plan.clone(), self.events.clone());
        let result = self.runtime.block_on(async {
            tokio::select! {
                biased;
                _ = self.shared.cancel.cancelled() => Err(STOPPED.to_string()),
                r = tokio::time::timeout(limit, engine.connect()) => r.unwrap_or_else(|_| {
                    let last = lock(&self.shared.status).last_error.clone();
                    Err(last.map_or("timed out".into(), |e| format!("timed out; last error: {e}")))
                }),
            }
        });
        match result {
            Ok((link, config)) => {
                self.shared.set_connected(&link.welcome);
                // Also after a stop in the meantime, to close the link properly.
                *lock(&self.engine) = Some(self.runtime.spawn(engine.run(link, config.clone())));
                if self.shared.cancel.is_cancelled() {
                    return Err(STOPPED.into());
                }
                Ok(config)
            }
            Err(e) => {
                if !self.shared.cancel.is_cancelled() {
                    error!("cannot connect: {e}");
                }
                self.shared.update(|s| {
                    s.state = State::Idle;
                    s.last_error = Some(e.clone());
                });
                Err(e)
            }
        }
    }

    pub fn start(&self) {
        self.shared.started.send_replace(true);
    }

    pub fn send(&self, packet: &[u8]) -> bool {
        if packet.len() > MAX_PACKET || self.shared.cancel.is_cancelled() {
            return false;
        }
        match packet::family(packet) {
            Some(libc::AF_INET6) if !self.shared.carries_v6.load(Ordering::Relaxed) => {
                *self.shared.started.borrow()
                    && packet::reject_v6(packet).is_some_and(|r| self.shared.downlink.try_send(r).is_ok())
            }
            Some(_) => self.shared.uplink.push(packet),
            None => false,
        }
    }

    pub fn path_update(&self, satisfied: bool, changed: bool) {
        self.shared.path.send_modify(|p| {
            p.satisfied = satisfied;
            p.changes += u64::from(changed);
        });
    }

    pub fn wake(&self) {
        self.shared.wake.notify_one();
    }

    pub fn status(&self) -> StatusReport {
        self.shared.peers_wanted.notify_one();
        let s = lock(&self.shared.status);
        StatusReport {
            state: s.state,
            assigned_ip: s.assigned.map(|a| a.0),
            assigned_ip6: s.assigned.and_then(|a| a.1),
            up_bytes: self.shared.up_bytes.load(Ordering::Relaxed),
            down_bytes: self.shared.down_bytes.load(Ordering::Relaxed),
            reconnects: s.reconnects,
            connected_secs: s.connected_at.map(|t| t.elapsed().as_secs()),
            peers: s.peers.clone(),
            unresolved_rules: s.unresolved_rules.clone(),
            last_error: s.last_error.clone(),
        }
    }

    pub fn stop(&self) {
        self.shared.callbacks.packets.close();
        self.shared.callbacks.events.close();
        self.shared.finish(None);
    }

    /// Stop, and return once no callback runs or can ever run again.
    pub fn shut_down(self) {
        self.stop();
        self.shared.callbacks.packets.wait_idle();
        self.shared.callbacks.events.wait_idle();
        let limit = self.shared.timing.close_timeout * 2;
        if let Some(engine) = lock(&self.engine).take() {
            // Give the link a chance to say goodbye.
            if self.runtime.block_on(async { tokio::time::timeout(limit, engine).await }).is_err() {
                info!("the connection did not close in time");
            }
        }
        // Not a plain drop: that would wait for a name lookup that hangs. A
        // thread left behind only holds memory of its own.
        self.runtime.shutdown_timeout(limit);
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[tokio::test]
    async fn full_queue_drops_new_packets_unless_old_ones_are_outdated() {
        let q = UplinkQueue::new(Duration::from_millis(50));
        for i in 0..UPLINK_PACKETS {
            assert!(q.push(&(i as u32).to_be_bytes()));
        }
        assert!(!q.push(b"one too many"));
        tokio::time::sleep(Duration::from_millis(60)).await;
        assert!(q.push(b"fresh"));
        assert_eq!(q.pop().await, b"fresh");
        assert!(q.push(b"old"));
        tokio::time::sleep(Duration::from_millis(60)).await;
        assert!(q.push(b"new"));
        q.drop_outdated();
        assert_eq!(q.pop().await, b"new");
    }

    #[test]
    fn a_closed_gate_lets_nothing_through_and_waits_for_what_runs() {
        let gate = Arc::new(Gate::default());
        let (entered_tx, entered) = std::sync::mpsc::channel();
        let (release, release_rx) = std::sync::mpsc::channel::<()>();
        let inner = gate.clone();
        let runner = std::thread::spawn(move || {
            inner.run(|| {
                entered_tx.send(()).unwrap();
                release_rx.recv().unwrap();
            });
        });
        entered.recv().unwrap();
        gate.close(); // must not block
        let done = Arc::new(AtomicBool::new(false));
        let waiter = {
            let (gate, done) = (gate.clone(), done.clone());
            std::thread::spawn(move || {
                gate.wait_idle();
                assert!(done.load(Ordering::SeqCst));
            })
        };
        std::thread::sleep(Duration::from_millis(30));
        done.store(true, Ordering::SeqCst);
        release.send(()).unwrap();
        runner.join().unwrap();
        waiter.join().unwrap();
        gate.run(|| panic!("the gate is closed"));
    }
}
