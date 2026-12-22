//! Drives the core through its C functions the way the extension does.

use entrotunnel_ios::timing::Timing;
use entrotunnel_ios::*;
use serde_json::{json, Value};
use std::ffi::{c_char, c_void, CStr, CString};
use std::sync::atomic::{AtomicBool, AtomicUsize, Ordering};
use std::sync::Mutex;
use std::time::{Duration, Instant};

/// Generous: only a failing test waits this long.
pub const PATIENCE: Duration = Duration::from_secs(10);

pub fn ms(n: u64) -> Duration {
    Duration::from_millis(n)
}

/// Production behavior at roughly ten times the speed.
pub fn fast() -> Timing {
    Timing {
        keepalive: ms(400),
        pong_timeout: ms(600),
        send_timeout: ms(1500),
        probe_after: ms(250),
        echo_timeout: ms(500),
        one_way_silence: ms(1500),
        flow_gap: ms(400),
        wake_timeout: ms(500),
        suspended: ms(2000),
        resolve_timeout: ms(5000),
        re_resolve_timeout: ms(1000),
        rules_timeout: ms(5000),
        rules_retry: vec![ms(100)],
        dial_timeout: ms(3000),
        dial_timeout_more: ms(1000),
        dial_timeout_hop: ms(1000),
        backoff: [0, 50, 100, 200].map(ms).to_vec(),
        healthy_after: ms(1000),
        uplink_max_age: ms(500),
        peer_refresh: ms(100),
        close_timeout: ms(150),
    }
}

/// Only an outside event can end a connection.
pub fn patient() -> Timing {
    Timing { keepalive: ms(60_000), probe_after: ms(60_000), one_way_silence: ms(60_000), ..fast() }
}

pub fn c(text: &str) -> CString {
    CString::new(text).unwrap()
}

/// Take ownership of a string returned by the core.
pub fn take(raw: *mut c_char) -> String {
    assert!(!raw.is_null());
    let text = unsafe { CStr::from_ptr(raw) }.to_str().unwrap().to_string();
    unsafe { et_string_free(raw) };
    text
}

pub fn object(raw: *mut c_char) -> Value {
    let value: Value = serde_json::from_str(&take(raw)).unwrap();
    assert!(value.is_object());
    value
}

pub fn error(value: &Value) -> &str {
    value["error"].as_str().unwrap_or_else(|| panic!("expected an error, got {value}"))
}

pub fn profile(servers: Vec<Value>) -> Value {
    json!({ "name": "test", "servers": servers })
}

/// What the callbacks saw.
#[derive(Default)]
pub struct Recorder {
    pub packets: Mutex<Vec<(i32, Vec<u8>)>>,
    pub events: Mutex<Vec<Value>>,
    pub largest_batch: AtomicUsize,
    /// How long a packet callback takes.
    pub delay_ms: AtomicUsize,
    in_packets: AtomicBool,
    in_event: AtomicBool,
    pub overlapped: AtomicBool,
    pub calls: AtomicUsize,
    /// Set by the test once no callback may run anymore.
    pub closed: AtomicBool,
    pub late: AtomicBool,
}

impl Recorder {
    fn enter(&self, flag: &AtomicBool) {
        self.calls.fetch_add(1, Ordering::SeqCst);
        if flag.swap(true, Ordering::SeqCst) {
            self.overlapped.store(true, Ordering::SeqCst);
        }
        if self.closed.load(Ordering::SeqCst) {
            self.late.store(true, Ordering::SeqCst);
        }
    }
}

unsafe extern "C" fn on_packets(
    ctx: *mut c_void,
    packets: *const *const u8,
    lengths: *const usize,
    families: *const i32,
    count: usize,
) {
    let r = unsafe { &*ctx.cast::<Recorder>() };
    r.enter(&r.in_packets);
    r.largest_batch.fetch_max(count, Ordering::SeqCst);
    for i in 0..count {
        let (packet, length, family) = unsafe { (*packets.add(i), *lengths.add(i), *families.add(i)) };
        let packet = unsafe { std::slice::from_raw_parts(packet, length) }.to_vec();
        r.packets.lock().unwrap().push((family, packet));
    }
    std::thread::sleep(ms(r.delay_ms.load(Ordering::SeqCst) as u64));
    r.in_packets.store(false, Ordering::SeqCst);
}

unsafe extern "C" fn on_event(ctx: *mut c_void, json: *const c_char) {
    let r = unsafe { &*ctx.cast::<Recorder>() };
    r.enter(&r.in_event);
    let text = unsafe { CStr::from_ptr(json) }.to_str().unwrap();
    r.events.lock().unwrap().push(serde_json::from_str(text).unwrap());
    r.in_event.store(false, Ordering::SeqCst);
}

pub struct Client {
    raw: *mut EtTunnel,
    pub seen: Box<Recorder>,
}

// SAFETY: the C ABI allows calls from any thread.
unsafe impl Send for Client {}
unsafe impl Sync for Client {}

impl Client {
    pub fn try_new(profile: &Value, settings: &Value, timing: Timing) -> Result<Self, String> {
        let seen = Box::<Recorder>::default();
        let ctx = std::ptr::from_ref(&*seen).cast_mut().cast();
        let mut failure = std::ptr::null_mut();
        let (profile, settings) = (c(&profile.to_string()), c(&settings.to_string()));
        let raw = unsafe {
            tunnel_new(profile.as_ptr(), settings.as_ptr(), ctx, Some(on_packets), Some(on_event), &mut failure, timing)
        };
        if raw.is_null() {
            return Err(take(failure));
        }
        assert!(failure.is_null());
        Ok(Client { raw, seen })
    }

    pub fn new(profile: Value, settings: Value, timing: Timing) -> Self {
        Self::try_new(&profile, &settings, timing).unwrap()
    }

    /// Connected and started, in the default mode.
    pub fn up(profile: Value, timing: Timing) -> Self {
        let client = Self::new(profile, json!({"mode": "global_proxy"}), timing);
        client.connect();
        client.start();
        client
    }

    pub fn try_connect(&self, limit: Duration) -> Value {
        object(unsafe { et_tunnel_connect(self.raw, limit.as_millis() as u32) })
    }

    pub fn connect(&self) -> Value {
        let config = self.try_connect(PATIENCE);
        assert!(config.get("error").is_none(), "{config}");
        config
    }

    pub fn start(&self) {
        unsafe { et_tunnel_start(self.raw) }
    }
    pub fn stop(&self) {
        unsafe { et_tunnel_stop(self.raw) }
    }
    pub fn wake(&self) {
        unsafe { et_tunnel_wake(self.raw) }
    }
    pub fn path(&self, satisfied: bool, changed: bool) {
        unsafe { et_tunnel_path_update(self.raw, satisfied, changed) }
    }
    pub fn send(&self, packet: &[u8]) -> bool {
        unsafe { et_tunnel_send(self.raw, packet.as_ptr(), packet.len()) }
    }
    pub fn status(&self) -> Value {
        object(unsafe { et_tunnel_status(self.raw) })
    }
    pub fn state(&self) -> String {
        self.status()["state"].as_str().unwrap().to_string()
    }
    pub fn reconnects(&self) -> u64 {
        self.status()["reconnects"].as_u64().unwrap()
    }

    pub fn packets(&self) -> Vec<(i32, Vec<u8>)> {
        self.seen.packets.lock().unwrap().clone()
    }

    /// The events so far: "connected", "reconnecting", "config" or "fatal".
    pub fn events(&self) -> Vec<String> {
        let name = |e: &Value| e["state"].as_str().or(e["type"].as_str()).unwrap().to_string();
        self.seen.events.lock().unwrap().iter().map(name).collect()
    }

    pub fn last_event(&self) -> Value {
        self.seen.events.lock().unwrap().last().cloned().unwrap()
    }

    /// Send `packet` until it comes back.
    pub fn round_trip(&self, packet: &[u8]) {
        let before = self.packets().len();
        wait("a packet to come back", || {
            self.send(packet);
            std::thread::sleep(ms(20));
            self.packets().len() > before
        });
    }

    /// Wait for `n` completed reconnects and working traffic.
    pub fn wait_reconnected(&self, n: u64) {
        wait("the reconnect", || self.reconnects() >= n && self.state() == "connected");
        self.round_trip(&udp4(1));
    }
}

impl Drop for Client {
    fn drop(&mut self) {
        unsafe { et_tunnel_free(self.raw) };
        self.seen.closed.store(true, Ordering::SeqCst);
        std::thread::sleep(ms(5));
        assert!(!self.seen.overlapped.load(Ordering::SeqCst), "callbacks ran concurrently");
        assert!(!self.seen.late.load(Ordering::SeqCst), "callback after the end");
    }
}

#[track_caller]
pub fn wait(what: &str, mut done: impl FnMut() -> bool) {
    let deadline = Instant::now() + PATIENCE;
    while !done() {
        assert!(Instant::now() < deadline, "timed out waiting for {what}");
        std::thread::sleep(ms(5));
    }
}

/// A UDP packet from the default address to 192.0.2.1; checksums are left out.
pub fn udp4(tag: u8) -> Vec<u8> {
    let mut p = vec![0x45, 0, 0, 32, 0, 0, 0, 0, 64, 17, 0, 0, 10, 66, 0, 2, 192, 0, 2, 1];
    p.extend_from_slice(&[0, 1, 0, 2, 0, 12, 0, 0, tag, tag, tag, tag]);
    p
}

/// An IPv6 packet from fd66::a42:2 to 2001:db8::1.
pub fn ip6(next_header: u8, body: &[u8]) -> Vec<u8> {
    let mut p = vec![0x60, 0, 0, 0];
    p.extend_from_slice(&(body.len() as u16).to_be_bytes());
    p.extend_from_slice(&[next_header, 64]);
    p.extend_from_slice(&"fd66::a42:2".parse::<std::net::Ipv6Addr>().unwrap().octets());
    p.extend_from_slice(&"2001:db8::1".parse::<std::net::Ipv6Addr>().unwrap().octets());
    p.extend_from_slice(body);
    p
}
