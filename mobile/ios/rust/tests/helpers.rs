//! The functions of the C ABI that need no tunnel, and misuse of all of them.

mod common;

use common::client::*;
use common::mock::{Behavior, Mock, PSK};
use entrotunnel_core::config::{SessionMode, TransportKind::*};
use entrotunnel_ios::*;
use serde_json::{json, Value};
use std::ptr::null;
use std::time::{Duration, Instant};

fn sample() -> Value {
    json!({
        "name": "Home", "selected_server": "b",
        "servers": [
            {"name": "a", "host": "203.0.113.1", "port": 8443, "transport": "tcp", "token": "t1", "noise_psk": PSK},
            {"name": "b", "host": "vpn.example.com", "port": 443, "transport": "ws", "token": "t2", "noise_psk": "",
             "tls_skip_verify": true, "server_name": "front.example.com"}
        ]
    })
}

fn call(f: unsafe extern "C" fn(*const std::ffi::c_char) -> *mut std::ffi::c_char, argument: &str) -> Value {
    object(unsafe { f(c(argument).as_ptr()) })
}

#[test]
fn link_round_trip() {
    // Keys only the app knows are ignored.
    let mut input = sample();
    input["id"] = "7".into();
    let link = call(et_profile_to_link, &input.to_string())["link"].as_str().unwrap().to_string();
    assert!(link.starts_with("entro://"));
    assert_eq!(call(et_profile_from_link, &link), sample());
    assert_eq!(call(et_profile_from_link, &format!("  {link}\n")), sample());
}

#[test]
fn toml_round_trip() {
    let bundle = json!({"profiles": [sample(), {"name": "Work", "servers": [sample()["servers"][0]]}]});
    let toml = call(et_profiles_to_toml, &bundle.to_string())["toml"].as_str().unwrap().to_string();
    assert_eq!(call(et_profiles_from_toml, &toml), bundle);
    let single = format!(
        "name = \"cli\"\nmode = \"vpn\"\n[[servers]]\nname = \"a\"\nhost = \"203.0.113.1\"\nport = 1\ntoken = \"t\"\nnoise_psk = \"{PSK}\"\n"
    );
    let imported = call(et_profiles_from_toml, &single);
    assert_eq!(imported["profiles"][0]["name"], "cli");
    assert_eq!(imported["profiles"][0]["servers"][0]["host"], "203.0.113.1");
}

#[test]
fn malformed_text_is_an_error() {
    for text in ["", "entro://", "entro://%%%", "entro://e30=", "{}", "null", "\u{1F980}"] {
        error(&call(et_profile_from_link, text));
    }
    for text in ["", "{", "[]", "{}", "{\"name\": 1}"] {
        error(&call(et_profile_to_link, text));
        error(&call(et_ping_1s, text));
    }
    error(&call(et_profiles_to_toml, "{\"profiles\": 3}"));
    for text in ["", "x = 1", "[[profiles]]\nname = 3"] {
        error(&call(et_profiles_from_toml, text));
    }
    let broken = call(et_profiles_from_toml, "mode = \"vpn\"\nnoise_psk = c2VjcmV0\n");
    let message = error(&broken);
    assert!(message.contains("line 2") && !message.contains("c2VjcmV0") && !message.contains('\n'), "{message:?}");
}

unsafe extern "C" fn et_ping_1s(server: *const std::ffi::c_char) -> *mut std::ffi::c_char {
    unsafe { et_ping(server, 1000) }
}

#[test]
fn psk() {
    let psk = object(et_generate_psk())["psk"].as_str().unwrap().to_string();
    assert_ne!(object(et_generate_psk())["psk"], psk.as_str());
    let valid = |s: &str| unsafe { et_validate_psk(c(s).as_ptr()) };
    assert!(valid(&psk) && valid(PSK));
    for bad in ["", "abc", "c2hvcnQ=", &format!("{PSK}{PSK}")] {
        assert!(!valid(bad), "{bad:?}");
    }
}

#[test]
fn null_and_bad_utf8_are_tolerated() {
    let bad = c"\xff\xfe".as_ptr();
    unsafe {
        et_string_free(std::ptr::null_mut());
        for text in [null(), bad] {
            for f in [et_profile_from_link, et_profile_to_link, et_profiles_from_toml, et_profiles_to_toml, et_ping_1s] {
                error(&object(f(text)));
            }
            error(&object(et_probe(text, text, 100)));
            assert!(!et_validate_psk(text));
            et_log_init(text, 0);
            et_log(2, text);
            let none = std::ptr::null_mut();
            assert!(et_tunnel_new(text, text, none, None, None, std::ptr::null_mut()).is_null());
            let mut failure = std::ptr::null_mut();
            assert!(et_tunnel_new(text, text, none, None, None, &mut failure).is_null());
            assert!(!take(failure).is_empty());
        }
        let mut failure = std::ptr::null_mut();
        let (p, s) = (c(&sample().to_string()), c("{\"mode\": \"vpn\"}"));
        assert!(et_tunnel_new(p.as_ptr(), s.as_ptr(), std::ptr::null_mut(), None, None, &mut failure).is_null());
        assert!(take(failure).contains("callback"));

        let t = std::ptr::null_mut();
        error(&object(et_tunnel_connect(t, 1)));
        error(&object(et_tunnel_status(t)));
        et_tunnel_start(t);
        assert!(!et_tunnel_send(t, null(), 0));
        assert!(!et_tunnel_send(t, [0x45u8; 20].as_ptr(), 20));
        et_tunnel_path_update(t, true, true);
        et_tunnel_wake(t);
        et_tunnel_stop(t);
        et_tunnel_free(t);
    }
}

#[test]
fn ping_measures_without_a_session() {
    for kind in [Tcp, Ws, Quic] {
        let server = Mock::start(kind);
        let mut entry = server.entry("a");
        for host in ["127.0.0.1", "localhost"] {
            entry["host"] = host.into();
            let result = object(unsafe { et_ping(c(&entry.to_string()).as_ptr(), 5000) });
            assert!(result["ms"].as_u64().unwrap() < 5000, "{result}");
        }
        assert!(server.hellos().is_empty());
    }
    let dead = json!({"name": "a", "host": "127.0.0.1", "port": common::mock::free_port(), "token": "", "noise_psk": PSK});
    error(&call(et_ping_1s, &dead.to_string()));
}

fn probe(profile: Value, settings: Value, timeout_ms: u32) -> Value {
    object(unsafe { et_probe(c(&profile.to_string()).as_ptr(), c(&settings.to_string()).as_ptr(), timeout_ms) })
}

#[test]
fn probe_reports_the_session_and_ends_it() {
    let v6 = Behavior { assigned_ip6: "fd66::a42:2".parse().ok(), ..Behavior::default() };
    let (a, b) = (Mock::start(Quic), Mock::with(Ws, v6));
    let servers = profile(vec![a.entry("a"), b.entry("b")]);
    let one = probe(servers.clone(), json!({"mode": "global_proxy"}), 5000);
    assert_eq!((&one["assigned_ip"], &one["assigned_ip6"], &one["hops"]), (&json!("10.66.0.2"), &Value::Null, &json!(1)));
    assert!(one["ms"].is_u64());
    let two = probe(servers, json!({"mode": "global_proxy", "chain": ["a", "b"]}), 5000);
    assert_eq!((&two["assigned_ip6"], &two["hops"]), (&json!("fd66::a42:2"), &json!(2)));
    // The mode counts at the egress; a relay only forwards streams.
    let modes = |server: &Mock| server.hellos().iter().map(|h| h.mode).collect::<Vec<_>>();
    assert_eq!(modes(&a), [SessionMode::GlobalProxy, SessionMode::HttpProxy]);
    assert_eq!(modes(&b), [SessionMode::GlobalProxy]);
    assert!(a.hellos().iter().chain(&b.hellos()).all(|h| !h.join_vpn));
    wait("the sessions to end", || a.live() + b.live() == 0);
}

#[test]
fn probe_failures() {
    let server = Mock::with(Tcp, Behavior { reject: Some("unknown token".into()), ..Behavior::default() });
    let rejected = probe(profile(vec![server.entry("a")]), json!({"mode": "vpn"}), 5000);
    assert!(error(&rejected).contains("unknown token"));

    let listener = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
    let mut entry = server.entry("a");
    entry["port"] = listener.local_addr().unwrap().port().into();
    let start = Instant::now();
    assert!(error(&probe(profile(vec![entry]), json!({"mode": "vpn"}), 200)).contains("timed out"));
    assert!(start.elapsed() < Duration::from_secs(2));
    error(&probe(profile(vec![]), json!({"mode": "vpn"}), 200));
}
