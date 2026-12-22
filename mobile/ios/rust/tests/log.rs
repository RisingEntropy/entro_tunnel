//! The log is global to the process, so this is a test binary with one test.

mod common;

use common::client::*;
use common::mock::{Mock, PSK, TOKEN};
use entrotunnel_core::config::TransportKind::*;
use entrotunnel_ios::*;
use serde_json::json;

#[test]
fn log_is_complete_bounded_and_free_of_secrets() {
    let dir = std::env::temp_dir().join(format!("et-log-test-{}", std::process::id()));
    std::fs::create_dir_all(&dir).unwrap();
    let path = dir.join("core.log");
    let other = dir.join("other.log");
    let log = |level, text: &str| unsafe { et_log(level, c(text).as_ptr()) };

    log(0, "before init");
    let max = 8 * 1024;
    unsafe {
        et_log_init(c(path.to_str().unwrap()).as_ptr(), max);
        et_log_init(c(other.to_str().unwrap()).as_ptr(), max);
    }
    for (level, name) in [(-5, "ERROR"), (0, "ERROR"), (1, "WARN "), (2, "INFO "), (3, "DEBUG"), (9, "DEBUG")] {
        log(level, &format!("level {level}"));
        let text = std::fs::read_to_string(&path).unwrap();
        let line = text.lines().last().unwrap();
        assert_eq!(line[24..], format!(" {name} level {level}"));
        let shape: String = line[..24].chars().map(|c| if c.is_ascii_digit() { '0' } else { c }).collect();
        assert_eq!(shape, "0000-00-00T00:00:00.000Z");
    }

    // Everything that handles secrets: links, a chain, a rejection, bad input.
    let (a, b) = (Mock::start(Tcp), Mock::start(Ws));
    let servers = profile(vec![a.entry("a"), b.entry("b")]);
    let link = object(unsafe { et_profile_to_link(c(&servers.to_string()).as_ptr()) })["link"].as_str().unwrap().to_string();
    log(2, &format!("importing {link}"));
    object(unsafe { et_profile_from_link(c(&link).as_ptr()) });
    let routes = json!([{"target": "not/valid", "via": "tunnel"}, {"target": "192.0.2.0/24", "via": "eth0"}]);
    let settings = json!({"mode": "global_proxy", "chain": ["a", "b"], "join_vpn": true, "routes": routes});
    let client = Client::new(servers, settings, fast());
    client.connect();
    client.start();
    client.round_trip(&udp4(1));
    b.drop_sessions();
    client.wait_reconnected(1);
    b.change(|x| x.reject = Some("unknown token".into()));
    b.drop_sessions();
    wait("the verdict", || client.state() == "stopped");
    drop(client);

    let text = std::fs::read_to_string(&path).unwrap();
    for expected in ["not/valid", "eth0", "join_vpn is ignored", "connected: address 10.66.0.2/24", "connection lost", "giving up", "entro://[redacted]"] {
        assert!(text.contains(expected), "{expected:?} not in the log:\n{text}");
    }
    for secret in [TOKEN, PSK, &link[8..40], "before init"] {
        assert!(!text.contains(secret), "{secret:?} in the log:\n{text}");
    }
    assert!(!other.exists());

    std::thread::scope(|scope| {
        for thread in 0..4 {
            scope.spawn(move || (0..200).for_each(|i| log(2, &format!("thread {thread} line {i}"))));
        }
    });
    let rotated = dir.join("core.log.1");
    for file in [&path, &rotated] {
        let text = std::fs::read_to_string(file).unwrap();
        assert!(text.len() as u64 <= max);
        assert!(text.lines().all(|l| l.contains(" INFO  thread ") || file == &rotated), "torn line");
    }
    std::fs::remove_dir_all(&dir).unwrap();
}
