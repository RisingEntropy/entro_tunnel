//! The packet tunnel against the mock server, through the C ABI.

mod common;

use common::client::*;
use common::mock::{free_port, Behavior, Mock, GATEWAY, TOKEN};
use entrotunnel_core::config::{SessionMode, TransportKind::*};
use entrotunnel_core::protocol::PeerInfo;
use entrotunnel_ios::timing::Timing;
use serde_json::{json, Value};
use std::io::{Read, Write};
use std::net::{Ipv4Addr, Ipv6Addr, SocketAddr, TcpListener, TcpStream};
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant};

fn global() -> Value {
    json!({ "mode": "global_proxy" })
}

fn single(server: &Mock) -> Value {
    profile(vec![server.entry("a")])
}

// ---- connecting ------------------------------------------------------------

#[test]
fn carries_packets_on_every_transport() {
    for kind in [Tcp, Ws, Quic] {
        let server = Mock::start(kind);
        let client = Client::new(single(&server), global(), fast());
        assert_eq!(client.state(), "idle");
        let config = client.connect();
        assert_eq!(config["remote_address"], "127.0.0.1");
        assert_eq!(config["ipv4"], json!({"address": "10.66.0.2", "prefix_len": 24, "netmask": "255.255.255.0"}));
        client.start();
        assert!(client.send(&udp4(7)));
        wait("the reflected packet", || !client.packets().is_empty());
        let (family, packet) = client.packets().remove(0);
        assert_eq!(family, libc::AF_INET);
        assert_eq!((&packet[12..16], &packet[16..20], &packet[28..]), (&[192, 0, 2, 1][..], &[10, 66, 0, 2][..], &[7; 4][..]));

        let status = client.status();
        assert_eq!(status["state"], "connected");
        assert_eq!(status["assigned_ip"], "10.66.0.2");
        assert_eq!((&status["up_bytes"], &status["down_bytes"]), (&json!(32), &json!(32)), "probes do not count");
        assert_eq!((&status["reconnects"], &status["connected_secs"]), (&json!(0), &json!(0)));
        assert_eq!((&status["assigned_ip6"], &status["last_error"]), (&Value::Null, &Value::Null));

        let hello = &server.hellos()[0];
        assert_eq!((hello.mode, hello.join_vpn, hello.token.as_str()), (SessionMode::GlobalProxy, false, TOKEN));
        drop(client);
        wait("the server to see the end", || server.live() == 0);
    }
}

#[test]
fn a_server_can_be_an_ipv6_address() {
    for kind in [Tcp, Ws, Quic] {
        let server = Mock::bind(kind, (Ipv6Addr::LOCALHOST, free_port()).into(), Behavior::default()).unwrap();
        let mut entry = server.entry("a");
        entry["host"] = "::1".into();
        let client = Client::up(profile(vec![entry]), fast());
        client.round_trip(&udp4(1));
    }
}

#[test]
fn passes_requested_address_and_name() {
    let server = Mock::start(Tcp);
    let settings = json!({"mode": "vpn", "requested_ip": "10.66.0.9", "client_name": "phone"});
    Client::new(single(&server), settings, fast()).connect();
    let hello = server.hellos().remove(0);
    assert_eq!(hello.requested_ip, Some(Ipv4Addr::new(10, 66, 0, 9)));
    assert_eq!(hello.client_name.as_deref(), Some("phone"));
    assert_eq!(hello.mode, SessionMode::Vpn);
}

#[test]
fn tries_all_addresses_of_a_name() {
    // "localhost" is ::1 as well, where nothing listens.
    let server = Mock::start(Tcp);
    let mut entry = server.entry("a");
    entry["host"] = "localhost".into();
    let client = Client::new(profile(vec![entry]), global(), fast());
    assert_eq!(client.connect()["remote_address"], "127.0.0.1");
    server.drop_sessions();
    client.start();
    client.wait_reconnected(1);
}

#[test]
fn lists_peers_for_members_only() {
    let peers = vec![PeerInfo { ip: Ipv4Addr::new(10, 66, 0, 3), name: "laptop".into(), ip6: None }];
    let server = Mock::with(Tcp, Behavior { peers, ..Behavior::default() });
    for settings in [json!({"mode": "vpn"}), json!({"mode": "global_proxy", "join_vpn": true})] {
        let client = Client::new(single(&server), settings, fast());
        client.connect();
        let expected = json!([{"ip": "10.66.0.3", "name": "laptop", "ip6": null}]);
        wait("the peers", || client.status()["peers"] == expected);
        assert!(server.hellos().pop().unwrap().join_vpn);
        // Looking at the status refreshes the list.
        server.change(|b| b.peers.clear());
        wait("the new list", || client.status()["peers"] == json!([]));
        server.change(|b| b.peers = vec![PeerInfo { ip: Ipv4Addr::new(10, 66, 0, 3), name: "laptop".into(), ip6: None }]);
    }
    let client = Client::new(single(&server), global(), fast());
    client.connect();
    std::thread::sleep(ms(200));
    assert_eq!(client.status()["peers"], json!([]));
}

#[test]
fn rejection_and_bad_certificate_fail_at_once() {
    let server = Mock::with(Tcp, Behavior { reject: Some("peer is disabled".into()), ..Behavior::default() });
    let client = Client::new(single(&server), global(), fast());
    let result = client.try_connect(PATIENCE);
    assert!(error(&result).contains("peer is disabled"), "{result}");
    assert_eq!(server.hellos().len(), 1);
    assert_eq!(client.status()["state"], "idle");
    assert!(client.status()["last_error"].as_str().unwrap().contains("peer is disabled"));

    for kind in [Ws, Quic] {
        let server = Mock::start(kind);
        let mut entry = server.entry("a");
        entry["tls_skip_verify"] = false.into();
        let start = Instant::now();
        // With this backoff a second attempt would take too long.
        let timing = entrotunnel_ios::timing::Timing { backoff: vec![ms(0), PATIENCE], ..fast() };
        let result = Client::new(profile(vec![entry]), global(), timing).try_connect(PATIENCE);
        assert!(error(&result).contains("certificate"), "{result}");
        assert!(start.elapsed() < PATIENCE / 2);
    }
}

#[test]
fn unreachable_server_fails_soon_and_connect_can_be_repeated() {
    let port = free_port();
    let entry = json!({"name": "a", "host": "127.0.0.1", "port": port, "transport": "tcp", "token": TOKEN, "noise_psk": common::mock::PSK});
    let client = Client::new(profile(vec![entry]), global(), fast());
    let start = Instant::now();
    assert!(error(&client.try_connect(PATIENCE)).contains("refused"));
    assert!(start.elapsed() < PATIENCE / 2);

    let server = Mock::bind(Tcp, ([127, 0, 0, 1], port).into(), Behavior::default()).unwrap();
    client.connect();
    assert!(error(&client.try_connect(PATIENCE)).contains("already"));
    assert_eq!(server.hellos().len(), 1);
}

/// Accepts connections and never answers.
fn tar_pit() -> (TcpListener, Value) {
    let listener = TcpListener::bind("127.0.0.1:0").unwrap();
    let port = listener.local_addr().unwrap().port();
    let entry = json!({"name": "a", "host": "127.0.0.1", "port": port, "token": TOKEN, "noise_psk": common::mock::PSK});
    (listener, profile(vec![entry]))
}

#[test]
fn connect_respects_its_timeout() {
    let (_listener, profile) = tar_pit();
    let client = Client::new(profile, global(), fast());
    let start = Instant::now();
    assert!(error(&client.try_connect(ms(300))).contains("timed out"));
    assert!(start.elapsed() < ms(1500));
    assert_eq!(client.state(), "idle");
}

// ---- chains ----------------------------------------------------------------

#[test]
fn chain_relays_through_the_first_hop() {
    for (first, last) in [(Tcp, Ws), (Quic, Tcp)] {
        let (a, b) = (Mock::start(first), Mock::start(last));
        let servers = profile(vec![b.entry("exit"), a.entry("entry")]);
        let settings = json!({"mode": "global_proxy", "chain": ["entry", "missing", "exit"], "join_vpn": true});
        let client = Client::new(servers, settings, fast());
        client.connect();
        client.start();
        client.round_trip(&udp4(1));
        assert_eq!(a.hellos()[0].mode, SessionMode::HttpProxy);
        let hello = b.hellos().remove(0);
        assert_eq!((hello.mode, hello.join_vpn), (SessionMode::GlobalProxy, false));
        assert!(a.packets().is_empty());

        b.drop_sessions();
        client.wait_reconnected(1);
        a.drop_sessions();
        client.wait_reconnected(2);
        assert_eq!(client.events(), ["reconnecting", "connected", "reconnecting", "connected"]);
        wait("the old connections to be released", || (a.live(), b.live()) == (1, 1));
        drop(client);
        wait("both hops to be released", || a.live() + b.live() == 0);
    }
}

#[test]
fn a_chain_ends_as_soon_as_a_later_hop_does() {
    // Far longer than the test waits: only the end of the relayed stream can tell.
    let long = ms(60_000);
    let timing = Timing { dial_timeout: long, dial_timeout_more: long, pong_timeout: long, send_timeout: long, ..patient() };
    let settings = json!({"mode": "global_proxy", "chain": ["entry", "exit"]});
    for last in [Tcp, Ws] {
        let (a, b) = (Mock::start(Tcp), Mock::start(last));
        let client = Client::new(profile(vec![a.entry("entry"), b.entry("exit")]), settings.clone(), timing.clone());
        client.connect();
        client.start();
        client.round_trip(&udp4(1));
        b.drop_sessions();
        client.wait_reconnected(1);

        // Nothing listens there: the first hop cannot connect to it.
        let mut exit = b.entry("exit");
        exit["port"] = free_port().into();
        let client = Client::new(profile(vec![a.entry("entry"), exit]), settings.clone(), timing.clone());
        let result = client.try_connect(PATIENCE);
        assert!(error(&result).starts_with("a server of the chain closed the connection"), "{result}");
    }
}

/// Forwards TCP connections to `target` until told to stop reading them.
fn stallable(target: SocketAddr) -> (u16, Arc<AtomicBool>, Arc<Mutex<Vec<TcpStream>>>) {
    let listener = TcpListener::bind("127.0.0.1:0").unwrap();
    let port = listener.local_addr().unwrap().port();
    let (stalled, clients) = (Arc::<AtomicBool>::default(), Arc::<Mutex<Vec<_>>>::default());
    let (stall, accepted) = (stalled.clone(), clients.clone());
    std::thread::spawn(move || {
        for client in listener.incoming().flatten() {
            let server = TcpStream::connect(target).unwrap();
            // Only the connection that exists at that time stalls.
            let first = accepted.lock().unwrap().is_empty();
            accepted.lock().unwrap().push(client.try_clone().unwrap());
            let (mut from, mut to) = (server.try_clone().unwrap(), client.try_clone().unwrap());
            std::thread::spawn(move || std::io::copy(&mut from, &mut to));
            let (mut from, mut to, stall) = (client, server, stall.clone());
            std::thread::spawn(move || {
                let mut buffer = [0; 16 * 1024];
                while let Ok(n @ 1..) = from.read(&mut buffer) {
                    if to.write_all(&buffer[..n]).is_err() {
                        return;
                    }
                    while first && stall.load(Ordering::SeqCst) {
                        std::thread::sleep(ms(10));
                    }
                }
            });
        }
    });
    (port, stalled, clients)
}

#[test]
fn a_stalled_chain_holds_little_data_and_is_released() {
    let (a, b) = (Mock::start(Tcp), Mock::start(Ws));
    let (port, stalled, connections) = stallable(a.addr);
    let mut entry = a.entry("entry");
    entry["port"] = port.into();
    let settings = json!({"mode": "global_proxy", "chain": ["entry", "exit"]});
    let timing = Timing { send_timeout: ms(60_000), ..patient() };
    let client = Client::new(profile(vec![entry, b.entry("exit")]), settings, timing);
    client.connect();
    client.start();
    client.round_trip(&udp4(1));

    stalled.store(true, Ordering::SeqCst);
    let packet = [udp4(1), vec![0; 1300]].concat();
    let sent = || client.status()["up_bytes"].as_u64().unwrap();
    let (mut before, mut quiet) = (sent(), 0);
    wait("the upload to stall", || {
        for _ in 0..500 {
            client.send(&packet);
        }
        std::thread::sleep(ms(20));
        let now = sent();
        quiet = if now == before { quiet + 1 } else { 0 };
        before = now;
        quiet == 10
    });
    // Most of this is in the kernel's socket buffers.
    assert!(before < 8 << 20, "{before} bytes were taken");

    client.path(true, true);
    client.wait_reconnected(1);
    // The old socket is closed although its peer never reads: writing to it fails.
    let mut old = connections.lock().unwrap()[0].try_clone().unwrap();
    wait("the old connection to be released", || old.write_all(&[0]).is_err());
}

#[test]
fn vpn_mode_joins_the_first_hop_of_a_chain() {
    let (a, b) = (Mock::start(Tcp), Mock::start(Tcp));
    let servers = profile(vec![b.entry("exit"), a.entry("entry")]);
    let client = Client::new(servers.clone(), json!({"mode": "vpn", "chain": ["entry", "exit"]}), fast());
    client.connect();
    assert_eq!(a.hellos()[0].mode, SessionMode::Vpn);
    assert!(b.hellos().is_empty());
    // Fewer than two known hops are no chain: the selected server is used.
    let client = Client::new(servers, json!({"mode": "vpn", "chain": ["entry", "missing"]}), fast());
    client.connect();
    assert_eq!(b.hellos().len(), 1);
}

// ---- staying connected -----------------------------------------------------

#[test]
fn reconnects_after_a_drop() {
    for kind in [Tcp, Ws, Quic] {
        let server = Mock::start(kind);
        let client = Client::up(single(&server), patient());
        client.round_trip(&udp4(1));
        let before = client.status()["up_bytes"].as_u64().unwrap();
        server.drop_sessions();
        client.wait_reconnected(1);
        assert_eq!(client.events(), ["reconnecting", "connected"], "same network, so no config event");
        assert!(client.status()["up_bytes"].as_u64().unwrap() > before);
        assert_eq!(client.status()["last_error"], Value::Null);
        assert_eq!(server.hellos()[1].requested_ip, Some(Ipv4Addr::new(10, 66, 0, 2)));
    }
}

#[test]
fn keeps_dialing_until_the_server_is_back() {
    let port = free_port();
    let server = Mock::bind(Tcp, ([127, 0, 0, 1], port).into(), Behavior::default()).unwrap();
    let client = Client::up(single(&server), fast());
    client.round_trip(&udp4(1));
    drop(server);
    wait("several failed attempts", || {
        client.status()["last_error"].as_str().is_some_and(|e| e.contains("refused"))
    });
    std::thread::sleep(ms(600));
    assert_eq!(client.state(), "reconnecting");
    let _server = Mock::bind(Tcp, ([127, 0, 0, 1], port).into(), Behavior::default()).unwrap();
    client.wait_reconnected(1);
    assert_eq!(client.events(), ["reconnecting", "connected"], "one event per outage");
}

#[test]
fn detects_a_silent_server_while_idle() {
    let server = Mock::start(Tcp);
    let client = Client::up(single(&server), fast());
    server.go_silent();
    client.wait_reconnected(1);
    assert_eq!(client.reconnects(), 1);
}

#[test]
fn detects_a_lost_route() {
    let server = Mock::start(Tcp);
    let client = Client::up(single(&server), fast());
    client.round_trip(&udp4(1));
    server.evict(); // keepalives are still answered
    client.send(&udp4(2));
    client.wait_reconnected(1);

    // The route of the new session is gone before it carried anything: that is
    // what the late teardown of an old one does. Nothing is sent this time.
    server.change(|b| b.orphan = true);
    server.drop_sessions();
    wait("the replacement of an orphaned session", || server.hellos().len() == 4);
    server.change(|b| b.orphan = false);
    client.wait_reconnected(3);
}

#[test]
fn one_way_uplink_is_no_reason_to_reconnect() {
    let server = Mock::with(Tcp, Behavior { reflect: false, ..Behavior::default() });
    let client = Client::up(single(&server), fast());
    let end = Instant::now() + fast().one_way_silence * 2;
    while Instant::now() < end {
        assert!(client.send(&udp4(1)));
        std::thread::sleep(ms(20));
    }
    assert_eq!(client.reconnects(), 0);
    assert_eq!(server.hellos().len(), 1);
    assert!(server.probes() > 1, "the gateway vouched for the link");
    assert!(client.packets().is_empty(), "the OS must not see replies to our probes");
}

#[test]
fn gateway_without_icmp() {
    let server = Mock::with(Tcp, Behavior { gateway_answers: false, ..Behavior::default() });
    let client = Client::up(single(&server), fast());
    let end = Instant::now() + fast().one_way_silence * 2;
    while Instant::now() < end {
        client.send(&udp4(1));
        std::thread::sleep(ms(100));
    }
    assert_eq!(client.reconnects(), 0, "answered traffic is enough");

    server.change(|b| b.reflect = false);
    wait("one-way silence to be noticed", || {
        client.send(&udp4(1));
        std::thread::sleep(ms(20));
        client.reconnects() == 1
    });
}

#[test]
fn a_gateway_that_stops_answering_does_not_cause_a_loop() {
    let server = Mock::start(Tcp);
    let client = Client::up(single(&server), fast());
    wait("the baseline", || server.probes() == 1);
    std::thread::sleep(ms(50));
    server.change(|b| b.gateway_answers = false);
    server.drop_sessions();
    wait("the core to try again", || server.hellos().len() == 5);
    wait("the last session", || client.state() == "connected");
    std::thread::sleep(ms(1200));
    assert_eq!(server.hellos().len(), 5);
}

#[test]
fn wake_checks_the_link() {
    let server = Mock::start(Tcp);
    let client = Client::up(single(&server), patient());
    client.round_trip(&udp4(1));
    client.wake();
    std::thread::sleep(ms(900));
    assert_eq!(client.reconnects(), 0);
    server.go_silent();
    client.wake();
    client.wait_reconnected(1);
}

#[test]
fn network_change_replaces_a_healthy_link() {
    let server = Mock::start(Quic);
    let client = Client::up(single(&server), patient());
    client.path(true, false);
    std::thread::sleep(ms(100));
    assert_eq!(client.reconnects(), 0);
    client.path(true, true);
    client.wait_reconnected(1);
    assert_eq!(client.seen.events.lock().unwrap()[0]["reason"], "the network changed");
}

#[test]
fn no_dialing_without_a_network() {
    let server = Mock::start(Tcp);
    let client = Client::up(single(&server), patient());
    client.path(false, false);
    server.drop_sessions();
    wait("the loss", || client.state() == "reconnecting");
    std::thread::sleep(ms(500));
    assert_eq!(server.hellos().len(), 1);
    client.path(true, false);
    client.wait_reconnected(1);

    let client = Client::new(single(&server), global(), fast());
    client.path(false, false);
    assert!(error(&client.try_connect(ms(200))).contains("timed out"));
    assert_eq!(server.hellos().len(), 2);
}

#[test]
fn a_usable_network_cuts_the_backoff_short() {
    let port = free_port();
    let server = Mock::bind(Tcp, ([127, 0, 0, 1], port).into(), Behavior::default()).unwrap();
    let timing = entrotunnel_ios::timing::Timing { backoff: vec![ms(0), PATIENCE * 10], ..patient() };
    let client = Client::up(single(&server), timing);
    drop(server);
    wait("the first failure", || client.status()["last_error"].as_str().is_some_and(|e| e.contains("refused")));
    std::thread::sleep(ms(50));
    let _server = Mock::bind(Tcp, ([127, 0, 0, 1], port).into(), Behavior::default()).unwrap();
    client.path(true, false);
    client.wait_reconnected(1);
}

#[test]
fn outdated_packets_are_not_flushed() {
    let server = Mock::with(Tcp, Behavior { reflect: false, ..Behavior::default() });
    let client = Client::up(single(&server), patient());
    client.path(false, false);
    server.drop_sessions();
    wait("the loss", || client.state() == "reconnecting");
    assert!(client.send(&udp4(1)));
    std::thread::sleep(patient().uplink_max_age + ms(100));
    assert!(client.send(&udp4(2)));
    client.path(true, false);
    wait("the fresh packet", || !server.packets().is_empty());
    std::thread::sleep(ms(50));
    assert_eq!(server.packets(), [udp4(2)]);
}

#[test]
fn the_uplink_queue_is_bounded() {
    let server = Mock::start(Tcp);
    let client = Client::new(single(&server), global(), entrotunnel_ios::timing::Timing::default());
    let accepted = (0..5000).filter(|_| client.send(&udp4(1))).count();
    assert_eq!(accepted, 1024);
    assert!(!client.send(b""));
    assert!(!client.send(&[0x45; 10]));
    assert!(!client.send(&[0x45; 100_000]));
}

#[test]
fn three_rejections_are_fatal() {
    let server = Mock::start(Tcp);
    let client = Client::up(single(&server), fast());
    client.round_trip(&udp4(1));
    server.change(|b| b.reject = Some("unknown token".into()));
    server.drop_sessions();
    wait("the verdict", || client.events().last().is_some_and(|e| e == "fatal"));
    assert!(client.last_event()["error"].as_str().unwrap().contains("unknown token"));
    assert_eq!(client.events(), ["reconnecting", "fatal"]);
    assert_eq!(server.hellos().len(), 4);
    wait("the end", || client.state() == "stopped");
    assert!(client.status()["last_error"].as_str().unwrap().contains("unknown token"));
    assert!(!client.send(&udp4(1)));
}

#[test]
fn a_single_rejection_is_survived() {
    let server = Mock::start(Tcp);
    let client = Client::up(single(&server), fast());
    server.change(|b| b.reject = Some("restarting".into()));
    server.drop_sessions();
    wait("a rejection", || server.hellos().len() == 2);
    server.change(|b| b.reject = None);
    client.wait_reconnected(1);
}

// ---- configuration ---------------------------------------------------------

#[test]
fn new_parameters_are_announced_before_the_connection() {
    let server = Mock::start(Tcp);
    let client = Client::up(single(&server), patient());
    server.change(|b| {
        b.assigned_ip = Ipv4Addr::new(10, 66, 0, 77);
        b.dns = vec![Ipv4Addr::new(192, 0, 2, 54)];
    });
    server.drop_sessions();
    wait("the reconnect", || client.events().len() == 3);
    assert_eq!(client.events(), ["reconnecting", "config", "connected"]);
    let config = client.seen.events.lock().unwrap()[1]["config"].clone();
    assert_eq!((&config["ipv4"]["address"], &config["dns"]), (&json!("10.66.0.77"), &json!(["192.0.2.54"])));
    assert_eq!(client.status()["assigned_ip"], "10.66.0.77");

    server.drop_sessions();
    wait("the next reconnect", || client.events().len() == 5);
    assert_eq!(client.events()[3..], ["reconnecting", "connected"]);
}

#[test]
fn a_rule_takes_effect_once_its_domain_resolves() {
    let server = Mock::start(Tcp);
    let settings = json!({
        "mode": "global_proxy", "split_mode": "whitelist",
        "routes": [
            {"target": "localhost", "via": "tunnel"},
            {"target": "does-not-exist.invalid", "via": "tunnel"},
        ]
    });
    // Too short for any lookup.
    let timing = Timing { rules_timeout: ms(0), ..patient() };
    let client = Client::new(single(&server), settings, timing);
    let config = client.connect();
    // Its IPv4 address is that of the server, which never goes through the tunnel.
    assert_eq!(config["included6"], json!([]));
    client.start();
    wait("the route", || {
        client.events() == ["config"] && client.last_event()["config"]["included6"].to_string().contains("::1")
    });
    assert_eq!(client.status()["unresolved_rules"], json!(["does-not-exist.invalid"]));
    assert_eq!(client.reconnects(), 0);
}

#[test]
fn idle_until_started() {
    let server = Mock::start(Tcp);
    let client = Client::new(single(&server), global(), fast());
    client.connect();
    assert!(server.push(Ipv4Addr::new(10, 66, 0, 2).into(), udp4(9)));
    // Longer than an unattended link would survive.
    std::thread::sleep(ms(1300));
    assert_eq!((client.reconnects(), server.hellos().len()), (0, 1));
    server.change(|b| b.dns.clear());
    server.drop_sessions();
    wait("the reconnect", || client.reconnects() == 1 && client.state() == "connected");
    assert_eq!(client.seen.calls.load(Ordering::SeqCst), 0, "no callback before the start");

    client.start();
    wait("what was missed", || client.events().len() == 2);
    assert_eq!(client.events(), ["config", "connected"]);
    assert_eq!(client.seen.events.lock().unwrap()[0]["config"]["dns"], json!(["1.1.1.1", "8.8.8.8"]));
    assert!(client.packets().is_empty(), "packets from before the start are gone");
    client.round_trip(&udp4(1));
}

#[test]
fn network_config_for_every_combination() {
    let v4 = |a: &str, p: u8, m: &str| json!({"address": a, "prefix_len": p, "netmask": m});
    let v6 = |a: &str, p: u8| json!({"address": a, "prefix_len": p});
    let lan = v4("10.66.0.0", 24, "255.255.255.0");
    let own6 = v6("fd66::a42:2", 64);
    let blocked6 = v6("fd65:7475:6e::2", 64);
    let (plain, dual) = (
        Mock::start(Tcp),
        Mock::with(
            Tcp,
            Behavior {
                assigned_ip6: "fd66::a42:2".parse().ok(),
                dns6: vec!["2001:db8::53".parse().unwrap()],
                ..Behavior::default()
            },
        ),
    );
    let routes = json!([
        {"target": "198.51.100.7/24", "via": "tunnel"}, {"target": "2001:db8:1::/48", "via": "tunnel"},
        {"target": "198.51.100.0/24", "via": "direct"}, {"target": "192.168.0.0/16", "via": "direct"},
        {"target": "2001:db8:2::9", "via": "direct"}, {"target": "203.0.113.5", "via": "en0"}
    ]);
    for (server, has6) in [(&plain, false), (&dual, true)] {
        for killswitch in [true, false] {
            for (mode, split) in [("vpn", "blacklist"), ("vpn", "whitelist"), ("global_proxy", "blacklist"), ("global_proxy", "whitelist")] {
                let settings =
                    json!({"mode": mode, "split_mode": split, "ipv6_killswitch": killswitch, "routes": routes});
                let c = Client::new(single(server), settings.clone(), fast()).connect();
                let global = mode == "global_proxy";
                let full = global && split == "blacklist";
                let block = global && !has6 && killswitch;
                let on6 = has6 || block;

                let mut included4 = vec![lan.clone()];
                let mut excluded4 = vec![];
                let mut included6 = vec![];
                let mut excluded6 = vec![];
                if full {
                    included4.insert(0, v4("0.0.0.0", 0, "0.0.0.0"));
                    if on6 {
                        included6.push(v6("::", 0));
                    }
                }
                if has6 {
                    included6.push(v6("fd66::", 64));
                }
                if global {
                    included4.push(v4("198.51.100.0", 24, "255.255.255.0"));
                    excluded4.push(v4("192.168.0.0", 16, "255.255.0.0"));
                    if on6 {
                        included6.push(v6("2001:db8:1::", 48));
                        excluded6.push(v6("2001:db8:2::9", 128));
                    }
                }
                let dns = match (full, has6) {
                    (false, _) => json!([]),
                    (true, false) => json!(["192.0.2.53"]),
                    (true, true) => json!(["192.0.2.53", "2001:db8::53"]),
                };
                let expected = json!({
                    "mode": mode, "remote_address": "127.0.0.1", "mtu": 1380, "dns": dns,
                    "ipv4": v4("10.66.0.2", 24, "255.255.255.0"),
                    "ipv6": if has6 { own6.clone() } else if block { blocked6.clone() } else { Value::Null },
                    "ipv6_blocked": block,
                    "included4": included4, "excluded4": excluded4, "included6": included6, "excluded6": excluded6
                });
                assert_eq!(c, expected, "{settings} has6={has6}");
            }
        }
    }
}

#[test]
fn invalid_input_is_refused() {
    let good = Mock::start(Tcp).entry("a");
    let mut cases = vec![
        (profile(vec![]), global(), "no servers"),
        (profile(vec![good.clone()]), json!({"mode": "http_proxy"}), "not available on iOS"),
        (profile(vec![good.clone()]), json!({"mode": "system_proxy"}), "not available on iOS"),
        (profile(vec![good.clone()]), json!({}), "invalid settings"),
        (json!({"servers": []}), global(), "invalid profile"),
    ];
    let with = |key: &str, value: Value| {
        let mut entry = good.clone();
        entry[key] = value;
        profile(vec![entry])
    };
    cases.push((with("noise_psk", "c2hvcnQ=".into()), global(), "PSK"));
    cases.push((with("host", " ".into()), global(), "host"));
    cases.push((with("port", 0.into()), global(), "port"));
    cases.push((with("token", "".into()), global(), "token"));
    let mut quic = good.clone();
    (quic["name"], quic["transport"]) = ("q".into(), "quic".into());
    let both = profile(vec![good.clone(), quic]);
    cases.push((both.clone(), json!({"mode": "global_proxy", "chain": ["a", "q"]}), "first hop"));
    for (profile, settings, expected) in cases {
        let message = Client::try_new(&profile, &settings, fast()).err().expect(expected);
        assert!(message.contains(expected), "{expected:?} not in {message:?}");
    }
    assert!(Client::try_new(&both, &json!({"mode": "global_proxy", "chain": ["q", "a"]}), fast()).is_ok());
    // TLS transports do not need a PSK.
    let mut ws = good;
    (ws["transport"], ws["noise_psk"]) = ("ws".into(), "".into());
    assert!(Client::try_new(&profile(vec![ws]), &global(), fast()).is_ok());
}

// ---- IPv6 ------------------------------------------------------------------

/// Sum of all 16-bit words including the pseudo header; 0xffff if correct.
fn sum6(p: &[u8]) -> u16 {
    let mut sum = (p.len() - 40) as u32 + u32::from(p[6]);
    for w in p[8..].chunks(2) {
        sum += u32::from(u16::from_be_bytes([w[0], *w.get(1).unwrap_or(&0)]));
    }
    while sum > 0xffff {
        sum = (sum & 0xffff) + (sum >> 16);
    }
    sum as u16
}

#[test]
fn ipv6_is_answered_locally_when_the_server_has_none() {
    let server = Mock::start(Tcp);
    let client = Client::up(single(&server), fast());
    let mut syn = [0u8; 20];
    (syn[1], syn[3], syn[7], syn[12], syn[13]) = (9, 80, 41, 5 << 4, 2);
    assert!(client.send(&ip6(6, &syn)));
    assert!(client.send(&ip6(17, &[0xee; 1301])));
    wait("both answers", || client.packets().len() == 2);
    let packets = client.packets();
    for (family, p) in &packets {
        assert_eq!((*family, sum6(p)), (libc::AF_INET6, 0xffff));
        assert_eq!(p[8..24], ip6(0, &[])[24..40], "from the destination");
        assert_eq!(p[24..40], ip6(0, &[])[8..24], "to the sender");
    }
    let rst = &packets[0].1;
    assert_eq!((rst[6], &rst[40..44], rst[53]), (6, &[0, 80, 0, 9][..], 0x14));
    assert_eq!(rst[48..52], [0, 0, 0, 42]);
    let unreachable = &packets[1].1;
    assert_eq!((unreachable.len(), unreachable[6], unreachable[40]), (1280, 58, 1));
    assert_eq!(unreachable[48..], ip6(17, &[0xee; 1301])[..1232]);

    syn[13] = 4;
    assert!(!client.send(&ip6(6, &syn)), "no answer to a RST");
    client.round_trip(&udp4(1));
    assert!(server.packets().iter().all(|p| p[0] >> 4 == 4), "IPv6 reached the server");
}

#[test]
fn ipv6_is_carried_when_the_server_has_it() {
    let server = Mock::with(Tcp, Behavior { assigned_ip6: "fd66::a42:2".parse().ok(), ..Behavior::default() });
    let client = Client::up(single(&server), fast());
    client.round_trip(&ip6(17, &[1; 9]));
    assert_eq!(client.packets()[0].0, libc::AF_INET6);
    assert_eq!(server.packets()[0], ip6(17, &[1; 9]));
    assert_eq!(client.status()["assigned_ip6"], "fd66::a42:2");
}

// ---- lifecycle -------------------------------------------------------------

#[test]
fn stop_unblocks_connect() {
    let (_listener, profile) = tar_pit();
    let client = Client::new(profile, global(), fast());
    std::thread::scope(|scope| {
        let connecting = scope.spawn(|| client.try_connect(PATIENCE));
        wait("the start", || client.state() == "connecting");
        std::thread::sleep(ms(50));
        let start = Instant::now();
        client.stop();
        assert!(start.elapsed() < ms(100));
        assert!(error(&connecting.join().unwrap()).contains("stopped"));
        assert!(start.elapsed() < ms(1000));
    });
    assert_eq!(client.state(), "stopped");
}

#[test]
fn stop_and_free_in_any_state() {
    let server = Mock::start(Tcp);
    drop(Client::new(single(&server), global(), fast()));

    let client = Client::new(single(&server), global(), fast());
    client.stop();
    client.stop();
    client.start();
    assert!(error(&client.try_connect(PATIENCE)).contains("stopped"));
    assert_eq!(client.state(), "stopped");
    drop(client);

    let client = Client::new(single(&server), global(), fast());
    client.connect();
    client.stop();
    wait("the session to end", || server.live() == 0);
    client.stop();
    client.start();
    client.path(true, true);
    client.wake();
    assert!(!client.send(&udp4(1)));
    drop(client);

    let client = Client::up(single(&server), fast());
    client.path(false, true); // freed while waiting for a network
    wait("the loss", || client.state() == "reconnecting");
    let start = Instant::now();
    drop(client);
    assert!(start.elapsed() < ms(1000));
    assert_eq!(server.hellos().len(), 2);
}

#[test]
fn stop_races_with_connect() {
    let server = Mock::start(Tcp);
    for i in 0..40 {
        let client = Client::new(single(&server), global(), fast());
        std::thread::scope(|scope| {
            let connecting = scope.spawn(|| client.try_connect(PATIENCE));
            std::thread::sleep(Duration::from_micros(i * 150));
            client.stop();
            let result = connecting.join().unwrap();
            assert!(result.get("error").is_none() || error(&result).contains("stopped"), "{result}");
        });
        assert_eq!(client.state(), "stopped");
    }
    wait("all sessions to end", || server.live() == 0);
}

/// Set when its guard goes away, so that a failing test ends its threads.
#[derive(Default)]
struct Flag(AtomicBool);

struct SetOnDrop<'a>(&'a Flag);

impl Flag {
    fn get(&self) -> bool {
        self.0.load(Ordering::SeqCst)
    }
    fn set_on_drop(&self) -> SetOnDrop<'_> {
        SetOnDrop(self)
    }
}

impl Drop for SetOnDrop<'_> {
    fn drop(&mut self) {
        self.0 .0.store(true, Ordering::SeqCst);
    }
}

/// Floods the client until `done`.
fn flood(server: &Mock, done: impl Fn() -> bool + Send + Sync) {
    let address = Ipv4Addr::new(10, 66, 0, 2).into();
    while !done() {
        while server.push(address, udp4(5)) {}
        std::thread::sleep(ms(1));
    }
}

#[test]
fn nothing_is_called_after_stop_or_free() {
    let server = Mock::start(Tcp);
    for round in 0..6 {
        let client = Client::up(single(&server), fast());
        client.seen.delay_ms.store(round, Ordering::SeqCst);
        let done = Flag::default();
        std::thread::scope(|scope| {
            let _stop = done.set_on_drop();
            scope.spawn(|| flood(&server, || done.get()));
            wait("some load", || client.seen.packets.lock().unwrap().len() > 2000);
            if round % 2 == 0 {
                client.stop();
                std::thread::sleep(ms(30)); // a call in progress may finish
                client.seen.closed.store(true, Ordering::SeqCst);
                std::thread::sleep(ms(30));
            }
            drop(client); // checks for late and concurrent calls
        });
    }
}

#[test]
fn free_waits_for_a_running_callback() {
    let server = Mock::start(Tcp);
    let client = Client::up(single(&server), fast());
    client.seen.delay_ms.store(400, Ordering::SeqCst);
    client.send(&udp4(1));
    wait("the callback", || !client.packets().is_empty());
    let start = Instant::now();
    client.stop();
    assert!(start.elapsed() < ms(100), "stop does not wait");
    drop(client); // sets `closed` when it returns; fails if the callback still ran
    assert!(start.elapsed() > ms(250));
}

#[test]
fn packets_are_delivered_in_batches_and_in_order() {
    let server = Mock::start(Quic);
    let client = Client::up(single(&server), patient());
    client.seen.delay_ms.store(5, Ordering::SeqCst);
    let sent: Vec<_> = (0..200).map(udp4).collect();
    for p in &sent {
        assert!(server.push(Ipv4Addr::new(10, 66, 0, 2).into(), p.clone()));
    }
    wait("all packets", || client.packets().len() == sent.len());
    assert_eq!(client.packets().into_iter().map(|p| p.1).collect::<Vec<_>>(), sent);
    let largest = client.seen.largest_batch.load(Ordering::SeqCst);
    assert!((2..=64).contains(&largest), "{largest}");
    assert_eq!(client.status()["down_bytes"], json!(200 * 32));
}

#[test]
fn nothing_accepted_for_the_uplink_is_lost_under_load() {
    let server = Mock::start(Ws);
    let client = Client::up(single(&server), fast());
    let done = Flag::default();
    std::thread::scope(|scope| {
        let _stop = done.set_on_drop();
        scope.spawn(|| flood(&server, || done.get()));
        let end = Instant::now() + ms(1000);
        let mut sent = 0u64;
        while Instant::now() < end {
            for _ in 0..64 {
                sent += u64::from(client.send(&udp4(1)));
            }
            std::thread::sleep(ms(1));
        }
        wait("the uplink to drain", || client.status()["up_bytes"].as_u64() == Some(sent * udp4(1).len() as u64));
    });
    assert_eq!(client.reconnects(), 0);
}

#[test]
fn neither_direction_starves_the_other() {
    for kind in [Tcp, Ws, Quic] {
        let server = Mock::with(kind, Behavior { reflect: false, ..Behavior::default() });
        let client = Client::up(single(&server), fast());
        let done = Flag::default();
        std::thread::scope(|scope| {
            let _stop = done.set_on_drop();
            scope.spawn(|| flood(&server, || done.get()));
            wait("downlink load", || client.status()["down_bytes"].as_u64() > Some(100_000));
            wait("the uplink", || {
                for _ in 0..50 {
                    client.send(&udp4(1));
                }
                std::thread::sleep(ms(1));
                server.packets().len() > 5000
            });
        });
        assert_eq!(client.reconnects(), 0, "{kind}");
        assert!(client.packets().iter().all(|(_, p)| p[12..16] != GATEWAY.octets()));
    }
}
