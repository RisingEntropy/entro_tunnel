//! The mock server of the tests on fixed ports, for trying the app in the
//! simulator:
//!
//!     cargo run --example mock_server -- <tcp-port> <ws-port> <quic-port>
//!
//! Prints a client profile as JSON and as a link, then serves until interrupted.
//! The three servers accept each other as chain hops.

#[path = "../tests/common/mock.rs"]
mod mock;

use entrotunnel_client::config::Profile;
use entrotunnel_core::config::TransportKind;
use mock::{Behavior, Mock};
use std::net::SocketAddr;

fn main() -> Result<(), Box<dyn std::error::Error>> {
    let ports = std::env::args().skip(1).map(|a| a.parse::<u16>()).collect::<Result<Vec<_>, _>>()?;
    let [tcp, ws, quic] = ports[..] else {
        return Err("usage: mock_server <tcp-port> <ws-port> <quic-port>".into());
    };
    let mut servers = Vec::new();
    for (kind, port) in [(TransportKind::Tcp, tcp), (TransportKind::Ws, ws), (TransportKind::Quic, quic)] {
        servers.push(Mock::bind(kind, SocketAddr::from(([127, 0, 0, 1], port)), Behavior::default())?);
    }
    let entries: Vec<_> = servers.iter().map(|s| s.entry(&s.kind.to_string())).collect();
    let profile = serde_json::json!({ "name": "Mock", "selected_server": "tcp", "servers": entries });
    println!("{profile}");
    println!("{}", serde_json::from_value::<Profile>(profile)?.encode_link());
    loop {
        std::thread::park();
    }
}
