//! App ⇄ service protocol: newline-delimited JSON over a local stream.
//!
//! The service speaks first ([`Event::Hello`]). A client that only wants to know
//! the service's state hangs up there; one that wants a tunnel sends
//! [`Request::Start`] and keeps the connection open for the session's lifetime.

use entrotunnel_client::config::ClientConfig;
use entrotunnel_core::protocol::PeerInfo;
use futures::{SinkExt, StreamExt};
use serde::{de::DeserializeOwned, Deserialize, Serialize};
use std::io;
use std::net::Ipv4Addr;
use tokio::io::{AsyncRead, AsyncWrite};
use tokio_util::codec::{Framed, LinesCodec};

/// Bump on any incompatible change to [`Request`] / [`Event`]. The shape of
/// `Hello` itself must never change: it is how old and new builds recognise each
/// other.
/// 2: `ClientConfig::bypass_apps` (a v1 service would silently ignore it).
pub const IPC_VERSION: u32 = 2;

/// Longest accepted message. A config is a few KB; this bounds memory.
const MAX_LINE: usize = 1024 * 1024;

#[derive(Debug, Serialize, Deserialize)]
#[serde(tag = "type", rename_all = "snake_case")]
pub enum Request {
    /// Run a TUN session with this config. At most one per connection.
    Start { config: Box<ClientConfig> },
    /// End the session; the service replies [`Event::Ended`] once the network
    /// configuration is restored.
    Stop,
}

#[derive(Debug, Serialize, Deserialize)]
#[serde(tag = "type", rename_all = "snake_case")]
pub enum Event {
    Hello(Hello),
    /// The request was accepted and the session is starting.
    Started,
    Status {
        assigned_ip: Option<Ipv4Addr>,
        proxy_ready: bool,
        peers: Vec<PeerInfo>,
        up_bytes: u64,
        down_bytes: u64,
    },
    /// One formatted log line from the service, for the app's Logs page.
    Log { line: String },
    /// The session is over and cleaned up. Always the last event.
    Ended { error: Option<String> },
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct Hello {
    pub ipc: u32,
    /// Tunnel wire protocol the service's engine speaks.
    pub protocol: u32,
    /// App version the service was installed from.
    pub version: String,
    /// A session (of any app instance or user) is running.
    #[serde(default)]
    pub busy: bool,
}

impl Hello {
    pub fn current(busy: bool) -> Self {
        Hello {
            ipc: IPC_VERSION,
            protocol: entrotunnel_core::PROTOCOL_VERSION.into(),
            version: env!("CARGO_PKG_VERSION").to_string(),
            busy,
        }
    }

    pub fn compatible(&self) -> bool {
        self.ipc == IPC_VERSION && self.protocol == u32::from(entrotunnel_core::PROTOCOL_VERSION)
    }
}

/// A JSON-lines channel over any stream.
pub struct Channel<S>(Framed<S, LinesCodec>);

impl<S: AsyncRead + AsyncWrite + Unpin> Channel<S> {
    pub fn new(stream: S) -> Self {
        Channel(Framed::new(stream, LinesCodec::new_with_max_length(MAX_LINE)))
    }

    pub async fn send<T: Serialize>(&mut self, msg: &T) -> io::Result<()> {
        let line = serde_json::to_string(msg).map_err(io::Error::other)?;
        self.0.send(line).await.map_err(io::Error::other)
    }

    /// Next message, or `None` once the other side hung up. Cancel-safe.
    pub async fn recv<T: DeserializeOwned>(&mut self) -> io::Result<Option<T>> {
        match self.0.next().await {
            None => Ok(None),
            Some(Ok(line)) => serde_json::from_str(&line).map(Some).map_err(|e| {
                // Category only: serde messages can quote values (tokens).
                io::Error::new(io::ErrorKind::InvalidData, format!("bad message ({:?})", e.classify()))
            }),
            Some(Err(e)) => Err(io::Error::other(e)),
        }
    }
}
