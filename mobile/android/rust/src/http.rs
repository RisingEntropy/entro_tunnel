//! The local HTTP proxy (`http_proxy` mode).
//!
//! Same wire behaviour as the desktop's `entrotunnel_client::proxy`, but built to
//! outlive the tunnel connection: the listener stays open across reconnects,
//! streams of a dead link are closed (not left hanging), every stream is closed
//! on the server too, and one app that stops reading cannot block the others.

use entrotunnel_core::protocol::{Frame, TargetAddr};
use entrotunnel_core::{Error, Result};
use std::collections::{HashMap, HashSet};
use std::sync::atomic::{AtomicU32, Ordering};
use std::sync::{Arc, Mutex};
use std::time::Duration;
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::{TcpListener, TcpStream};
use tokio::sync::{mpsc, OwnedSemaphorePermit, Semaphore};
use tokio_util::sync::CancellationToken;
use tracing::{debug, warn};

const MAX_HEAD: usize = 64 * 1024;
const HEAD_TIMEOUT: Duration = Duration::from_secs(30);

type Chunk = (Vec<u8>, OwnedSemaphorePermit);

/// The delivering half of one local connection.
#[derive(Clone)]
struct Stream {
    tx: mpsc::UnboundedSender<Chunk>,
    /// Bytes this stream may still buffer (the channel itself is unbounded).
    room: Arc<Semaphore>,
    /// Ends the connection at once, even while it is blocked writing.
    kill: CancellationToken,
}

#[derive(Default)]
struct Table {
    /// Local connections waiting for data. Dropping an entry lets its
    /// connection finish writing what it has, then close.
    local: HashMap<u32, Stream>,
    /// Streams the server knows about on the CURRENT link.
    remote: HashSet<u32>,
}

pub struct HttpProxy {
    table: Mutex<Table>,
    /// The server has no per-stream flow control, so data for an app that reads
    /// slowly piles up here...
    buffer: usize,
    /// ...and once that is full, holds everything up for at most this long
    /// before that one stream is closed.
    stall: Duration,
}

impl HttpProxy {
    pub fn new(buffer: usize, stall: Duration) -> Arc<Self> {
        Arc::new(HttpProxy { table: Mutex::default(), buffer, stall })
    }

    /// Accept local connections until cancelled; their frames go to `out`.
    pub async fn serve(self: Arc<Self>, listener: TcpListener, out: mpsc::Sender<Frame>, cancel: CancellationToken) {
        let next_id = AtomicU32::new(1);
        loop {
            let sock = tokio::select! {
                _ = cancel.cancelled() => return,
                r = listener.accept() => match r {
                    Ok((s, _)) => s,
                    Err(e) => {
                        // Out of file descriptors, typically. Don't spin.
                        warn!("HTTP proxy accept: {e}");
                        tokio::time::sleep(Duration::from_millis(200)).await;
                        continue;
                    }
                }
            };
            let id = next_id.fetch_add(1, Ordering::Relaxed);
            let (me, out, cancel) = (self.clone(), out.clone(), cancel.clone());
            tokio::spawn(async move {
                tokio::select! {
                    _ = cancel.cancelled() => {}
                    r = me.connection(id, sock, &out) => if let Err(e) = r { debug!("HTTP proxy #{id}: {e}") }
                }
            });
        }
    }

    async fn connection(&self, id: u32, mut sock: TcpStream, out: &mpsc::Sender<Frame>) -> Result<()> {
        let _ = sock.set_nodelay(true);
        let req = match tokio::time::timeout(HEAD_TIMEOUT, read_request(&mut sock)).await {
            Ok(Ok(r)) => r,
            Ok(Err(e)) => {
                let _ = sock.write_all(b"HTTP/1.1 400 Bad Request\r\nConnection: close\r\nContent-Length: 0\r\n\r\n").await;
                return Err(e);
            }
            Err(_) => return Err(Error::Protocol("no request within 30 s".into())),
        };
        let (tx, mut rx) = mpsc::unbounded_channel::<Chunk>();
        let room = Arc::new(Semaphore::new(self.buffer));
        let kill = CancellationToken::new();
        crate::lock(&self.table).local.insert(id, Stream { tx, room, kill: kill.clone() });

        let send = |f| async move { out.send(f).await.map_err(|_| Error::Closed) };
        let result = async {
            send(Frame::StreamOpen { id, target: req.target }).await?;
            if req.connect {
                sock.write_all(b"HTTP/1.1 200 Connection Established\r\n\r\n").await?;
            }
            if !req.forward.is_empty() {
                send(Frame::StreamData { id, data: req.forward }).await?;
            }
            let (mut rd, mut wr) = sock.split();
            let up = async {
                let mut buf = vec![0u8; 16384];
                loop {
                    let n = rd.read(&mut buf).await?;
                    if n == 0 {
                        // The protocol cannot express a half-closed stream.
                        return Ok(());
                    }
                    send(Frame::StreamData { id, data: buf[..n].to_vec() }).await?;
                }
            };
            let down = async {
                while let Some((data, _room)) = rx.recv().await {
                    wr.write_all(&data).await?;
                }
                wr.shutdown().await?;
                Ok::<(), Error>(())
            };
            tokio::select! {
                r = up => r,
                r = down => r,
                _ = kill.cancelled() => Err(Error::Transport("the app stopped reading".into())),
            }
        }
        .await;
        crate::lock(&self.table).local.remove(&id);
        // Always tell the server, whoever closed first: it keeps the remote
        // socket (and keeps sending) until told. `admit` drops this if moot.
        let _ = out.send(Frame::StreamClose { id, error: None }).await;
        result
    }

    /// Whether a queued frame still makes sense on the current link. Frames
    /// queued for streams of an earlier link do not.
    pub fn admit(&self, f: &Frame) -> bool {
        let mut t = crate::lock(&self.table);
        match f {
            Frame::StreamOpen { id, .. } => t.local.contains_key(id) && t.remote.insert(*id),
            Frame::StreamData { id, .. } => t.remote.contains(id),
            Frame::StreamClose { id, .. } => t.remote.remove(id),
            _ => true,
        }
    }

    /// The link is gone, and the server's side of its streams with it.
    pub fn link_lost(&self) {
        let t = &mut *crate::lock(&self.table);
        for id in t.remote.drain() {
            t.local.remove(&id);
        }
    }

    /// Hand a frame from the server to its local connection.
    pub async fn deliver(&self, f: Frame) {
        match f {
            Frame::StreamData { id, data } => {
                let Some(s) = crate::lock(&self.table).local.get(&id).cloned() else { return };
                let want = data.len().min(self.buffer) as u32;
                match tokio::time::timeout(self.stall, s.room.acquire_many_owned(want)).await {
                    Ok(Ok(permit)) => {
                        let _ = s.tx.send((data, permit));
                    }
                    _ => {
                        warn!("HTTP proxy #{id}: the app stopped reading; closing its connection");
                        s.kill.cancel();
                        crate::lock(&self.table).local.remove(&id);
                    }
                }
            }
            Frame::StreamClose { id, .. } => {
                crate::lock(&self.table).local.remove(&id);
            }
            _ => {}
        }
    }

    #[doc(hidden)] // for tests
    pub fn open_streams(&self) -> usize {
        let t = crate::lock(&self.table);
        t.local.len().max(t.remote.len())
    }
}

struct Request {
    target: TargetAddr,
    connect: bool,
    /// Bytes already read that belong to the destination.
    forward: Vec<u8>,
}

async fn read_request(sock: &mut TcpStream) -> Result<Request> {
    let mut buf = Vec::with_capacity(2048);
    loop {
        if sock.read_buf(&mut buf).await? == 0 {
            return Err(Error::Protocol("connection closed before a request".into()));
        }
        if let Some(end) = buf.windows(4).position(|w| w == b"\r\n\r\n") {
            return parse_request(buf, end + 4);
        }
        if buf.len() > MAX_HEAD {
            return Err(Error::Protocol("request head too large".into()));
        }
    }
}

fn parse_request(mut buf: Vec<u8>, head_len: usize) -> Result<Request> {
    let head = String::from_utf8_lossy(&buf[..head_len]).into_owned();
    let mut line = head.lines().next().unwrap_or("").split_whitespace();
    let (method, uri) = (line.next().unwrap_or(""), line.next().unwrap_or(""));
    let bad = || Error::Protocol(format!("cannot tell the destination of a {method} request"));
    if method.eq_ignore_ascii_case("CONNECT") {
        let target = split_host_port(uri, 443).ok_or_else(bad)?;
        // Clients may send the first tunnelled bytes along with the head.
        let forward = buf.split_off(head_len);
        return Ok(Request { target, connect: true, forward });
    }
    let host = match uri.split_once("://") {
        Some((scheme, rest)) if scheme.eq_ignore_ascii_case("http") => {
            let authority = rest.split(['/', '?', '#']).next().unwrap_or("");
            authority.rsplit('@').next().unwrap_or("").to_string()
        }
        Some(_) => return Err(bad()),
        None => head
            .lines()
            .skip(1)
            .filter_map(|l| l.split_once(':'))
            .find(|(k, _)| k.trim().eq_ignore_ascii_case("host"))
            .map(|(_, v)| v.trim().to_string())
            .unwrap_or_default(),
    };
    let target = split_host_port(&host, 80).ok_or_else(bad)?;
    Ok(Request { target, connect: false, forward: buf })
}

/// `host`, `host:port`, `[v6]` or `[v6]:port`.
fn split_host_port(s: &str, default: u16) -> Option<TargetAddr> {
    let (host, port) = if let Some(rest) = s.strip_prefix('[') {
        let (h, p) = rest.split_once(']')?;
        (h, if p.is_empty() { default } else { p.strip_prefix(':')?.parse().ok()? })
    } else {
        match s.rsplit_once(':') {
            Some((h, p)) => (h, p.parse().ok()?),
            None => (s, default),
        }
    };
    if host.is_empty() {
        return None;
    }
    Some(match host.parse() {
        Ok(ip) => TargetAddr::Ip(std::net::SocketAddr::new(ip, port)),
        Err(_) => TargetAddr::Domain(host.to_string(), port),
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    fn parse(req: &str) -> Result<Request> {
        let end = req.find("\r\n\r\n").unwrap() + 4;
        parse_request(req.as_bytes().to_vec(), end)
    }

    #[test]
    fn destinations() {
        for (req, want) in [
            ("CONNECT a.example:8443 HTTP/1.1\r\n\r\n", "a.example:8443"),
            ("connect a.example HTTP/1.1\r\n\r\n", "a.example:443"),
            ("CONNECT [2001:db8::1]:443 HTTP/1.1\r\n\r\n", "[2001:db8::1]:443"),
            ("GET http://a.example/x HTTP/1.1\r\n\r\n", "a.example:80"),
            ("GET HTTP://a.example:81?q=http://b/ HTTP/1.1\r\n\r\n", "a.example:81"),
            ("GET http://user:pw@a.example/ HTTP/1.1\r\n\r\n", "a.example:80"),
            ("GET / HTTP/1.1\r\nX: y\r\nhOsT:  a.example:82 \r\n\r\n", "a.example:82"),
        ] {
            assert_eq!(parse(req).unwrap().target.to_string(), want, "{req}");
        }
        for req in ["GET / HTTP/1.1\r\n\r\n", "GET https://a/ HTTP/1.1\r\n\r\n", "CONNECT :443 HTTP/1.1\r\n\r\n", "CONNECT a:x HTTP/1.1\r\n\r\n", "\r\n\r\n"] {
            assert!(parse(req).is_err(), "{req}");
        }
    }

    #[test]
    fn early_bytes_are_kept() {
        assert_eq!(parse("CONNECT a:1 HTTP/1.1\r\n\r\nTLS").unwrap().forward, b"TLS");
        let get = "GET http://a/ HTTP/1.1\r\n\r\nbody";
        assert_eq!(parse(get).unwrap().forward, get.as_bytes());
    }

    #[test]
    fn stale_frames_are_not_sent_on_a_new_link() {
        let p = HttpProxy::new(10, Duration::ZERO);
        let open = |id| Frame::StreamOpen { id, target: TargetAddr::Domain("h".into(), 1) };
        let data = |id| Frame::StreamData { id, data: vec![1] };
        let close = |id| Frame::StreamClose { id, error: None };
        let add = |id| {
            let (tx, _) = mpsc::unbounded_channel();
            p.table.lock().unwrap().local.insert(id, Stream { tx, room: Arc::new(Semaphore::new(1)), kill: CancellationToken::new() });
        };
        add(1);
        add(2);
        assert!(p.admit(&open(1)) && p.admit(&data(1)));
        p.link_lost();
        assert!(!p.admit(&data(1)) && !p.admit(&close(1)));
        // #2 had not been opened yet, so it simply opens on the new link.
        assert!(p.admit(&open(2)) && p.admit(&data(2)) && p.admit(&close(2)) && !p.admit(&close(2)));
        // Closed by the app while its open was still queued.
        assert!(!p.admit(&open(3)) && !p.admit(&data(3)) && !p.admit(&close(3)));
    }
}
