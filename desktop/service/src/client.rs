//! The app side: talk to the service, and expose a session it runs as an
//! ordinary [`EngineHandle`], so the app treats local and service sessions alike.

use crate::platform;
use crate::proto::{Channel, Event, Hello, Request};
use entrotunnel_client::config::ClientConfig;
use entrotunnel_client::engine::SharedStatus;
use entrotunnel_client::sysproxy::{self, SysProxyGuard};
use entrotunnel_client::EngineHandle;
use entrotunnel_core::config::SessionMode;
use entrotunnel_core::{Error, Result};
use std::io;
use std::time::Duration;
use tokio::io::{AsyncRead, AsyncWrite};
use tokio_util::sync::CancellationToken;

const HELLO_TIMEOUT: Duration = Duration::from_secs(3);
/// Retry window for reaching an installed service (it may still be starting,
/// e.g. right after login).
const CONNECT_RETRY: Duration = Duration::from_secs(5);
/// Upper bound on the service's own stop timeout, plus slack.
const STOP_TIMEOUT: Duration = Duration::from_secs(45);
/// Longer than the service itself waits for a previous session to clean up.
const START_TIMEOUT: Duration = Duration::from_secs(20);

/// Ask the service who it is.
pub async fn probe() -> io::Result<Hello> {
    let stream = platform::connect().await?;
    hello(&mut Channel::new(stream)).await
}

/// Start a TUN session in the service. `on_log` receives the service's log lines.
pub async fn start(
    cfg: ClientConfig,
    on_log: impl Fn(String) + Send + 'static,
) -> Result<EngineHandle> {
    let deadline = tokio::time::Instant::now() + CONNECT_RETRY;
    let stream = loop {
        match platform::connect().await {
            Ok(s) => break s,
            Err(e) if e.kind() == io::ErrorKind::PermissionDenied => return Err(ipc(e)),
            Err(e) if tokio::time::Instant::now() >= deadline => return Err(ipc(e)),
            Err(_) => tokio::time::sleep(Duration::from_millis(250)).await,
        }
    };
    attach(stream, cfg, on_log).await
}

fn ipc(e: io::Error) -> Error {
    Error::Transport(format!("cannot reach the TUN service: {e}"))
}

pub(crate) async fn hello<S: AsyncRead + AsyncWrite + Unpin>(ch: &mut Channel<S>) -> io::Result<Hello> {
    match tokio::time::timeout(HELLO_TIMEOUT, ch.recv::<Event>()).await {
        Ok(Ok(Some(Event::Hello(h)))) => Ok(h),
        Ok(Ok(Some(_))) => Err(io::ErrorKind::InvalidData.into()),
        // The service hangs up on users it was not installed for.
        Ok(Ok(None)) => Err(io::ErrorKind::PermissionDenied.into()),
        Ok(Err(e)) => Err(e),
        Err(_) => Err(io::ErrorKind::TimedOut.into()),
    }
}

/// Run a session over an established connection.
pub(crate) async fn attach<S>(
    stream: S,
    mut cfg: ClientConfig,
    on_log: impl Fn(String) + Send + 'static,
) -> Result<EngineHandle>
where
    S: AsyncRead + AsyncWrite + Unpin + Send + 'static,
{
    let mut ch = Channel::new(stream);
    if !hello(&mut ch).await.map_err(ipc)?.compatible() {
        return Err(Error::Transport("the TUN service is from another version; update it in Settings".into()));
    }
    // The system proxy belongs to the logged-in user, so it is set from here.
    let system_proxy = matches!(cfg.mode, SessionMode::SystemProxy).then(|| cfg.http_listen.clone());
    cfg.mode = cfg.mode.wire();
    ch.send(&Request::Start { config: Box::new(cfg) }).await.map_err(ipc)?;

    match tokio::time::timeout(START_TIMEOUT, ch.recv::<Event>()).await {
        Ok(Ok(Some(Event::Started))) => {}
        Ok(Ok(Some(Event::Ended { error }))) => {
            return Err(Error::Transport(error.unwrap_or_else(|| "the session ended immediately".into())))
        }
        Ok(Err(e)) => return Err(ipc(e)),
        Ok(Ok(_)) | Err(_) => return Err(Error::Transport("the TUN service did not start the session".into())),
    }

    let cancel = CancellationToken::new();
    let shared = SharedStatus::default();
    let task = tokio::spawn(follow(ch, system_proxy, on_log, cancel.clone(), shared.clone()));
    Ok(EngineHandle { cancel, task, shared })
}

/// Mirror the service's events into `shared` until the session ends.
async fn follow<S: AsyncRead + AsyncWrite + Unpin>(
    mut ch: Channel<S>,
    system_proxy: Option<String>,
    on_log: impl Fn(String),
    cancel: CancellationToken,
    shared: SharedStatus,
) -> Result<()> {
    let mut proxy: Option<SysProxyGuard> = None;
    let mut stop_by: Option<tokio::time::Instant> = None;
    let result = loop {
        let event = tokio::select! {
            _ = cancel.cancelled(), if stop_by.is_none() => {
                stop_by = Some(tokio::time::Instant::now() + STOP_TIMEOUT);
                proxy = None; // before the proxy it points at goes away
                if ch.send(&Request::Stop).await.is_err() {
                    break Err(lost());
                }
                continue;
            }
            _ = tokio::time::sleep_until(stop_by.unwrap_or_else(tokio::time::Instant::now)), if stop_by.is_some() => {
                break Err(Error::Transport("the TUN service did not confirm the disconnect".into()));
            }
            ev = ch.recv::<Event>() => ev,
        };
        match event {
            Ok(Some(Event::Status { assigned_ip, proxy_ready, peers, up_bytes, down_bytes })) => {
                if let Ok(mut s) = shared.lock() {
                    s.assigned_ip = assigned_ip;
                    s.proxy_ready = proxy_ready;
                    s.peers = peers;
                    s.up_bytes = up_bytes;
                    s.down_bytes = down_bytes;
                }
                if let (Some(listen), true, None, None) = (&system_proxy, proxy_ready, &proxy, stop_by) {
                    let listen = listen.clone();
                    proxy = tokio::task::spawn_blocking(move || sysproxy::enable(&listen)).await.ok();
                }
            }
            Ok(Some(Event::Log { line })) => on_log(line),
            Ok(Some(Event::Ended { error: None })) => break Ok(()),
            Ok(Some(Event::Ended { error: Some(e) })) => {
                // Already carries the engine's own "transport: " prefix, if any.
                break Err(Error::Transport(e.strip_prefix("transport: ").unwrap_or(&e).to_string()));
            }
            Ok(Some(Event::Hello(_) | Event::Started)) => {}
            Ok(None) | Err(_) => break Err(lost()),
        }
    };
    drop(proxy);
    result
}

fn lost() -> Error {
    Error::Transport("lost the connection to the TUN service".into())
}
