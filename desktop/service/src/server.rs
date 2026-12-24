//! The service side of a connection: validate the request, run one engine
//! session, report on it, and always tear it down when the client goes away.

use crate::proto::{Channel, Event, Hello, Request};
use entrotunnel_client::config::ClientConfig;
use entrotunnel_client::{Engine, EngineHandle};
use entrotunnel_core::config::SessionMode;
use std::io::Write;
use std::sync::Arc;
use std::time::Duration;
use tokio::io::{AsyncRead, AsyncWrite};
use tokio::sync::{broadcast, Mutex};
use tokio::task::JoinSet;
use tokio_util::sync::CancellationToken;
use tracing::{info, warn};

/// How often the session's counters / peers are pushed to the app.
const STATUS_EVERY: Duration = Duration::from_millis(500);
/// A client that connects must say what it wants within this time.
const REQUEST_TIMEOUT: Duration = Duration::from_secs(10);
/// How long a new session waits for the previous one to finish tearing down
/// (e.g. the app crashed and was relaunched straight away).
const TAKEOVER_TIMEOUT: Duration = Duration::from_secs(15);
/// A write blocked this long means the client is wedged; treat it as gone.
const WRITE_TIMEOUT: Duration = Duration::from_secs(15);
/// Cleanup runs a dozen OS commands; well past this, something is stuck.
const STOP_TIMEOUT: Duration = Duration::from_secs(20);

/// Log lines, fanned out to whichever client is connected.
#[derive(Clone)]
pub struct LogHub(broadcast::Sender<String>);

impl LogHub {
    /// Install the process-wide `tracing` subscriber (stderr + connected app).
    #[cfg_attr(not(any(target_os = "macos", windows)), allow(dead_code))]
    pub(crate) fn install() -> Self {
        let hub = LogHub::new();
        let _ = tracing_subscriber::fmt()
            .with_env_filter(tracing_subscriber::EnvFilter::new("info"))
            .with_ansi(false)
            .with_writer(hub.clone())
            .try_init();
        hub
    }

    fn new() -> Self {
        LogHub(broadcast::channel(1024).0)
    }
}

pub struct LogLine {
    tx: broadcast::Sender<String>,
    buf: Vec<u8>,
}

impl<'a> tracing_subscriber::fmt::MakeWriter<'a> for LogHub {
    type Writer = LogLine;
    fn make_writer(&'a self) -> LogLine {
        LogLine { tx: self.0.clone(), buf: Vec::new() }
    }
}

impl Write for LogLine {
    fn write(&mut self, b: &[u8]) -> std::io::Result<usize> {
        let _ = std::io::stderr().write_all(b);
        self.buf.extend_from_slice(b);
        Ok(b.len())
    }
    fn flush(&mut self) -> std::io::Result<()> {
        Ok(())
    }
}

impl Drop for LogLine {
    fn drop(&mut self) {
        for line in String::from_utf8_lossy(&self.buf).lines().filter(|l| !l.trim().is_empty()) {
            let _ = self.tx.send(line.trim_end().to_string());
        }
    }
}

/// Runs sessions, one at a time (two would fight over the routing table).
#[derive(Clone)]
pub struct Service {
    active: Arc<Mutex<()>>,
    logs: LogHub,
    shutdown: CancellationToken,
    start: fn(ClientConfig) -> EngineHandle,
}

impl Service {
    #[cfg_attr(not(any(target_os = "macos", windows)), allow(dead_code))]
    pub(crate) fn new(logs: LogHub, shutdown: CancellationToken) -> Self {
        Service { active: Arc::default(), logs, shutdown, start: Engine::start }
    }

    /// Serve one client until it hangs up, its session ends, or shutdown.
    pub async fn serve<S: AsyncRead + AsyncWrite + Unpin>(self, stream: S) {
        let mut ch = Channel::new(stream);
        if let Err(e) = self.serve_inner(&mut ch).await {
            tracing::debug!("client connection: {e}");
        }
    }

    async fn serve_inner<S: AsyncRead + AsyncWrite + Unpin>(
        &self,
        ch: &mut Channel<S>,
    ) -> std::io::Result<()> {
        send(ch, &Event::Hello(Hello::current(self.active.try_lock().is_err()))).await?;

        let request = tokio::select! {
            _ = self.shutdown.cancelled() => return Ok(()),
            r = tokio::time::timeout(REQUEST_TIMEOUT, ch.recv::<Request>()) => match r {
                Ok(r) => r?,
                Err(_) => return Ok(()),
            },
        };
        let config = match request {
            Some(Request::Start { config }) => *config,
            Some(Request::Stop) | None => return Ok(()), // just a status probe
        };
        let error = match validate(config) {
            Err(e) => Some(e),
            Ok(config) => match tokio::time::timeout(TAKEOVER_TIMEOUT, self.active.lock()).await {
                Err(_) => Some("another TUN session is already running".to_string()),
                Ok(_active) => {
                    send(ch, &Event::Started).await?;
                    self.run_session(ch, config).await
                }
            },
        };
        send(ch, &Event::Ended { error }).await
    }

    /// Run a session to its end. Every path out goes through [`stop`] or the
    /// engine's own exit, so routes and DNS are restored before returning.
    async fn run_session<S: AsyncRead + AsyncWrite + Unpin>(
        &self,
        ch: &mut Channel<S>,
        config: ClientConfig,
    ) -> Option<String> {
        info!(mode = %config.mode, "starting TUN session");
        let mut logs = self.logs.0.subscribe();
        let mut logs_open = true;
        let mut engine = (self.start)(config);
        let mut tick = tokio::time::interval(STATUS_EVERY);
        tick.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Delay);

        loop {
            let event = tokio::select! {
                _ = self.shutdown.cancelled() => {
                    info!("service is stopping; ending the session");
                    let _ = stop(engine).await;
                    return Some("the TUN service was stopped".into());
                }
                done = &mut engine.task => return outcome(done),
                // Any further message is a stop: `Stop`, a hang-up (app quit or
                // crashed), or garbage.
                msg = ch.recv::<Request>() => {
                    if !matches!(msg, Ok(Some(Request::Stop))) {
                        warn!("app disconnected; ending its session");
                    }
                    return stop(engine).await;
                }
                line = logs.recv(), if logs_open => match line {
                    Ok(line) => Event::Log { line },
                    Err(broadcast::error::RecvError::Lagged(_)) => continue,
                    Err(broadcast::error::RecvError::Closed) => { logs_open = false; continue }
                },
                _ = tick.tick() => match engine.shared.lock() {
                    Ok(s) => Event::Status {
                        assigned_ip: s.assigned_ip,
                        proxy_ready: s.proxy_ready,
                        peers: s.peers.clone(),
                        up_bytes: s.up_bytes,
                        down_bytes: s.down_bytes,
                    },
                    Err(_) => continue,
                },
            };
            if send(ch, &event).await.is_err() {
                warn!("app stopped responding; ending its session");
                return stop(engine).await;
            }
        }
    }
}

async fn send<S: AsyncRead + AsyncWrite + Unpin>(ch: &mut Channel<S>, ev: &Event) -> std::io::Result<()> {
    tokio::time::timeout(WRITE_TIMEOUT, ch.send(ev))
        .await
        .unwrap_or_else(|_| Err(std::io::ErrorKind::TimedOut.into()))
}

type TaskResult = Result<entrotunnel_client::Result<()>, tokio::task::JoinError>;

fn outcome(done: TaskResult) -> Option<String> {
    match done {
        Ok(Ok(())) => None,
        Ok(Err(e)) => Some(e.to_string()),
        Err(e) => Some(format!("engine task failed: {e}")),
    }
}

/// Cancel the engine and wait for it to restore the network configuration.
async fn stop(mut engine: EngineHandle) -> Option<String> {
    engine.cancel.cancel();
    match tokio::time::timeout(STOP_TIMEOUT, &mut engine.task).await {
        Ok(done) => outcome(done),
        Err(_) => {
            // Last resort. Dropping the task still runs its cleanup guards.
            warn!("session did not stop in time; aborting it");
            engine.task.abort();
            if tokio::time::timeout(STOP_TIMEOUT, engine.task).await.is_err() {
                // Wedged in a blocking call. Only a fresh process can recover;
                // launchd / the SCM starts one.
                tracing::error!("session is stuck; restarting the service");
                std::process::exit(1);
            }
            Some("the session did not shut down cleanly".into())
        }
    }
}

/// Check a config from the (unprivileged) app before running it as root.
///
/// Values end up as arguments of `route` / `ifconfig` / `netsh` (no shell), so
/// the risk is an argument being taken for an option. Addresses are already
/// typed or re-parsed by the engine; that leaves the free-form names.
fn validate(mut cfg: ClientConfig) -> Result<ClientConfig, String> {
    // The system proxy is a per-user setting: the app applies it itself.
    cfg.mode = cfg.mode.wire();
    let tun = matches!(cfg.mode, SessionMode::GlobalProxy | SessionMode::Vpn) || cfg.join_vpn;
    if !tun {
        return Err("this mode does not need the TUN service".into());
    }
    if !is_interface_name(&cfg.tun_name) {
        return Err(format!("invalid TUN device name {:?}", cfg.tun_name));
    }
    for r in &cfg.routes {
        if !r.via.is_empty() && !is_interface_name(&r.via) {
            return Err(format!("invalid interface name {:?} in a routing rule", r.via));
        }
    }
    // Only ever compared with paths; just bound the work per connection.
    if cfg.bypass_apps.len() > 1000 || cfg.bypass_apps.iter().any(|a| a.len() > 4096) {
        return Err("too many programs excluded from the tunnel".into());
    }
    if matches!(cfg.mode, SessionMode::HttpProxy) {
        // Don't hand out privileged ports to unprivileged users.
        let port = cfg.http_listen.rsplit(':').next().and_then(|p| p.parse::<u16>().ok());
        if !matches!(port, Some(1024..)) {
            return Err(format!("HTTP proxy address {:?} needs a port of 1024 or above", cfg.http_listen));
        }
    }
    Ok(cfg)
}

/// Interface names as users see them, e.g. `en0`, `Ethernet (2)`,
/// `Local Area Connection* 10`, `以太网`. Never something that looks like an option.
fn is_interface_name(s: &str) -> bool {
    s.chars().count() <= 128
        && s.starts_with(char::is_alphanumeric)
        && s.chars().all(|c| c.is_alphanumeric() || " _-.()*#".contains(c))
}

/// Accept clients until shutdown, then wait for sessions to clean up. `accept`
/// yields the next authorized client; `Err` is a transient failure.
#[cfg_attr(not(any(target_os = "macos", windows)), allow(dead_code))]
pub(crate) async fn run<S, F>(service: Service, mut accept: F)
where
    S: AsyncRead + AsyncWrite + Unpin + Send + 'static,
    F: AsyncFnMut() -> std::io::Result<S>,
{
    let mut clients = JoinSet::new();
    loop {
        tokio::select! {
            _ = service.shutdown.cancelled() => break,
            Some(_) = clients.join_next() => {}
            c = accept() => match c {
                Ok(stream) => { clients.spawn(service.clone().serve(stream)); }
                Err(e) => {
                    warn!("accept: {e}");
                    tokio::time::sleep(Duration::from_millis(200)).await;
                }
            },
        }
    }
    while clients.join_next().await.is_some() {}
    info!("service stopped");
}

#[cfg(test)]
pub(crate) mod tests {
    use super::*;
    use crate::client;
    use entrotunnel_client::engine::SharedStatus;
    use entrotunnel_core::Error;
    use std::sync::atomic::{AtomicUsize, Ordering};

    pub(crate) fn config(json: serde_json::Value) -> ClientConfig {
        let mut base = serde_json::json!({ "mode": "global_proxy" });
        base.as_object_mut().unwrap().extend(json.as_object().unwrap().clone());
        serde_json::from_value(base).unwrap()
    }

    /// An engine that runs until cancelled, counting live "sessions" and taking
    /// a moment to clean up. `LIVE` is per test via the generic index.
    static LIVE: [AtomicUsize; 8] = [const { AtomicUsize::new(0) }; 8];

    fn fake<const N: usize>(_: ClientConfig) -> EngineHandle {
        let cancel = CancellationToken::new();
        let shared = SharedStatus::default();
        let (c, s) = (cancel.clone(), shared.clone());
        let task = tokio::spawn(async move {
            assert_eq!(LIVE[N].fetch_add(1, Ordering::SeqCst), 0, "overlapping sessions");
            {
                let mut s = s.lock().unwrap();
                s.assigned_ip = Some([10, 66, 0, 9].into());
                s.up_bytes = 7;
            }
            c.cancelled().await;
            tokio::time::sleep(Duration::from_millis(100)).await;
            LIVE[N].fetch_sub(1, Ordering::SeqCst);
            Ok(())
        });
        EngineHandle { cancel, task, shared }
    }

    fn failing(_: ClientConfig) -> EngineHandle {
        EngineHandle {
            cancel: CancellationToken::new(),
            task: tokio::spawn(async { Err(Error::Auth("bad token".into())) }),
            shared: SharedStatus::default(),
        }
    }

    fn service(start: fn(ClientConfig) -> EngineHandle) -> Service {
        Service { active: Arc::default(), logs: LogHub::new(), shutdown: CancellationToken::new(), start }
    }

    fn connect(svc: &Service) -> tokio::io::DuplexStream {
        let (a, b) = tokio::io::duplex(64 * 1024);
        tokio::spawn(svc.clone().serve(b));
        a
    }

    async fn until(what: &str, mut ok: impl FnMut() -> bool) {
        for _ in 0..100 {
            if ok() {
                return;
            }
            tokio::time::sleep(Duration::from_millis(30)).await;
        }
        panic!("timed out: {what}");
    }

    #[tokio::test]
    async fn start_status_stop() {
        let svc = service(fake::<0>);
        let h = client::attach(connect(&svc), config(serde_json::json!({})), |_| {}).await.unwrap();
        until("status", || h.shared.lock().unwrap().assigned_ip.is_some()).await;
        assert_eq!(h.shared.lock().unwrap().up_bytes, 7);
        h.stop().await.unwrap();
        // `stop` returns only after the service finished cleaning up.
        assert_eq!(LIVE[0].load(Ordering::SeqCst), 0);
    }

    #[tokio::test]
    async fn engine_errors_reach_the_app() {
        let svc = service(failing);
        let h = client::attach(connect(&svc), config(serde_json::json!({})), |_| {}).await.unwrap();
        let e = h.task.await.unwrap().unwrap_err().to_string();
        assert!(e.contains("bad token"), "{e}");
    }

    #[tokio::test]
    async fn app_crash_ends_the_session_and_a_relaunch_takes_over() {
        let svc = service(fake::<1>);
        let h = client::attach(connect(&svc), config(serde_json::json!({})), |_| {}).await.unwrap();
        until("running", || LIVE[1].load(Ordering::SeqCst) == 1).await;
        h.task.abort(); // drops the connection without a Stop
        // Straight away, before the old session is gone. `fake` asserts that the
        // two never overlap.
        let h = client::attach(connect(&svc), config(serde_json::json!({})), |_| {}).await.unwrap();
        until("second", || h.shared.lock().unwrap().assigned_ip.is_some()).await;
        h.stop().await.unwrap();
        assert_eq!(LIVE[1].load(Ordering::SeqCst), 0);
    }

    #[tokio::test]
    async fn service_shutdown_ends_the_session() {
        let svc = service(fake::<2>);
        let h = client::attach(connect(&svc), config(serde_json::json!({})), |_| {}).await.unwrap();
        until("running", || LIVE[2].load(Ordering::SeqCst) == 1).await;
        svc.shutdown.cancel();
        let e = h.task.await.unwrap().unwrap_err().to_string();
        assert!(e.contains("service was stopped"), "{e}");
        assert_eq!(LIVE[2].load(Ordering::SeqCst), 0);
    }

    #[tokio::test]
    async fn probing_does_not_disturb_a_session() {
        let svc = service(fake::<3>);
        let h = client::attach(connect(&svc), config(serde_json::json!({})), |_| {}).await.unwrap();
        until("running", || LIVE[3].load(Ordering::SeqCst) == 1).await;
        let hello = client::hello(&mut Channel::new(connect(&svc))).await.unwrap();
        assert!(hello.compatible());
        assert!(!h.task.is_finished());
        h.stop().await.unwrap();
    }

    #[tokio::test]
    async fn oversized_and_malformed_requests_are_dropped() {
        use tokio::io::{AsyncReadExt, AsyncWriteExt};
        for junk in [vec![b'x'; 3 * 1024 * 1024], b"{\"type\":\"start\"}\n".to_vec()] {
            let svc = service(|_| panic!("must not start"));
            let (mut r, mut w) = tokio::io::split(connect(&svc));
            let _ = tokio::join!(w.write_all(&junk), async {
                let mut out = Vec::new();
                let _ = r.read_to_end(&mut out).await; // closed by the service
            });
        }
    }

    #[test]
    fn validation() {
        let ok = |j| validate(config(j));
        assert!(ok(serde_json::json!({})).is_ok());
        for via in ["direct", "tunnel", "en0", "", "Ethernet (2)", "Local Area Connection* 10", "以太网 2"] {
            assert!(ok(serde_json::json!({"routes":[{"target":"1.1.1.1","via":via}]})).is_ok(), "{via}");
        }
        for via in ["-ifp", "/f", "a\nb", "a;b", "$(x)", "a\"b"] {
            assert!(ok(serde_json::json!({"routes":[{"target":"1.1.1.1","via":via}]})).is_err(), "{via}");
        }
        assert!(ok(serde_json::json!({"tun_name":"-x"})).is_err());
        assert!(ok(serde_json::json!({"tun_name":""})).is_err());
        assert!(ok(serde_json::json!({"bypass_apps":["/Applications/Some App.app"]})).is_ok());
        assert!(ok(serde_json::json!({"bypass_apps":["x".repeat(5000)]})).is_err());
        // Pure proxy modes have no business running as root.
        assert!(ok(serde_json::json!({"mode":"http_proxy"})).is_err());
        assert!(ok(serde_json::json!({"mode":"system_proxy"})).is_err());
        // The per-user system proxy is left to the app.
        let c = ok(serde_json::json!({"mode":"system_proxy","join_vpn":true})).unwrap();
        assert_eq!(c.mode, SessionMode::HttpProxy);
        assert!(ok(serde_json::json!({"mode":"http_proxy","join_vpn":true,"http_listen":"127.0.0.1:80"})).is_err());
    }
}
