//! Keeps the connection up: carries packets, notices when it is dead, re-dials.

use crate::dial::{describe, is_permanent, Dialer, Link, Plan};
use crate::health::{Health, Step};
use crate::netcfg::{self, NetworkConfig, Rules};
use crate::packet;
use crate::tunnel::{lock, Event, Path, Shared};
use entrotunnel_core::config::SessionMode;
use entrotunnel_core::protocol::{Frame, Welcome};
use entrotunnel_core::Error;
use std::hash::{BuildHasher, Hasher, RandomState};
use std::net::{IpAddr, Ipv4Addr};
use std::sync::atomic::{AtomicU16, Ordering};
use std::sync::{Arc, Mutex};
use std::time::Duration;
use tokio::sync::{mpsc, watch, Notify};
use tokio::time::Instant;
use tracing::{error, info, warn};

/// Dials before the first connection is given up. Few, because the user waits.
const FIRST_DIALS: u32 = 3;
/// Consecutive rejections on reconnect before the credentials count as invalid.
const MAX_REJECTIONS: u32 = 3;
/// Pings, echoes and the like that wait for the socket.
const CONTROL_FRAMES: usize = 16;

fn random() -> u64 {
    RandomState::new().build_hasher().finish()
}

struct Backoff {
    delays: Vec<Duration>,
    next: usize,
}

impl Backoff {
    fn next(&mut self) -> Duration {
        let Some(delay) = self.delays.get(self.next.min(self.delays.len().saturating_sub(1))) else {
            return Duration::ZERO;
        };
        self.next += 1;
        // +-10 %, so that clients do not return in step after a server restart.
        delay.mul_f64(0.9 + (random() % 1000) as f64 / 5000.0)
    }

    fn reset(&mut self) {
        self.next = 0;
    }

    /// As if the first, immediate dial were being made now.
    fn restart(&mut self) {
        self.next = 1;
    }
}

struct PathEvent {
    changed: bool,
    satisfied: bool,
    returned: bool,
}

struct PathWatch {
    updates: watch::Receiver<Path>,
    seen: Path,
    /// The network was reported usable while a dial was in progress.
    kicked: bool,
}

impl PathWatch {
    fn new(shared: &Shared) -> Self {
        let mut updates = shared.path.subscribe();
        let seen = *updates.borrow_and_update();
        PathWatch { updates, seen, kicked: false }
    }

    /// Cancel safe.
    async fn next(&mut self) -> PathEvent {
        if self.updates.changed().await.is_err() {
            // The sender lives as long as the engine; do not spin if it does not.
            std::future::pending::<()>().await;
        }
        let now = *self.updates.borrow_and_update();
        let event = PathEvent {
            changed: now.changes != self.seen.changes,
            satisfied: now.satisfied,
            returned: now.satisfied && !self.seen.satisfied,
        };
        self.seen = now;
        event
    }

    /// Returns when a dial in progress became pointless.
    async fn disrupted(&mut self) {
        loop {
            let event = self.next().await;
            if event.changed || !event.satisfied {
                return;
            }
            self.kicked = true;
        }
    }
}

/// Why a connection ended.
enum Lost {
    /// The device moved to another network.
    Moved,
    Failed(String),
}

pub struct Engine {
    shared: Arc<Shared>,
    plan: Plan,
    dialer: Dialer,
    rules: Rules,
    path: PathWatch,
    backoff: Backoff,
    events: mpsc::UnboundedSender<Event>,
}

impl Engine {
    pub fn new(shared: Arc<Shared>, plan: Plan, events: mpsc::UnboundedSender<Event>) -> Self {
        Engine {
            dialer: Dialer::new(plan.clone(), shared.timing.clone()),
            rules: Rules::default(),
            path: PathWatch::new(&shared),
            backoff: Backoff { delays: shared.timing.backoff.clone(), next: 0 },
            shared,
            plan,
            events,
        }
    }

    /// The first connection.
    pub async fn connect(&mut self) -> Result<(Link, NetworkConfig), String> {
        let names: Vec<_> = self.plan.hops.iter().map(|h| format!("{} ({})", h.name, h.transport)).collect();
        info!("connecting to {} in {} mode", names.join(" -> "), self.plan.mode);
        // VPN mode has no use for the rules.
        let routes = if self.plan.mode == SessionMode::Vpn { &[] } else { &self.plan.routes[..] };
        let mut rules = Rules::new(routes);
        let limit = self.shared.timing.rules_timeout;
        let requested = self.plan.requested_ip;
        let ((), link) = tokio::try_join!(
            async {
                // The connection does not depend on them; `carry` keeps trying.
                rules.resolve(limit).await;
                Ok(())
            },
            self.establish(requested, true)
        )?;
        self.shared.set_unresolved(rules.unresolved());
        self.rules = rules;
        self.backoff.reset();
        self.rules.pin_server(link.remote);
        let config = configure(&self.plan, &self.rules, &link.welcome, link.remote, None);
        log_connected(&link, &config);
        Ok((link, config))
    }

    /// Runs until the tunnel is stopped or the server rejects the credentials.
    pub async fn run(mut self, mut link: Link, mut config: NetworkConfig) {
        let shared = self.shared.clone();
        let mut health = Health::new(shared.timing.clone(), Instant::now());
        loop {
            let since = Instant::now();
            let gateway = link.welcome.gateway;
            let assigned = link.welcome.assigned_ip;
            let lost = tokio::select! {
                biased;
                _ = shared.cancel.cancelled() => None,
                lost = self.carry(&mut link, &mut health, &mut config) => Some(lost),
            };
            link.close(shared.timing.close_timeout).await;
            let reason = match lost {
                None => return info!("disconnected"),
                Some(Lost::Moved) => {
                    self.backoff.reset();
                    "the network changed".to_string()
                }
                Some(Lost::Failed(reason)) => reason,
            };
            if since.elapsed() >= shared.timing.healthy_after {
                self.backoff.reset();
            }
            warn!("connection lost after {} s: {reason}", since.elapsed().as_secs());
            shared.set_reconnecting(&reason);
            self.emit(Event::Reconnecting(reason));

            let next = tokio::select! {
                biased;
                _ = shared.cancel.cancelled() => return,
                next = self.establish(Some(assigned), false) => next,
            };
            link = match next {
                Ok(link) => link,
                Err(e) => {
                    error!("giving up: {e}");
                    self.emit(Event::Fatal(e.clone()));
                    return shared.finish(Some(&e));
                }
            };
            if link.welcome.gateway != gateway {
                health.forget_gateway();
            }
            let new = configure(&self.plan, &self.rules, &link.welcome, link.remote, Some(&config));
            log_connected(&link, &new);
            shared.set_connected(&link.welcome);
            if !new.same_network(&config) {
                self.emit(Event::Config(new.clone()));
            }
            config = new;
            self.emit(Event::Connected);
        }
    }

    fn emit(&self, event: Event) {
        // The receiver only goes away with the runtime.
        let _ = self.events.send(event);
    }

    /// Dial until connected. Gives up early only on the first connection, or
    /// when the server keeps rejecting us.
    async fn establish(&mut self, requested: Option<Ipv4Addr>, first: bool) -> Result<Link, String> {
        let (mut failures, mut rejections) = (0, 0);
        loop {
            self.wait_for_turn().await;
            let result = tokio::select! {
                biased;
                _ = self.path.disrupted() => {
                    self.backoff.reset();
                    continue;
                }
                result = self.dialer.dial(requested) => result,
            };
            let error = match result {
                Ok(link) => return Ok(link),
                Err(e) => e,
            };
            let message = describe(&error);
            warn!("dialing failed: {message}");
            self.shared.set_error(&message);
            failures += 1;
            rejections = if matches!(error, Error::Auth(_)) { rejections + 1 } else { 0 };
            let give_up = if first {
                is_permanent(&error) || failures >= FIRST_DIALS
            } else {
                rejections >= MAX_REJECTIONS
            };
            if give_up {
                return Err(message);
            }
            if std::mem::take(&mut self.path.kicked) {
                self.backoff.reset();
            }
        }
    }

    /// Wait for the backoff to pass and the network to be usable.
    async fn wait_for_turn(&mut self) {
        let turn = Instant::now() + self.backoff.next();
        loop {
            let satisfied = self.path.seen.satisfied;
            tokio::select! {
                _ = tokio::time::sleep_until(turn), if satisfied => return,
                _ = self.shared.wake.notified(), if satisfied => return,
                event = self.path.next() => if event.satisfied {
                    self.backoff.restart();
                    return;
                },
            }
        }
    }

    /// Carry packets over `link` until it is lost.
    async fn carry(&mut self, link: &mut Link, health: &mut Health, config: &mut NetworkConfig) -> Lost {
        let shared = &*self.shared;
        let (plan, rules, events) = (&self.plan, &mut self.rules, &self.events);
        let path = &mut self.path;
        let member = self.plan.member;
        let t = &shared.timing;
        let Link { writer, reader, welcome, remote, .. } = link;
        let (source, gateway) = (welcome.assigned_ip, welcome.gateway);
        let probe_id = random() as u16;
        let probe_seq = AtomicU16::new(0);

        let (control, mut control_rx) = mpsc::channel::<Frame>(CONTROL_FRAMES);
        // If this queue is full the socket is stuck, and the deadlines apply.
        let submit = |frame| drop(control.try_send(frame));
        let perform = |step: &Step| {
            if step.ping {
                submit(Frame::Ping);
            }
            if step.echo {
                let seq = probe_seq.fetch_add(1, Ordering::Relaxed);
                submit(Frame::Packet(packet::echo_request(source, gateway, probe_id, seq)));
            }
        };
        let rearm = Notify::new();
        let health = &Mutex::new(health);
        shared.uplink.drop_outdated();

        // Three futures polled concurrently: a slow send must not hold up
        // receiving, and neither may delay the verdict on the link. `recv` is not
        // cancel safe, so its future lives until the link is given up.
        let uplink = async {
            loop {
                let (frame, bytes) = tokio::select! {
                    biased;
                    Some(frame) = control_rx.recv() => (frame, None),
                    packet = shared.uplink.pop() => {
                        let bytes = packet.len();
                        (Frame::Packet(packet), Some(bytes))
                    }
                };
                match tokio::time::timeout(t.send_timeout, writer.send(&frame)).await {
                    Ok(Ok(())) => {}
                    Ok(Err(e)) => return Lost::Failed(e.to_string()),
                    Err(_) => return Lost::Failed("sending timed out".into()),
                }
                if let Some(bytes) = bytes {
                    shared.sent(bytes);
                    if lock(health).on_packet_up(Instant::now()) {
                        rearm.notify_one();
                    }
                }
            }
        };
        let downlink = async {
            loop {
                let frame = match reader.recv().await {
                    Ok(frame) => frame,
                    Err(e) => return Lost::Failed(e.to_string()),
                };
                let now = Instant::now();
                lock(health).on_frame(now);
                match frame {
                    Frame::Packet(p) if packet::is_echo_reply(&p, gateway, probe_id) => lock(health).on_echo_reply(),
                    Frame::Packet(p) if packet::family(&p).is_some() => {
                        lock(health).on_packet_down(now);
                        shared.received(p).await;
                    }
                    Frame::Pong => lock(health).on_pong(),
                    Frame::Ping => submit(Frame::Pong),
                    Frame::PeerList { peers } => shared.set_peers(peers),
                    Frame::Reject { reason } => return Lost::Failed(format!("the server ended the session: {reason}")),
                    _ => {}
                }
            }
        };
        let monitor = async {
            perform(&lock(health).connected(Instant::now()));
            let mut peers_asked = None::<Instant>;
            if member {
                shared.peers_wanted.notify_one();
            }
            loop {
                let deadline = lock(health).arm();
                let step = tokio::select! {
                    _ = tokio::time::sleep_until(deadline) => lock(health).poll(Instant::now()),
                    _ = rearm.notified() => continue,
                    _ = shared.wake.notified() => lock(health).wake(Instant::now()),
                    event = path.next() => {
                        if event.changed {
                            return Lost::Moved;
                        }
                        if !event.returned {
                            continue;
                        }
                        lock(health).wake(Instant::now())
                    }
                    // On demand, because polling would keep an idle radio awake.
                    _ = shared.peers_wanted.notified(), if member => {
                        if peers_asked.is_none_or(|at| at.elapsed() >= t.peer_refresh) {
                            peers_asked = Some(Instant::now());
                            submit(Frame::GetPeers);
                        }
                        continue;
                    }
                };
                perform(&step);
                if let Some(reason) = step.dead {
                    return Lost::Failed(reason.into());
                }
            }
        };
        // A domain that did not resolve must not leave its rule without effect for
        // as long as the tunnel is up.
        let late_rules = async {
            let mut delays = t.rules_retry.iter();
            let mut delay = Duration::MAX;
            while !rules.unresolved().is_empty() {
                delay = delays.next().copied().unwrap_or(delay);
                tokio::time::sleep(delay).await;
                if rules.resolve(t.resolve_timeout).await {
                    shared.set_unresolved(rules.unresolved());
                    let new = configure(plan, rules, welcome, *remote, Some(config));
                    if !new.same_network(config) {
                        info!("routes updated: more rule domains are resolved");
                        let _ = events.send(Event::Config(new.clone()));
                        *config = new;
                    }
                }
            }
            std::future::pending().await
        };
        tokio::select! {
            lost = uplink => lost,
            lost = downlink => lost,
            lost = monitor => lost,
            lost = late_rules => lost,
        }
    }
}

fn log_connected(link: &Link, config: &NetworkConfig) {
    let w = &link.welcome;
    info!("connected: address {}/{}, gateway {}, mtu {}", w.assigned_ip, w.prefix_len, w.gateway, config.mtu);
}

fn configure(plan: &Plan, rules: &Rules, w: &Welcome, remote: IpAddr, old: Option<&NetworkConfig>) -> NetworkConfig {
    let (config, warnings) = netcfg::build(plan, rules, w, remote);
    if !old.is_some_and(|old| old.same_network(&config)) {
        for warning in warnings {
            warn!("{warning}");
        }
    }
    config
}
