//! Decides when a connection is dead. Pure state machine: callers feed it what
//! they see and the current time, and carry out the [`Step`]s it asks for.
//!
//! Two things can die separately. The *link* is alive while any frame arrives
//! after a ping. The *data path* can be gone although pings are answered: the
//! server forgets the route to us when the teardown of an older session of the
//! same peer removes it. Only packets prove the data path, so the gateway is
//! asked for an ICMP echo whenever our traffic goes unanswered.
//!
//! A gateway may ignore ICMP. Echoes therefore count only once it has answered,
//! which is remembered across connections; until then only a long one-way flow
//! is taken for a dead path.

use crate::timing::Timing;
use std::time::Duration;
use tokio::time::Instant;

/// Connections in a row without any echo reply before the gateway is considered
/// to have stopped answering ICMP altogether.
const MAX_MISSES: u32 = 3;
/// Caps the doubling of `one_way_silence` for apps that really only send.
const MAX_STRIKES: u32 = 4;

#[derive(Debug, Default, PartialEq, Eq)]
pub struct Step {
    pub ping: bool,
    pub echo: bool,
    pub dead: Option<&'static str>,
}

struct Unanswered {
    first: Instant,
    last: Instant,
    probed: bool,
}

pub struct Health {
    t: Timing,
    /// The gateway answered an echo at some time, on this connection or before.
    gateway_answers: bool,
    /// It answered on this connection.
    answered_here: bool,
    misses: u32,
    strikes: u32,
    next_ping: Instant,
    frame_deadline: Option<Instant>,
    packet_deadline: Option<Instant>,
    /// What arrives until then may have been buffered before the device slept.
    stale_until: Instant,
    unanswered: Option<Unanswered>,
    armed: Instant,
}

impl Health {
    pub fn new(t: Timing, now: Instant) -> Self {
        Health {
            next_ping: now + t.keepalive,
            armed: now,
            stale_until: now,
            t,
            gateway_answers: false,
            answered_here: false,
            misses: 0,
            strikes: 0,
            frame_deadline: None,
            packet_deadline: None,
            unanswered: None,
        }
    }

    /// A new connection is up. Keeps what is known about the gateway.
    pub fn connected(&mut self, now: Instant) -> Step {
        self.answered_here = false;
        self.next_ping = now + self.t.keepalive;
        self.stale_until = now;
        self.frame_deadline = None;
        self.unanswered = None;
        self.packet_deadline = self.gateway_answers.then(|| now + self.t.echo_timeout);
        self.armed = self.deadline();
        Step { echo: true, ..Step::default() }
    }

    /// The server now has another gateway, about which nothing is known yet.
    pub fn forget_gateway(&mut self) {
        self.gateway_answers = false;
        self.misses = 0;
    }

    pub fn on_frame(&mut self, now: Instant) {
        if now >= self.stale_until {
            self.frame_deadline = None;
        }
    }

    pub fn on_pong(&mut self) {
        self.frame_deadline = None;
    }

    pub fn on_packet_down(&mut self, now: Instant) {
        self.strikes = 0;
        if now >= self.stale_until {
            self.packet_deadline = None;
            self.unanswered = None;
        }
    }

    pub fn on_echo_reply(&mut self) {
        self.gateway_answers = true;
        self.answered_here = true;
        self.misses = 0;
        self.strikes = 0;
        self.packet_deadline = None;
        self.unanswered = None;
    }

    /// Returns true if the timer must be re-armed for an earlier deadline.
    pub fn on_packet_up(&mut self, now: Instant) -> bool {
        match &mut self.unanswered {
            Some(u) if self.gateway_answers || now - u.last <= self.t.flow_gap => {
                u.last = now;
                false
            }
            other => {
                *other = Some(Unanswered { first: now, last: now, probed: false });
                self.deadline() < self.armed
            }
        }
    }

    /// The device woke up: demand a sign of life now.
    pub fn wake(&mut self, now: Instant) -> Step {
        let deadline = now + self.t.wake_timeout;
        self.stale_until = now + self.t.wake_timeout / 8;
        self.frame_deadline = Some(deadline);
        self.packet_deadline = self.gateway_answers.then_some(deadline);
        self.next_ping = now + self.t.keepalive;
        Step { ping: true, echo: true, dead: None }
    }

    /// When to call [`Health::poll`] next, unless told otherwise before.
    pub fn arm(&mut self) -> Instant {
        self.armed = self.deadline();
        self.armed
    }

    fn silence_limit(&self) -> Duration {
        self.t.one_way_silence * (1 << self.strikes.min(MAX_STRIKES))
    }

    fn deadline(&self) -> Instant {
        let unanswered = self.unanswered.as_ref().and_then(|u| match (u.probed, self.gateway_answers) {
            (false, _) => Some(u.first + self.t.probe_after),
            (true, false) => Some(u.first + self.silence_limit()),
            (true, true) => None, // covered by packet_deadline
        });
        [self.frame_deadline, self.packet_deadline, unanswered]
            .into_iter()
            .flatten()
            .fold(self.next_ping, Instant::min)
    }

    pub fn poll(&mut self, now: Instant) -> Step {
        let frame_overdue = self.frame_deadline.is_some_and(|d| d <= now);
        let packet_overdue = self.packet_deadline.is_some_and(|d| d <= now);
        if (frame_overdue || packet_overdue) && now - self.armed > self.t.suspended {
            // The process was frozen, so the answer may be waiting unread.
            return self.wake(now);
        }
        if frame_overdue {
            return dead("the server stopped responding");
        }
        if packet_overdue {
            if !self.answered_here {
                self.misses += 1;
                if self.misses >= MAX_MISSES {
                    self.forget_gateway();
                }
            }
            return dead("the server no longer routes packets to this device");
        }

        let mut step = Step::default();
        if self.next_ping <= now {
            self.next_ping = now + self.t.keepalive;
            self.frame_deadline.get_or_insert(now + self.t.pong_timeout);
            step.ping = true;
        }
        let limit = self.silence_limit();
        if let Some(u) = &mut self.unanswered {
            if !u.probed && u.first + self.t.probe_after <= now {
                u.probed = true;
                step.echo = true;
                if self.gateway_answers {
                    self.packet_deadline.get_or_insert(now + self.t.echo_timeout);
                }
            }
            if !self.gateway_answers && u.first + limit <= now {
                if now - u.last <= self.t.flow_gap {
                    self.strikes += 1;
                    return dead("no incoming traffic");
                }
                self.unanswered = None;
            }
        }
        step
    }
}

fn dead(reason: &'static str) -> Step {
    Step { dead: Some(reason), ..Step::default() }
}

#[cfg(test)]
mod tests {
    use super::*;

    const S: Duration = Duration::from_secs(1);
    const ECHO: Step = Step { ping: false, echo: true, dead: None };
    const PING: Step = Step { ping: true, echo: false, dead: None };

    fn new() -> (Health, Instant) {
        let now = Instant::now();
        let mut h = Health::new(Timing::default(), now);
        assert_eq!(h.connected(now), ECHO);
        (h, now)
    }

    /// Fires every timer up to `until`; returns the first step that asks for something.
    fn next(h: &mut Health, until: Instant) -> Option<(Instant, Step)> {
        loop {
            let at = h.arm();
            if at > until {
                return None;
            }
            let step = h.poll(at);
            if step != Step::default() {
                return Some((at, step));
            }
        }
    }

    #[test]
    fn idle_link_only_pings() {
        let (mut h, t0) = new();
        h.on_echo_reply();
        for i in 1..10 {
            assert_eq!(next(&mut h, t0 + 1000 * S), Some((t0 + 15 * i * S, PING)));
            h.on_pong();
        }
    }

    #[test]
    fn unanswered_ping_is_death() {
        let (mut h, t0) = new();
        next(&mut h, t0 + 15 * S);
        let (at, step) = next(&mut h, t0 + 100 * S).unwrap();
        assert_eq!(at, t0 + 23 * S);
        assert!(step.dead.is_some());
    }

    #[test]
    fn any_frame_answers_a_ping() {
        let (mut h, t0) = new();
        next(&mut h, t0 + 15 * S);
        h.on_frame(t0 + 16 * S);
        assert_eq!(next(&mut h, t0 + 100 * S), Some((t0 + 30 * S, PING)));
    }

    #[test]
    fn eviction_is_found_by_echo() {
        let (mut h, t0) = new();
        h.on_echo_reply();
        assert!(h.arm() > t0 + S);
        assert!(h.on_packet_up(t0 + S), "timer must move forward");
        assert!(!h.on_packet_up(t0 + 2 * S));
        assert_eq!(next(&mut h, t0 + 5 * S), Some((t0 + 4 * S, ECHO)));
        let (at, step) = next(&mut h, t0 + 10 * S).unwrap();
        assert_eq!(at, t0 + 8 * S);
        assert!(step.dead.is_some());
    }

    #[test]
    fn one_way_traffic_is_fine_while_the_gateway_answers() {
        let (mut h, t0) = new();
        h.on_echo_reply();
        for i in 0..600 {
            let now = t0 + S / 10 * i;
            h.on_packet_up(now);
            let step = h.poll(now);
            assert_eq!(step.dead, None);
            if step.echo {
                h.on_echo_reply();
            }
            if step.ping {
                h.on_pong();
            }
            h.arm();
        }
    }

    #[test]
    fn new_connection_must_answer_once_the_gateway_is_known() {
        let (mut h, t0) = new();
        h.on_echo_reply();
        for _ in 0..MAX_MISSES {
            h.connected(t0);
            let (at, step) = next(&mut h, t0 + 10 * S).unwrap();
            assert_eq!(at, t0 + 4 * S);
            assert!(step.dead.is_some());
        }
        // The gateway evidently stopped answering: do not reconnect forever.
        h.connected(t0);
        assert_eq!(next(&mut h, t0 + 10 * S), None);
    }

    #[test]
    fn silent_gateway_needs_a_long_one_way_flow() {
        let (mut h, t0) = new();
        let mut died = None;
        for i in 0..60 {
            let now = t0 + S * i;
            h.on_packet_up(now);
            let step = h.poll(now);
            if step.ping {
                h.on_pong();
            }
            if step.dead.is_some() {
                died = Some(i);
                break;
            }
            h.arm();
        }
        assert_eq!(died, Some(20));
        // Next time it takes twice as long, until something arrives.
        assert_eq!(h.silence_limit(), 40 * S);
        h.on_packet_down(t0 + 30 * S);
        assert_eq!(h.silence_limit(), 20 * S);
    }

    #[test]
    fn trailing_packet_and_pause_are_not_a_flow() {
        let (mut h, t0) = new();
        h.on_packet_up(t0);
        assert_eq!(next(&mut h, t0 + 14 * S), Some((t0 + 3 * S, ECHO)));
        assert_eq!(next(&mut h, t0 + 15 * S), Some((t0 + 15 * S, PING)));
        h.on_pong();
        h.on_packet_up(t0 + 19 * S);
        assert_eq!(next(&mut h, t0 + 21 * S), None);
    }

    #[test]
    fn wake_ignores_old_frames() {
        let (mut h, t0) = new();
        h.on_echo_reply();
        assert_eq!(h.wake(t0 + S), Step { ping: true, echo: true, dead: None });
        h.on_frame(t0 + S);
        h.on_packet_down(t0 + S);
        let (at, step) = next(&mut h, t0 + 100 * S).unwrap();
        assert_eq!(at, t0 + 5 * S);
        assert!(step.dead.is_some());

        h.connected(t0);
        h.wake(t0);
        h.on_pong();
        h.on_echo_reply();
        assert_eq!(next(&mut h, t0 + 14 * S), None);
    }

    #[test]
    fn suspension_is_not_death() {
        let (mut h, t0) = new();
        next(&mut h, t0 + 15 * S);
        h.arm();
        assert_eq!(h.poll(t0 + 500 * S), Step { ping: true, echo: true, dead: None });
        let (at, step) = next(&mut h, t0 + 1000 * S).unwrap();
        assert_eq!(at, t0 + 504 * S);
        assert!(step.dead.is_some());
    }
}
