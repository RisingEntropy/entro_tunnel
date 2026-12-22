//! Every delay and timeout of the core in one place, so tests can shorten them.
//! Reachable from Rust only; it is not part of the C ABI.

use entrotunnel_core::KEEPALIVE_SECS;
use std::time::Duration;

const fn ms(n: u64) -> Duration {
    Duration::from_millis(n)
}

#[derive(Clone, Debug)]
pub struct Timing {
    /// Interval between keepalive pings.
    pub keepalive: Duration,
    /// The link is dead if nothing at all arrives this long after a ping.
    pub pong_timeout: Duration,
    /// The socket is wedged if a single frame takes longer than this to send.
    pub send_timeout: Duration,
    /// Unanswered uplink traffic for this long triggers a gateway echo.
    pub probe_after: Duration,
    /// The data path is dead if no packet arrives this long after an echo.
    pub echo_timeout: Duration,
    /// Without a gateway that answers echoes: one-way traffic for this long means dead.
    pub one_way_silence: Duration,
    /// Uplink packets further apart than this are not one continuous flow.
    pub flow_gap: Duration,
    /// How long the link has to prove itself after the device woke up.
    pub wake_timeout: Duration,
    /// A liveness timer firing this late means the process was suspended.
    pub suspended: Duration,
    /// Name resolution before the first connection.
    pub resolve_timeout: Duration,
    /// Name resolution when a cached server address is available as a fallback.
    pub re_resolve_timeout: Duration,
    /// Resolution of all split-tunnel domains together.
    pub rules_timeout: Duration,
    /// Delays between further attempts for domains that did not resolve; the last
    /// one repeats.
    pub rules_retry: Vec<Duration>,
    /// Dial + handshake to one address, when it is the last candidate.
    pub dial_timeout: Duration,
    /// Same, while other addresses are left to try.
    pub dial_timeout_more: Duration,
    /// Added to both for every further hop of a chain.
    pub dial_timeout_hop: Duration,
    /// Delays before consecutive dials; the last one repeats.
    pub backoff: Vec<Duration>,
    /// A connection that lasted this long resets the backoff.
    pub healthy_after: Duration,
    /// Uplink packets queued longer than this before a new link came up are dropped.
    pub uplink_max_age: Duration,
    /// Minimum interval between peer list requests.
    pub peer_refresh: Duration,
    /// Longest wait for a graceful close.
    pub close_timeout: Duration,
}

impl Default for Timing {
    fn default() -> Self {
        Timing {
            keepalive: Duration::from_secs(KEEPALIVE_SECS),
            pong_timeout: ms(8_000),
            send_timeout: ms(8_000),
            probe_after: ms(3_000),
            echo_timeout: ms(4_000),
            one_way_silence: ms(20_000),
            flow_gap: ms(5_000),
            wake_timeout: ms(4_000),
            suspended: ms(2_000),
            resolve_timeout: ms(10_000),
            re_resolve_timeout: ms(3_000),
            rules_timeout: ms(5_000),
            rules_retry: [5_000, 30_000, 120_000, 600_000].map(ms).to_vec(),
            dial_timeout: ms(10_000),
            dial_timeout_more: ms(5_000),
            dial_timeout_hop: ms(5_000),
            backoff: [0, 500, 1_000, 2_000, 4_000, 8_000, 15_000].map(ms).to_vec(),
            healthy_after: ms(30_000),
            uplink_max_age: ms(3_000),
            peer_refresh: ms(5_000),
            close_timeout: ms(300),
        }
    }
}
