//! A clock that keeps running while the phone is asleep.
//!
//! Tokio's timers and `Instant` stop during system suspend, so after a wake-up
//! they know nothing of the hours that passed.

use std::time::Duration;

#[cfg(any(target_os = "android", target_os = "linux"))]
const CLOCK: libc::clockid_t = libc::CLOCK_BOOTTIME;
/// Counts sleep on Apple systems (only used by tests on the dev machine).
#[cfg(not(any(target_os = "android", target_os = "linux")))]
const CLOCK: libc::clockid_t = libc::CLOCK_MONOTONIC;

/// Time since boot, including sleep.
pub fn uptime() -> Duration {
    // SAFETY: `clock_gettime` only writes to the timespec we pass.
    let ts = unsafe {
        let mut ts: libc::timespec = std::mem::zeroed();
        libc::clock_gettime(CLOCK, &mut ts);
        ts
    };
    Duration::new(ts.tv_sec as u64, ts.tv_nsec as u32)
}

/// Like `tokio::time::sleep`, but time spent asleep counts (to within `STEP`).
pub async fn sleep(d: Duration) {
    const STEP: Duration = Duration::from_secs(1);
    let end = uptime() + d;
    while let Some(left) = end.checked_sub(uptime()).filter(|l| !l.is_zero()) {
        tokio::time::sleep(left.min(STEP)).await;
    }
}

/// Notices that the phone has been asleep.
pub struct SleepDetector {
    awake: tokio::time::Instant,
    total: Duration,
}

impl SleepDetector {
    pub fn new() -> Self {
        SleepDetector { awake: tokio::time::Instant::now(), total: uptime() }
    }

    /// Whether at least `min` was spent asleep since the last call (or `new`).
    pub fn slept(&mut self, min: Duration) -> bool {
        let now = SleepDetector::new();
        let asleep = (now.total - self.total).saturating_sub(now.awake - self.awake);
        *self = now;
        asleep >= min
    }
}

impl Default for SleepDetector {
    fn default() -> Self {
        Self::new()
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn sleep_is_the_difference_between_the_clocks() {
        let mut d = SleepDetector::new();
        assert!(!d.slept(Duration::from_secs(1)));
        d.total -= Duration::from_secs(60); // as if the phone had slept a minute
        assert!(d.slept(Duration::from_secs(50)));
        assert!(!d.slept(Duration::from_secs(1)));
    }
}
