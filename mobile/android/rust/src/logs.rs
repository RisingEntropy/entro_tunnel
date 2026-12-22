//! In-memory log ring buffer backing the app's Logs screen.

use std::collections::VecDeque;
use std::sync::{Mutex, Once};

const LOG_CAP: usize = 2000;

struct Ring {
    /// Sequence number of the NEXT line to be pushed (monotonic).
    next: u64,
    lines: VecDeque<String>,
}

static LOGS: Mutex<Ring> = Mutex::new(Ring { next: 0, lines: VecDeque::new() });
static INIT: Once = Once::new();

fn push(text: &str) {
    let mut ring = crate::lock(&LOGS);
    for line in text.lines().map(str::trim_end).filter(|l| !l.is_empty()) {
        if ring.lines.len() >= LOG_CAP {
            ring.lines.pop_front();
        }
        ring.lines.push_back(line.to_string());
        ring.next += 1;
    }
}

/// Lines with sequence number ≥ `since`, plus the cursor for the next call.
pub fn since(since: u64) -> (u64, Vec<String>) {
    let ring = crate::lock(&LOGS);
    let first = ring.next - ring.lines.len() as u64;
    // A cursor from the future (process restarted) means "start over".
    let from = if since > ring.next { first } else { since.max(first) };
    let skip = (from - first) as usize;
    (ring.next, ring.lines.iter().skip(skip).cloned().collect())
}

pub fn clear() {
    crate::lock(&LOGS).lines.clear();
}

struct Maker;
struct Writer(Vec<u8>);

impl<'a> tracing_subscriber::fmt::MakeWriter<'a> for Maker {
    type Writer = Writer;
    fn make_writer(&'a self) -> Writer {
        Writer(Vec::new())
    }
}
impl std::io::Write for Writer {
    fn write(&mut self, b: &[u8]) -> std::io::Result<usize> {
        self.0.extend_from_slice(b);
        Ok(b.len())
    }
    fn flush(&mut self) -> std::io::Result<()> {
        Ok(())
    }
}
impl Drop for Writer {
    fn drop(&mut self) {
        push(&String::from_utf8_lossy(&self.0));
    }
}

pub fn init() {
    INIT.call_once(|| {
        let _ = tracing_subscriber::fmt()
            .with_env_filter(tracing_subscriber::EnvFilter::new("info"))
            .with_ansi(false)
            .with_writer(Maker)
            .try_init();
    });
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn cursor_returns_only_new_lines_and_survives_overflow() {
        let (start, _) = since(0);
        push("a\nb\n\n");
        let (c1, l1) = since(start);
        assert!(l1.ends_with(&["a".to_string(), "b".to_string()]));
        assert!(since(c1).1.is_empty() || since(c1).0 > c1);
        for i in 0..LOG_CAP + 10 {
            push(&format!("x{i}"));
        }
        let (_, all) = since(0);
        assert_eq!(all.len(), LOG_CAP);
        // Bogus cursor → everything, no panic.
        assert_eq!(since(u64::MAX).1.len(), LOG_CAP);
    }
}
