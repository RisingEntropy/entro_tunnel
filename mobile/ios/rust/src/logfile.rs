//! The log file shared by the core (through `tracing`) and the host (`et_log`).

use std::fmt::Write as _;
use std::fs::{File, OpenOptions};
use std::io::Write as _;
use std::path::{Path, PathBuf};
use std::sync::{Mutex, OnceLock, PoisonError};
use std::time::{SystemTime, UNIX_EPOCH};
use tracing::field::{Field, Visit};
use tracing::level_filters::LevelFilter;
use tracing::{Event, Level, Metadata, Subscriber};
use tracing_subscriber::layer::{Context, Layer, SubscriberExt};

const DEFAULT_MAX_BYTES: u64 = 256 * 1024;
/// Longest message kept; anything beyond is noise.
const MAX_MESSAGE: usize = 4 * 1024;
const LINK_SCHEME: &str = "entro://";

static LOG: OnceLock<Mutex<LogFile>> = OnceLock::new();

/// Start logging to `path`. Only the first call has an effect.
pub fn init(path: &Path, max_bytes: u64) {
    let mut first = false;
    LOG.get_or_init(|| {
        first = true;
        Mutex::new(LogFile::new(path, max_bytes))
    });
    if first {
        // Fails only if the host process installed a subscriber of its own.
        let _ = tracing::subscriber::set_global_default(tracing_subscriber::registry().with(FileLayer));
    }
}

/// Append one line. Does nothing before [`init`].
pub fn write(level: Level, message: &str) {
    if let Some(log) = LOG.get() {
        log.lock().unwrap_or_else(PoisonError::into_inner).write(SystemTime::now(), level, message);
    }
}

struct LogFile {
    path: PathBuf,
    max_bytes: u64,
    /// `None` until the first line, and after an error: the next line retries.
    open: Option<(File, u64)>,
    /// A line may have been written only in part.
    torn: bool,
}

impl LogFile {
    fn new(path: &Path, max_bytes: u64) -> Self {
        let max_bytes = if max_bytes == 0 { DEFAULT_MAX_BYTES } else { max_bytes };
        LogFile { path: path.into(), max_bytes, open: None, torn: false }
    }

    /// Losing a line is acceptable, failing because of one is not.
    fn write(&mut self, time: SystemTime, level: Level, message: &str) {
        let line = format_line(time, level, message);
        if self.try_write(&line).is_err() {
            self.torn = self.open.take().is_some();
        }
    }

    fn try_write(&mut self, line: &str) -> std::io::Result<()> {
        if self.open.as_ref().is_some_and(|(_, size)| *size > 0 && size + line.len() as u64 > self.max_bytes) {
            self.rotate()?;
        }
        if self.open.is_none() {
            let file = OpenOptions::new().create(true).append(true).open(&self.path)?;
            let size = file.metadata()?.len();
            self.open = Some((file, size));
        }
        let Some((file, size)) = &mut self.open else { return Ok(()) };
        if self.torn {
            file.write_all(b"\n")?;
            self.torn = false;
            *size += 1;
        }
        file.write_all(line.as_bytes())?;
        *size += line.len() as u64;
        Ok(())
    }

    fn rotate(&mut self) -> std::io::Result<()> {
        self.open = None;
        let mut old = self.path.clone().into_os_string();
        old.push(".1");
        if std::fs::rename(&self.path, old).is_err() {
            // The size limit matters more than the old lines.
            File::create(&self.path)?;
        }
        Ok(())
    }
}

fn format_line(time: SystemTime, level: Level, message: &str) -> String {
    let mut line = String::with_capacity(message.len() + 40);
    let _ = write!(line, "{} {level:<5} ", timestamp(time));
    let mut left = MAX_MESSAGE;
    let mut rest = message.trim_end();
    while let Some(at) = rest.find(LINK_SCHEME) {
        // Links carry credentials.
        push_clean(&mut line, &rest[..at], &mut left);
        push_clean(&mut line, "entro://[redacted]", &mut left);
        let tail = &rest[at..];
        rest = &tail[tail.find(|c: char| c.is_whitespace() || c == '"').unwrap_or(tail.len())..];
    }
    push_clean(&mut line, rest, &mut left);
    line.push('\n');
    line
}

/// Append at most `left` characters, keeping everything on one line.
fn push_clean(line: &mut String, text: &str, left: &mut usize) {
    for c in text.chars().take(*left) {
        line.push(if c.is_control() { ' ' } else { c });
        *left -= 1;
    }
}

/// UTC, ISO 8601 with milliseconds.
fn timestamp(time: SystemTime) -> String {
    let since = time.duration_since(UNIX_EPOCH).unwrap_or_default();
    let seconds = since.as_secs() as libc::time_t;
    // SAFETY: `tm` is plain data; gmtime_r only writes to the struct it is given.
    let tm = unsafe {
        let mut tm: libc::tm = std::mem::zeroed();
        libc::gmtime_r(&seconds, &mut tm);
        tm
    };
    format!(
        "{:04}-{:02}-{:02}T{:02}:{:02}:{:02}.{:03}Z",
        tm.tm_year + 1900,
        tm.tm_mon + 1,
        tm.tm_mday,
        tm.tm_hour,
        tm.tm_min,
        tm.tm_sec,
        since.subsec_millis()
    )
}

struct FileLayer;

fn wanted(meta: &Metadata<'_>) -> bool {
    let limit = if meta.target().starts_with("entrotunnel") { Level::INFO } else { Level::WARN };
    *meta.level() <= limit
}

impl<S: Subscriber> Layer<S> for FileLayer {
    fn enabled(&self, meta: &Metadata<'_>, _: Context<'_, S>) -> bool {
        wanted(meta)
    }

    fn max_level_hint(&self) -> Option<LevelFilter> {
        Some(LevelFilter::INFO)
    }

    fn on_event(&self, event: &Event<'_>, _: Context<'_, S>) {
        let mut text = Text::default();
        event.record(&mut text);
        write(*event.metadata().level(), &format!("{}{}", text.message, text.fields));
    }
}

#[derive(Default)]
struct Text {
    message: String,
    fields: String,
}

impl Visit for Text {
    fn record_debug(&mut self, field: &Field, value: &dyn std::fmt::Debug) {
        let _ = match field.name() {
            "message" => write!(self.message, "{value:?}"),
            name => write!(self.fields, " {name}={value:?}"),
        };
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::time::Duration;

    fn temp(name: &str) -> PathBuf {
        let dir = std::env::temp_dir().join(format!("et-log-{}-{name}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir_all(&dir).unwrap();
        dir.join("core.log")
    }

    #[test]
    fn lines_have_time_level_and_message() {
        let time = UNIX_EPOCH + Duration::from_millis(1_709_210_096_007);
        assert_eq!(format_line(time, Level::WARN, "two\nlines\n"), "2024-02-29T12:34:56.007Z WARN  two lines\n");
    }

    #[test]
    fn links_are_redacted_and_length_is_bounded() {
        let line = format_line(UNIX_EPOCH, Level::INFO, "a entro://c2VjcmV0 b \"entro://c2VjcmV0\" entro://c2VjcmV0");
        assert!(line.ends_with("a entro://[redacted] b \"entro://[redacted]\" entro://[redacted]\n"), "{line}");
        assert!(format_line(UNIX_EPOCH, Level::INFO, &"é".repeat(100_000)).len() < 2 * MAX_MESSAGE + 64);
    }

    #[test]
    fn rotates_once_the_limit_is_passed() {
        let path = temp("rotate");
        let mut log = LogFile::new(&path, 500);
        for i in 0..50 {
            log.write(SystemTime::now(), Level::INFO, &format!("line {i}"));
        }
        let new = std::fs::read_to_string(&path).unwrap();
        let old = std::fs::read_to_string(path.with_extension("log.1")).unwrap();
        assert!(new.len() <= 500 && old.len() <= 500);
        assert!(new.ends_with("line 49\n"));
        let last_old: u32 = old.trim_end().rsplit(' ').next().unwrap().parse().unwrap();
        assert!(new.lines().next().unwrap().ends_with(&format!("line {}", last_old + 1)), "nothing lost in between");
        // The size of an existing file counts.
        let mut again = LogFile::new(&path, 500);
        for _ in 0..12 {
            again.write(SystemTime::now(), Level::INFO, "after a restart");
        }
        assert!(std::fs::metadata(&path).unwrap().len() <= 500);
    }

    #[test]
    fn errors_are_survived() {
        let path = temp("errors");
        std::fs::create_dir(&path).unwrap(); // opening a directory for writing fails
        let mut log = LogFile::new(&path, 500);
        log.write(SystemTime::now(), Level::INFO, "lost");
        std::fs::remove_dir(&path).unwrap();
        log.write(SystemTime::now(), Level::INFO, "kept");
        // A read-only descriptor stands for a disk that fails in the middle of a line.
        log.open = Some((File::open(&path).unwrap(), 10));
        log.write(SystemTime::now(), Level::INFO, "fails");
        log.write(SystemTime::now(), Level::INFO, "kept too");
        let text = std::fs::read_to_string(&path).unwrap();
        assert!(!text.contains("lost") && !text.contains("fails"));
        assert_eq!(text.lines().filter(|l| l.contains("kept")).count(), 2, "{text}");
    }
}
