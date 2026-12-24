//! macOS: a launchd daemon reached over a unix socket.

use crate::server::{self, LogHub, Service};
use crate::AllowList;
use std::io;
use std::os::unix::fs::{MetadataExt, OpenOptionsExt, PermissionsExt};
use std::os::unix::io::AsRawFd;
use std::path::Path;
use std::process::{Command, Stdio};
use std::time::Duration;
use tokio::net::{UnixListener, UnixStream};
use tokio::signal::unix::{signal, SignalKind};
use tokio_util::sync::CancellationToken;

const LABEL: &str = "app.entrotunnel.service";
const DIR: &str = "/Library/PrivilegedHelperTools";
/// Must not end in `.service`: macOS takes that for a bundle directory, and
/// Gatekeeper kills a plain executable with such a name on launch.
const BIN: &str = "/Library/PrivilegedHelperTools/entrotunnel-service";
const ALLOW: &str = "/Library/PrivilegedHelperTools/entrotunnel-service.json";
/// Names used by the first 1.4.0 test build, which ran into exactly that.
const OLD_FILES: [&str; 2] = [
    "/Library/PrivilegedHelperTools/app.entrotunnel.service",
    "/Library/PrivilegedHelperTools/app.entrotunnel.service.json",
];
const PLIST: &str = "/Library/LaunchDaemons/app.entrotunnel.service.plist";
const SOCKET: &str = "/var/run/app.entrotunnel.service.sock";
const LOG: &str = "/var/log/app.entrotunnel.service.log";
/// launchd appends to the log forever; start over past this size.
const LOG_MAX: u64 = 2 * 1024 * 1024;

pub fn is_installed() -> bool {
    Path::new(PLIST).exists()
}

pub fn current_user() -> Result<String, String> {
    // SAFETY: getuid cannot fail.
    match unsafe { libc::getuid() } {
        0 => Err("quit EntroTunnel and open it normally (not as root) to enable TUN mode".into()),
        uid => Ok(uid.to_string()),
    }
}

/// Connect to the service, making sure it really is the root daemon: the session
/// config carries credentials.
pub async fn connect() -> io::Result<UnixStream> {
    let stream = UnixStream::connect(SOCKET).await?;
    // Not `peer_cred`: that also asks for the pid, which fails if the service has
    // already hung up on us (as it does on users it does not serve).
    let (mut uid, mut gid) = (0, 0);
    // SAFETY: a valid fd and two valid out-pointers.
    if unsafe { libc::getpeereid(stream.as_raw_fd(), &mut uid, &mut gid) } != 0 {
        return Err(io::Error::last_os_error());
    }
    if uid != 0 {
        return Err(io::Error::other("the TUN service socket is not owned by root"));
    }
    Ok(stream)
}

// ---- the daemon --------------------------------------------------------------

pub fn run_service() -> Result<(), String> {
    if unsafe { libc::geteuid() } != 0 {
        return Err("the service must be started by launchd".into());
    }
    // Names the user's servers and routing rules: not for other accounts.
    let _ = std::fs::set_permissions(LOG, std::fs::Permissions::from_mode(0o600));
    let logs = LogHub::install();
    let uids: Vec<u32> = AllowList::load(Path::new(ALLOW))
        .allowed
        .iter()
        .filter_map(|u| u.parse().ok())
        .collect();
    tokio::runtime::Runtime::new()
        .map_err(|e| e.to_string())?
        .block_on(async {
            let shutdown = CancellationToken::new();
            // launchd sends SIGTERM on uninstall, update and system shutdown.
            let mut term = signal(SignalKind::terminate()).map_err(|e| e.to_string())?;
            let mut int = signal(SignalKind::interrupt()).map_err(|e| e.to_string())?;
            tokio::spawn(async {
                loop {
                    trim_log();
                    tokio::time::sleep(Duration::from_secs(600)).await;
                }
            });
            let on_signal = shutdown.clone();
            tokio::spawn(async move {
                tokio::select! { _ = term.recv() => {}, _ = int.recv() => {} }
                on_signal.cancel();
            });
            let result = listen(Path::new(SOCKET), uids, Service::new(logs, shutdown)).await;
            let _ = std::fs::remove_file(SOCKET);
            result.map_err(|e| format!("listen on {SOCKET}: {e}"))
        })
}

fn trim_log() {
    if std::fs::metadata(LOG).is_ok_and(|m| m.len() > LOG_MAX) {
        let _ = std::fs::OpenOptions::new().write(true).open(LOG).and_then(|f| f.set_len(0));
    }
}

async fn listen(path: &Path, uids: Vec<u32>, service: Service) -> io::Result<()> {
    let _ = std::fs::remove_file(path);
    let listener = UnixListener::bind(path)?;
    // Anyone may connect; the kernel-reported uid decides who is served.
    std::fs::set_permissions(path, std::fs::Permissions::from_mode(0o666))?;
    tracing::info!("service {} ready", env!("CARGO_PKG_VERSION"));
    server::run(service, async || loop {
        let (stream, _) = listener.accept().await?;
        match stream.peer_cred() {
            Ok(c) if c.uid() == 0 || uids.contains(&c.uid()) => return Ok(stream),
            Ok(c) => tracing::debug!("refused a connection from uid {}", c.uid()),
            Err(e) => tracing::debug!("refused a connection: {e}"),
        }
    })
    .await;
    Ok(())
}

// ---- install / uninstall (running as root) ------------------------------------

pub fn install_elevated(user: &str) -> Result<(), String> {
    require_root()?;
    let uid: u32 = user.parse().map_err(|_| format!("bad uid {user:?}"))?;
    let err = |what: &str| { let what = what.to_string(); move |e: io::Error| format!("{what}: {e}") };

    // The directory must be one only root can write to, or the daemon's binary
    // could be swapped out from under it.
    if std::fs::symlink_metadata(DIR).is_err() {
        std::fs::create_dir(DIR).map_err(err(DIR))?;
        std::fs::set_permissions(DIR, std::fs::Permissions::from_mode(0o755)).map_err(err(DIR))?;
    }
    let dir = std::fs::symlink_metadata(DIR).map_err(err(DIR))?;
    if !dir.is_dir() || dir.uid() != 0 || dir.mode() & 0o022 != 0 {
        return Err(format!("{DIR} is writable by other users; refusing to install there"));
    }

    // Copy by content rather than fs::copy, which would carry over the download
    // quarantine flag and make Gatekeeper refuse to launch the daemon.
    let exe = std::env::current_exe().map_err(err("locate the app"))?;
    let binary = std::fs::read(&exe).map_err(err("read the app"))?;
    let mut allow = AllowList::load(Path::new(ALLOW));
    allow.add(&uid.to_string());
    let allow = serde_json::to_vec(&allow).map_err(|e| e.to_string())?;

    stop_daemon()?;
    write_root_file(BIN, &binary, 0o755).map_err(err(BIN))?;
    write_root_file(ALLOW, &allow, 0o644).map_err(err(ALLOW))?;
    write_root_file(PLIST, plist().as_bytes(), 0o644).map_err(err(PLIST))?;

    for f in OLD_FILES {
        let _ = std::fs::remove_file(f);
    }

    let service = format!("system/{LABEL}");
    let _ = launchctl(&["enable", &service]);
    launchctl(&["bootstrap", "system", PLIST])?;
    for _ in 0..50 {
        if std::os::unix::net::UnixStream::connect(SOCKET).is_ok() {
            return Ok(());
        }
        std::thread::sleep(Duration::from_millis(200));
    }
    Err(format!("the service was installed but did not start; see {LOG}"))
}

pub fn uninstall_elevated() -> Result<(), String> {
    require_root()?;
    stop_daemon()?;
    // The plist goes last: it is what "installed" means, so a failure part-way
    // still leaves the uninstall button available.
    for f in OLD_FILES.into_iter().chain([SOCKET, BIN, ALLOW, LOG, PLIST]) {
        match std::fs::remove_file(f) {
            Err(e) if e.kind() != io::ErrorKind::NotFound => return Err(format!("remove {f}: {e}")),
            _ => {}
        }
    }
    Ok(())
}

fn require_root() -> Result<(), String> {
    // SAFETY: geteuid cannot fail.
    if unsafe { libc::geteuid() } == 0 { Ok(()) } else { Err("must run as root".into()) }
}

fn plist() -> String {
    format!(
        r#"<?xml version="1.0" encoding="UTF-8"?>
<!DOCTYPE plist PUBLIC "-//Apple//DTD PLIST 1.0//EN" "http://www.apple.com/DTDs/PropertyList-1.0.dtd">
<plist version="1.0">
<dict>
    <key>Label</key><string>{LABEL}</string>
    <key>ProgramArguments</key>
    <array><string>{BIN}</string><string>{run}</string></array>
    <key>RunAtLoad</key><true/>
    <key>KeepAlive</key><true/>
    <key>ProcessType</key><string>Interactive</string>
    <key>ExitTimeOut</key><integer>45</integer>
    <key>SoftResourceLimits</key>
    <dict><key>NumberOfFiles</key><integer>8192</integer></dict>
    <key>StandardErrorPath</key><string>{LOG}</string>
    <key>AssociatedBundleIdentifiers</key><string>app.entrotunnel.client</string>
</dict>
</plist>
"#,
        run = crate::ARG_RUN
    )
}

/// Write via a fresh temp file + rename, so a running binary keeps its old inode
/// and no reader ever sees a partial file.
fn write_root_file(path: &str, data: &[u8], mode: u32) -> io::Result<()> {
    use std::io::Write;
    let tmp = format!("{path}.new");
    let _ = std::fs::remove_file(&tmp);
    let mut f = std::fs::OpenOptions::new().write(true).create_new(true).mode(mode).open(&tmp)?;
    f.write_all(data)?;
    f.set_permissions(std::fs::Permissions::from_mode(mode))?; // regardless of umask
    std::os::unix::fs::fchown(&f, Some(0), Some(0))?;
    f.sync_all()?;
    std::fs::rename(&tmp, path)
}

fn launchctl(args: &[&str]) -> Result<(), String> {
    let out = Command::new("/bin/launchctl").args(args).output().map_err(|e| format!("launchctl: {e}"))?;
    if out.status.success() {
        return Ok(());
    }
    Err(format!("launchctl {}: {}", args[0], String::from_utf8_lossy(&out.stderr).trim()))
}

/// Unload the daemon and wait until it is gone (it restores routes and DNS on
/// the way out). Fine if it was not loaded.
fn stop_daemon() -> Result<(), String> {
    let service = format!("system/{LABEL}");
    let _ = launchctl(&["bootout", &service]);
    for _ in 0..250 {
        if launchctl(&["print", &service]).is_err() {
            return Ok(());
        }
        std::thread::sleep(Duration::from_millis(200));
    }
    Err("the running service did not stop".into())
}

// ---- elevation -----------------------------------------------------------------

/// Run this executable with `args` as root, behind one authorization prompt.
pub fn run_elevated(args: &[&str]) -> Result<(), String> {
    let exe = std::env::current_exe().map_err(|e| e.to_string())?;
    let exe = exe.to_str().ok_or("the app's path is not valid UTF-8")?;
    let command = std::iter::once(exe).chain(args.iter().copied()).map(sh_quote).collect::<Vec<_>>().join(" ");

    // With Touch ID enabled for sudo, try it first: a fingerprint instead of a
    // password. It needs a context sudo can prompt in, which an app opened from
    // Finder often lacks; `-S` with an empty stdin then makes it fail at once
    // (rather than wait on a terminal), and we fall back to the password dialog.
    if touchid_sudo_enabled() {
        let out = Command::new("/usr/bin/sudo").arg("-S").arg(exe).args(args).stdin(Stdio::null()).output();
        if let Ok(out) = out {
            match out.status.code() {
                Some(0) => return Ok(()),
                // Authorized, but the operation itself failed: don't ask again.
                Some(crate::EXIT_FAILED) => return Err(last_line(&out.stderr)),
                _ => {}
            }
        }
    }

    let script = format!(
        "do shell script \"{}\" with prompt \"EntroTunnel needs to change its TUN service.\" with administrator privileges",
        command.replace('\\', "\\\\").replace('"', "\\\"")
    );
    let out = Command::new("/usr/bin/osascript").arg("-e").arg(script).output().map_err(|e| e.to_string())?;
    if out.status.success() {
        return Ok(());
    }
    let msg = last_line(&out.stderr);
    if msg.contains("(-128)") {
        return Err("authorization was cancelled".into());
    }
    Err(msg)
}

fn sh_quote(s: &str) -> String {
    format!("'{}'", s.replace('\'', "'\\''"))
}

fn last_line(stderr: &[u8]) -> String {
    let text = String::from_utf8_lossy(stderr);
    text.lines().rev().find(|l| !l.trim().is_empty()).unwrap_or("the operation failed").trim().to_string()
}

fn touchid_sudo_enabled() -> bool {
    ["/etc/pam.d/sudo_local", "/etc/pam.d/sudo"]
        .iter()
        .filter_map(|p| std::fs::read_to_string(p).ok())
        .any(|s| {
            s.lines().map(str::trim_start).any(|l| !l.starts_with('#') && l.contains("pam_tid.so"))
        })
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::client;
    use crate::proto::Channel;

    #[test]
    fn plist_is_valid() {
        let f = std::env::temp_dir().join(format!("et-{}.plist", std::process::id()));
        std::fs::write(&f, plist()).unwrap();
        let ok = Command::new("/usr/bin/plutil").arg("-lint").arg(&f).status().unwrap().success();
        std::fs::remove_file(&f).unwrap();
        assert!(ok);
    }

    /// launchd must be able to run the binary under the name we install it as.
    #[test]
    fn binary_name_is_not_a_bundle_extension() {
        assert_eq!(Path::new(BIN).extension(), None);
    }

    #[test]
    fn quoting() {
        assert_eq!(sh_quote("/A b/it's"), r"'/A b/it'\''s'");
    }

    /// The real listener on a real socket, with and without permission.
    #[tokio::test]
    async fn only_listed_users_are_served() {
        let me = unsafe { libc::getuid() };
        for (uids, served) in [(vec![me], true), (vec![me + 1], false)] {
            let path = std::env::temp_dir().join(format!("et-{}-{served}.sock", std::process::id()));
            let shutdown = CancellationToken::new();
            let service = Service::new(LogHub::install(), shutdown.clone());
            let client = async {
                let stream = loop {
                    match UnixStream::connect(&path).await {
                        Ok(s) => break s,
                        Err(_) => tokio::time::sleep(Duration::from_millis(20)).await,
                    }
                };
                let hello = client::hello(&mut Channel::new(stream)).await;
                shutdown.cancel();
                hello
            };
            let (listened, hello) = tokio::join!(listen(&path, uids, service), client);
            listened.unwrap();
            if served {
                assert!(hello.unwrap().compatible());
            } else {
                assert_eq!(hello.unwrap_err().kind(), io::ErrorKind::PermissionDenied);
            }
            let _ = std::fs::remove_file(&path);
        }
    }
}
