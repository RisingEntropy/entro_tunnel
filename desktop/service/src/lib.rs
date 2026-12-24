//! The privileged background service behind TUN mode (macOS + Windows).
//!
//! Creating a virtual NIC and changing routes needs root / Administrator. Rather
//! than running the whole desktop app elevated (an authorization prompt on every
//! launch), TUN sessions run inside a small system service. The user authorizes
//! twice in the service's lifetime: when TUN mode is enabled (install) and when
//! it is disabled (uninstall). Launching, connecting and disconnecting never
//! prompt.
//!
//! ```text
//!   desktop app (user)  ──unix socket / named pipe──▶  service (root / SYSTEM)
//!   UI, profiles, system proxy                          Engine: TUN + routes + DNS
//! ```
//!
//! Security model:
//! * The service binary is **copied** to an admin-only directory. It never runs
//!   from the app bundle, which the user (or malware running as the user) can
//!   modify.
//! * Only the user(s) who authorized the install may talk to it, enforced by the
//!   kernel (peer uid on macOS, pipe ACL on Windows). The client in turn checks
//!   it is talking to the real service before sending any credentials.
//! * The request surface is "run this TUN session" / "stop". Config is validated
//!   and never reaches a shell. As with every VPN client of this design, any
//!   program running as an authorized user can start a tunnel.
//! * One connection = one session. If the app exits or crashes the connection
//!   drops and the service tears the session down, restoring routes and DNS.

pub mod client;
pub mod proto;
pub mod server;

#[cfg(target_os = "macos")]
#[path = "macos.rs"]
mod platform;
#[cfg(windows)]
#[path = "windows.rs"]
mod platform;
#[cfg(not(any(target_os = "macos", windows)))]
#[path = "unsupported.rs"]
mod platform;

use serde::Serialize;

/// Whether this OS uses the background service (else the app elevates itself).
pub const SUPPORTED: bool = cfg!(any(target_os = "macos", windows));

pub const ARG_RUN: &str = "--service-run";
pub const ARG_INSTALL: &str = "--service-install";
pub const ARG_UNINSTALL: &str = "--service-uninstall";
pub const ARG_ALLOW: &str = "--allow";

/// Exit code of an elevated install/uninstall that was authorized but failed.
/// Distinct from anything `sudo`/`osascript` return when authorization fails.
const EXIT_FAILED: i32 = 74;

/// What the UI needs to know about the service.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize)]
#[serde(rename_all = "snake_case")]
pub enum State {
    /// Not available on this OS.
    Unsupported,
    NotInstalled,
    /// Installed and answering, and it speaks our protocol.
    Running,
    /// Installed but not answering.
    Stopped,
    /// Installed by/for another user account.
    Denied,
    /// Installed by an incompatible app version; must be reinstalled.
    Outdated,
}

#[derive(Debug, Clone, Serialize)]
pub struct ServiceStatus {
    pub state: State,
    /// Version of the installed service, when it answered.
    pub version: Option<String>,
    /// Compatible, but not the same version as this app.
    pub update_available: bool,
    /// A TUN session is running, possibly another user's.
    pub busy: bool,
}

/// Current service status. Cheap and unprivileged; never prompts.
pub async fn status() -> ServiceStatus {
    let of = |state| ServiceStatus { state, version: None, update_available: false, busy: false };
    if !SUPPORTED {
        return of(State::Unsupported);
    }
    if !platform::is_installed() {
        return of(State::NotInstalled);
    }
    match client::probe().await {
        Ok(hello) => ServiceStatus {
            state: if hello.compatible() { State::Running } else { State::Outdated },
            busy: hello.busy,
            update_available: hello.version != env!("CARGO_PKG_VERSION"),
            version: Some(hello.version),
        },
        Err(e) if e.kind() == std::io::ErrorKind::PermissionDenied => of(State::Denied),
        Err(e) => {
            tracing::debug!("service probe: {e}");
            of(State::Stopped)
        }
    }
}

/// Install (or update / repair) the service. Shows ONE authorization prompt and
/// returns once the service is answering. Blocking: call off the async runtime.
pub fn install() -> Result<(), String> {
    let user = platform::current_user()?;
    platform::run_elevated(&[ARG_INSTALL, ARG_ALLOW, &user])
}

/// Stop and remove the service. Shows ONE authorization prompt. Blocking.
pub fn uninstall() -> Result<(), String> {
    platform::run_elevated(&[ARG_UNINSTALL])
}

/// Handle the service command-line verbs. Call first thing in `main`: returns
/// the exit code if this process was started as (or to manage) the service, or
/// `None` for a normal app launch.
pub fn dispatch() -> Option<i32> {
    let args: Vec<String> = std::env::args().skip(1).collect();
    let result = match args.first().map(String::as_str)? {
        ARG_RUN => platform::run_service(),
        ARG_INSTALL => match args.as_slice() {
            [_, flag, user] if flag == ARG_ALLOW => platform::install_elevated(user),
            _ => Err(format!("usage: {ARG_INSTALL} {ARG_ALLOW} <user>")),
        },
        ARG_UNINSTALL => platform::uninstall_elevated(),
        _ => return None,
    };
    Some(match result {
        Ok(()) => 0,
        Err(e) => {
            eprintln!("{e}");
            #[cfg(windows)]
            platform::save_error(&e);
            EXIT_FAILED
        }
    })
}

/// Users allowed to use the service, stored next to its (admin-only) binary:
/// uids on macOS, SIDs on Windows.
#[derive(Default, serde::Deserialize, Serialize)]
#[cfg_attr(not(any(target_os = "macos", windows)), allow(dead_code))]
struct AllowList {
    allowed: Vec<String>,
}

#[cfg_attr(not(any(target_os = "macos", windows)), allow(dead_code))]
impl AllowList {
    fn load(path: &std::path::Path) -> Self {
        std::fs::read(path)
            .ok()
            .and_then(|b| serde_json::from_slice(&b).ok())
            .unwrap_or_default()
    }

    /// Add `user`, keeping users added by earlier installs on a shared machine.
    fn add(&mut self, user: &str) {
        if !self.allowed.iter().any(|u| u == user) {
            self.allowed.push(user.to_string());
        }
    }
}
