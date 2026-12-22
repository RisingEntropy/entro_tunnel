//! C ABI of the iOS core. `include/entrotunnel.h` is the contract; this file only
//! converts between C and Rust and keeps panics from crossing the border.

mod dial;
mod engine;
mod health;
mod logfile;
mod netcfg;
mod packet;
mod resolve;
#[doc(hidden)]
pub mod timing;
mod tunnel;

use dial::{Dialer, Plan};
use entrotunnel_client::config::{profiles_from_toml, ConnectionSettings, Profile, ProfileBundle, ServerEntry};
use entrotunnel_core::config::{generate_psk, parse_psk};
use serde::de::DeserializeOwned;
use serde_json::{json, Value};
use std::ffi::{c_char, c_void, CStr, CString};
use std::future::Future;
use std::panic::{catch_unwind, AssertUnwindSafe};
use std::time::{Duration, Instant};
use timing::Timing;
use tunnel::Callbacks;
pub use tunnel::{EtTunnel, EventFn, PacketsFn};

// ---- conversion ------------------------------------------------------------

/// Run `body`, turning a panic into `None`.
fn guard<T>(body: impl FnOnce() -> T) -> Option<T> {
    catch_unwind(AssertUnwindSafe(body))
        .map_err(|panic| {
            let text = panic
                .downcast_ref::<&str>()
                .copied()
                .or_else(|| panic.downcast_ref::<String>().map(String::as_str))
                .unwrap_or("unknown");
            logfile::write(tracing::Level::ERROR, &format!("internal error: {text}"));
        })
        .ok()
}

fn into_c(text: String) -> *mut c_char {
    CString::new(text.replace('\0', " ")).unwrap_or_default().into_raw()
}

/// Run `body` and return its JSON object, or `{"error": ...}`.
fn reply(body: impl FnOnce() -> Result<Value, String>) -> *mut c_char {
    let value = guard(body).unwrap_or_else(|| Err("internal error".into())).unwrap_or_else(|e| json!({ "error": e }));
    into_c(value.to_string())
}

/// # Safety
/// `text` is NULL or a NUL-terminated string that outlives `'a`.
unsafe fn text<'a>(text: *const c_char) -> Result<&'a str, String> {
    if text.is_null() {
        return Err("missing argument".into());
    }
    unsafe { CStr::from_ptr(text) }.to_str().map_err(|_| "the text is not valid UTF-8".into())
}

fn parse<T: DeserializeOwned>(what: &str, json: &str) -> Result<T, String> {
    serde_json::from_str(json).map_err(|e| format!("invalid {what}: {e}"))
}

fn to_value(value: impl serde::Serialize) -> Result<Value, String> {
    serde_json::to_value(value).map_err(|e| e.to_string())
}

/// The error without the source excerpt that the TOML parser adds: it spans
/// several lines and can show a secret.
fn toml_error(e: &entrotunnel_core::Error) -> String {
    let text = dial::describe(e);
    let lines: Vec<_> = text.lines().filter(|l| !l.trim_start_matches([' ', '0', '1', '2', '3', '4', '5', '6', '7', '8', '9']).starts_with('|')).collect();
    lines.join(": ")
}

/// Drive a short-lived task on the calling thread.
fn block_on<T>(task: impl Future<Output = Result<T, String>>) -> Result<T, String> {
    let runtime = tokio::runtime::Builder::new_current_thread()
        .enable_all()
        .max_blocking_threads(2)
        .build()
        .map_err(|e| format!("cannot start the runtime: {e}"))?;
    let result = runtime.block_on(task);
    // Do not wait for a name lookup that hangs.
    runtime.shutdown_background();
    result
}

/// # Safety
/// `s` is NULL or came from this library and was not released yet.
#[no_mangle]
pub unsafe extern "C" fn et_string_free(s: *mut c_char) {
    if !s.is_null() {
        drop(unsafe { CString::from_raw(s) });
    }
}

// ---- logging ---------------------------------------------------------------

/// # Safety
/// `path` is NULL or a NUL-terminated string.
#[no_mangle]
pub unsafe extern "C" fn et_log_init(path: *const c_char, max_bytes: u64) {
    guard(|| {
        if let Ok(path) = unsafe { text(path) } {
            logfile::init(path.as_ref(), max_bytes);
        }
    });
}

/// # Safety
/// `message` is NULL or a NUL-terminated string.
#[no_mangle]
pub unsafe extern "C" fn et_log(level: i32, message: *const c_char) {
    guard(|| {
        if message.is_null() {
            return;
        }
        let level = match level {
            i32::MIN..=0 => tracing::Level::ERROR,
            1 => tracing::Level::WARN,
            2 => tracing::Level::INFO,
            _ => tracing::Level::DEBUG,
        };
        logfile::write(level, &unsafe { CStr::from_ptr(message) }.to_string_lossy());
    });
}

// ---- profile helpers -------------------------------------------------------

/// # Safety
/// `link` is NULL or a NUL-terminated string.
#[no_mangle]
pub unsafe extern "C" fn et_profile_from_link(link: *const c_char) -> *mut c_char {
    reply(|| to_value(Profile::decode_link(unsafe { text(link) }?).map_err(|e| dial::describe(&e))?))
}

/// # Safety
/// `profile_json` is NULL or a NUL-terminated string.
#[no_mangle]
pub unsafe extern "C" fn et_profile_to_link(profile_json: *const c_char) -> *mut c_char {
    reply(|| Ok(json!({ "link": parse::<Profile>("profile", unsafe { text(profile_json) }?)?.encode_link() })))
}

/// # Safety
/// `toml` is NULL or a NUL-terminated string.
#[no_mangle]
pub unsafe extern "C" fn et_profiles_from_toml(toml: *const c_char) -> *mut c_char {
    reply(|| {
        let profiles = profiles_from_toml(unsafe { text(toml) }?).map_err(|e| toml_error(&e))?;
        to_value(ProfileBundle { profiles })
    })
}

/// # Safety
/// `profiles_json` is NULL or a NUL-terminated string.
#[no_mangle]
pub unsafe extern "C" fn et_profiles_to_toml(profiles_json: *const c_char) -> *mut c_char {
    reply(|| {
        let bundle: ProfileBundle = parse("profiles", unsafe { text(profiles_json) }?)?;
        Ok(json!({ "toml": bundle.to_toml().map_err(|e| dial::describe(&e))? }))
    })
}

#[no_mangle]
pub extern "C" fn et_generate_psk() -> *mut c_char {
    reply(|| Ok(json!({ "psk": generate_psk() })))
}

/// # Safety
/// `psk` is NULL or a NUL-terminated string.
#[no_mangle]
pub unsafe extern "C" fn et_validate_psk(psk: *const c_char) -> bool {
    guard(|| unsafe { text(psk) }.is_ok_and(|psk| parse_psk(psk).is_ok())).unwrap_or(false)
}

// ---- diagnostics -----------------------------------------------------------

/// # Safety
/// `server_json` is NULL or a NUL-terminated string.
#[no_mangle]
pub unsafe extern "C" fn et_ping(server_json: *const c_char, timeout_ms: u32) -> *mut c_char {
    reply(|| {
        let server: ServerEntry = parse("server", unsafe { text(server_json) }?)?;
        let rtt = block_on(dial::ping(server, Duration::from_millis(timeout_ms.into())))?;
        Ok(json!({ "ms": rtt.as_millis() as u64 }))
    })
}

/// # Safety
/// The arguments are NULL or NUL-terminated strings.
#[no_mangle]
pub unsafe extern "C" fn et_probe(
    profile_json: *const c_char,
    settings_json: *const c_char,
    timeout_ms: u32,
) -> *mut c_char {
    reply(|| {
        let profile: Profile = parse("profile", unsafe { text(profile_json) }?)?;
        let settings: ConnectionSettings = parse("settings", unsafe { text(settings_json) }?)?;
        let plan = Plan::probe(&profile, &settings)?;
        let hops = plan.hops.len();
        let timing = Timing::default();
        let close_timeout = timing.close_timeout;
        block_on(async move {
            let start = Instant::now();
            let link = tokio::time::timeout(Duration::from_millis(timeout_ms.into()), Dialer::new(plan, timing).dial(None))
                .await
                .map_err(|_| "timed out".to_string())?
                .map_err(|e| dial::describe(&e))?;
            let ms = start.elapsed().as_millis() as u64;
            let welcome = link.welcome.clone();
            link.close(close_timeout).await;
            Ok(json!({
                "ms": ms,
                "assigned_ip": welcome.assigned_ip,
                "assigned_ip6": welcome.assigned_ip6,
                "hops": hops,
            }))
        })
    })
}

// ---- packet tunnel ---------------------------------------------------------

/// `et_tunnel_new` with explicit timing, for tests.
///
/// # Safety
/// As for [`et_tunnel_new`].
#[doc(hidden)]
pub unsafe fn tunnel_new(
    profile_json: *const c_char,
    settings_json: *const c_char,
    ctx: *mut c_void,
    on_packets: Option<PacketsFn>,
    on_event: Option<EventFn>,
    error_out: *mut *mut c_char,
    timing: Timing,
) -> *mut EtTunnel {
    let result = guard(|| {
        let profile: Profile = parse("profile", unsafe { text(profile_json) }?)?;
        let settings: ConnectionSettings = parse("settings", unsafe { text(settings_json) }?)?;
        let (Some(on_packets), Some(on_event)) = (on_packets, on_event) else {
            return Err("missing callback".to_string());
        };
        EtTunnel::new(Plan::new(&profile, &settings)?, Callbacks::new(ctx, on_packets, on_event), timing)
    });
    let (tunnel, error) = match result.unwrap_or_else(|| Err("internal error".into())) {
        Ok(tunnel) => (Box::into_raw(Box::new(tunnel)), std::ptr::null_mut()),
        Err(e) => (std::ptr::null_mut(), into_c(e)),
    };
    if error_out.is_null() {
        unsafe { et_string_free(error) };
    } else {
        unsafe { *error_out = error };
    }
    tunnel
}

/// # Safety
/// The strings are NULL or NUL-terminated, `error_out` is NULL or writable, and
/// `ctx` may be used by the callbacks on any thread until `et_tunnel_free`.
#[no_mangle]
pub unsafe extern "C" fn et_tunnel_new(
    profile_json: *const c_char,
    settings_json: *const c_char,
    ctx: *mut c_void,
    on_packets: Option<PacketsFn>,
    on_event: Option<EventFn>,
    error_out: *mut *mut c_char,
) -> *mut EtTunnel {
    unsafe { tunnel_new(profile_json, settings_json, ctx, on_packets, on_event, error_out, Timing::default()) }
}

/// Run `body` with the tunnel, unless `t` is NULL.
///
/// # Safety
/// `t` is NULL or came from `et_tunnel_new` and was not freed.
unsafe fn with_tunnel<T>(t: *const EtTunnel, body: impl FnOnce(&EtTunnel) -> T) -> Option<T> {
    let tunnel = unsafe { t.as_ref() }?;
    guard(|| body(tunnel))
}

/// # Safety
/// `t` is NULL or a live tunnel.
#[no_mangle]
pub unsafe extern "C" fn et_tunnel_connect(t: *mut EtTunnel, timeout_ms: u32) -> *mut c_char {
    let result = unsafe { with_tunnel(t, |t| t.connect(Duration::from_millis(timeout_ms.into()))) };
    reply(|| to_value(result.unwrap_or_else(|| Err("internal error".into()))?))
}

/// # Safety
/// `t` is NULL or a live tunnel.
#[no_mangle]
pub unsafe extern "C" fn et_tunnel_start(t: *mut EtTunnel) {
    unsafe { with_tunnel(t, EtTunnel::start) };
}

/// # Safety
/// `t` is NULL or a live tunnel; `packet` is NULL or points to `length` bytes.
#[no_mangle]
pub unsafe extern "C" fn et_tunnel_send(t: *mut EtTunnel, packet: *const u8, length: usize) -> bool {
    if packet.is_null() || length == 0 || length > isize::MAX as usize {
        return false;
    }
    let packet = unsafe { std::slice::from_raw_parts(packet, length) };
    unsafe { with_tunnel(t, |t| t.send(packet)) }.unwrap_or(false)
}

/// # Safety
/// `t` is NULL or a live tunnel.
#[no_mangle]
pub unsafe extern "C" fn et_tunnel_path_update(t: *mut EtTunnel, satisfied: bool, changed: bool) {
    unsafe { with_tunnel(t, |t| t.path_update(satisfied, changed)) };
}

/// # Safety
/// `t` is NULL or a live tunnel.
#[no_mangle]
pub unsafe extern "C" fn et_tunnel_wake(t: *mut EtTunnel) {
    unsafe { with_tunnel(t, EtTunnel::wake) };
}

/// # Safety
/// `t` is NULL or a live tunnel.
#[no_mangle]
pub unsafe extern "C" fn et_tunnel_status(t: *const EtTunnel) -> *mut c_char {
    let status = unsafe { with_tunnel(t, EtTunnel::status) };
    reply(|| to_value(status.ok_or("no tunnel")?))
}

/// # Safety
/// `t` is NULL or a live tunnel.
#[no_mangle]
pub unsafe extern "C" fn et_tunnel_stop(t: *mut EtTunnel) {
    unsafe { with_tunnel(t, EtTunnel::stop) };
}

/// # Safety
/// `t` is NULL or a live tunnel that no other thread uses and that is not used
/// again. Not to be called from a callback.
#[no_mangle]
pub unsafe extern "C" fn et_tunnel_free(t: *mut EtTunnel) {
    if !t.is_null() {
        let tunnel = unsafe { Box::from_raw(t) };
        guard(|| tunnel.shut_down());
    }
}
