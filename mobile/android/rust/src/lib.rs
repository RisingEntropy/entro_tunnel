//! JNI entry points for the EntroTunnel Android core.
//!
//! Kotlin side: `object com.entrotunnel.android.core.Native`; the library is
//! `libentrotunnel_jni.so`. All structured data crosses as JSON. The flow is:
//!
//! 1. `nativeConnect` — connect + handshake; returns the VPN configuration.
//! 2. `nativeSetTun` — hand over the fd of the VPN interface built from it.
//! 3. `nativeStatus` is polled. If `plan_rev` changes, addresses or routes did:
//!    read `nativePlan`, rebuild the interface, `nativeSetTun` again.
//! 4. `nativeStop`.
//!
//! Kotlin numbers its sessions, always increasing, and names the one it means in
//! every call. A late call for an old session can then never affect a newer one,
//! and stopping a session that has not even started yet still works.

pub mod clock;
pub mod dial;
pub mod http;
pub mod logs;
pub mod netplan;
pub mod session;
pub mod tun;

use entrotunnel_client::config::{profiles_from_toml, ClientConfig, ConnectionSettings, Profile, ServerEntry, LINK_SCHEME};
use jni::objects::{JClass, JString};
use jni::sys::{jboolean, jint, jlong, jstring};
use jni::JNIEnv;
use once_cell::sync::Lazy;
use session::{Session, Timing, NET_UNKNOWN};
use std::os::fd::{FromRawFd, OwnedFd};
use std::panic::{catch_unwind, AssertUnwindSafe};
use std::sync::{Arc, Mutex, MutexGuard};
use std::time::Duration;
use tokio::sync::watch;

static RT: Lazy<tokio::runtime::Runtime> = Lazy::new(|| {
    tokio::runtime::Builder::new_multi_thread()
        .worker_threads(2)
        .enable_all()
        .build()
        .expect("tokio runtime")
});
/// The active physical network, shared by all sessions.
static NET: Lazy<watch::Sender<i64>> = Lazy::new(|| watch::channel(NET_UNKNOWN).0);
static SESSIONS: Mutex<Sessions> = Mutex::new(Sessions { current: None, stopped: 0 });

struct Sessions {
    /// The latest session (kept after it ends, for its error).
    current: Option<(i64, Arc<Session>)>,
    /// Sessions up to this number must not run (any more).
    stopped: i64,
}

/// Lock, ignoring poisoning: every critical section is a few field accesses.
pub(crate) fn lock<T>(m: &Mutex<T>) -> MutexGuard<'_, T> {
    m.lock().unwrap_or_else(|e| e.into_inner())
}

fn session(id: i64) -> Option<Arc<Session>> {
    lock(&SESSIONS).current.as_ref().filter(|(i, _)| *i == id).map(|(_, s)| s.clone())
}

fn stop(id: i64) {
    let mut all = lock(&SESSIONS);
    all.stopped = all.stopped.max(id);
    if let Some((_, s)) = all.current.as_ref().filter(|(i, _)| *i <= id) {
        s.stop();
    }
}

type R<T> = std::result::Result<T, String>;

fn plan_json(s: &Session) -> R<String> {
    let (rev, plan) = s.plan().ok_or("no VPN configuration yet")?;
    let mut v = serde_json::to_value(plan).map_err(|e| e.to_string())?;
    v["plan_rev"] = rev.into();
    Ok(v.to_string())
}

/// Blocks until connected (→ the VPN configuration) or failed. With `patient`,
/// keeps trying until it works or is stopped.
fn connect(id: i64, profile: &str, settings: &str, patient: bool) -> R<String> {
    let profile: Profile = serde_json::from_str(profile).map_err(|e| format!("bad profile: {e}"))?;
    let settings: ConnectionSettings =
        serde_json::from_str(settings).map_err(|e| format!("bad settings: {e}"))?;
    let cfg = ClientConfig::compose(&profile, &settings);
    let session = Session::new(cfg, Timing::default(), patient, NET.subscribe());
    {
        let mut all = lock(&SESSIONS);
        if id <= all.stopped {
            return Err("cancelled".into());
        }
        all.stopped = id - 1;
        if let Some((_, old)) = all.current.replace((id, session.clone())) {
            old.stop();
        }
    }
    let (tx, rx) = std::sync::mpsc::channel::<()>();
    let task = session.clone();
    RT.spawn(async move { task.run(move || { let _ = tx.send(()); }).await });
    // `run` drops the sender if it ends before the session is ready.
    match rx.recv() {
        Ok(()) => plan_json(&session),
        Err(_) => Err(session.status()["error"].as_str().unwrap_or("cancelled").to_string()),
    }
}

fn set_tun(id: i64, fd: jint) -> R<String> {
    if fd < 0 {
        return Err("invalid VPN interface".into());
    }
    // SAFETY: Kotlin passes a fd obtained from `ParcelFileDescriptor.detachFd()`,
    // which transfers ownership to us.
    let fd = unsafe { OwnedFd::from_raw_fd(fd) };
    let _rt = RT.enter();
    let session = session(id).ok_or("no such session")?;
    session.set_tun(fd).map_err(|e| e.to_string())?;
    Ok(String::new())
}

fn status(id: i64) -> String {
    match session(id) {
        Some(s) => s.status().to_string(),
        None => r#"{"phase":"stopped"}"#.to_string(),
    }
}

/// Parse an `entro://` link, a TOML profile bundle, or a `client.toml`.
fn import(text: &str) -> R<String> {
    let text = text.trim();
    // Links get wrapped by chat apps and mail clients; whitespace is never part of one.
    let profiles = if text.starts_with(LINK_SCHEME) {
        let link: String = text.split_whitespace().collect();
        Profile::decode_link(&link).map(|p| vec![p])
    } else {
        profiles_from_toml(text)
    }
    .map_err(|e| e.to_string())?;
    if profiles.iter().any(|p| p.servers.is_empty()) {
        return Err("the profile contains no servers".into());
    }
    serde_json::to_string(&profiles).map_err(|e| e.to_string())
}

fn export(profile: &str) -> R<String> {
    let p: Profile = serde_json::from_str(profile).map_err(|e| e.to_string())?;
    Ok(p.encode_link())
}

fn ping(server: &str) -> R<String> {
    let s: ServerEntry = serde_json::from_str(server).map_err(|e| e.to_string())?;
    RT.block_on(entrotunnel_client::latency::measure_latency(&s, Duration::from_secs(5)))
        .map(|d| d.as_millis().to_string())
        .map_err(|e| e.to_string())
}

// ---- JNI glue ---------------------------------------------------------------

/// Run `f`, returning `{"ok": …}` or `{"error": …}`. A panic must not unwind into
/// the JVM (it would abort the app), so it becomes an error too.
fn reply(env: &mut JNIEnv, f: impl FnOnce(&mut JNIEnv) -> R<String>) -> jstring {
    logs::init();
    let result = catch_unwind(AssertUnwindSafe(|| f(env))).unwrap_or_else(|_| Err("internal error".into()));
    let out = match result {
        Ok(v) => serde_json::json!({ "ok": v }),
        Err(e) => serde_json::json!({ "error": e }),
    };
    env.new_string(out.to_string()).map(|s| s.into_raw()).unwrap_or(std::ptr::null_mut())
}

fn arg(env: &mut JNIEnv, s: &JString) -> R<String> {
    env.get_string(s).map(Into::into).map_err(|e| e.to_string())
}

#[no_mangle]
pub extern "system" fn Java_com_entrotunnel_android_core_Native_nativeConnect(
    mut env: JNIEnv, _c: JClass, id: jlong, profile: JString, settings: JString, patient: jboolean,
) -> jstring {
    reply(&mut env, |env| {
        let (p, s) = (arg(env, &profile)?, arg(env, &settings)?);
        connect(id, &p, &s, patient != 0)
    })
}

/// Takes ownership of `fd` in every case, including failure.
#[no_mangle]
pub extern "system" fn Java_com_entrotunnel_android_core_Native_nativeSetTun(
    mut env: JNIEnv, _c: JClass, id: jlong, fd: jint,
) -> jstring {
    reply(&mut env, |_| set_tun(id, fd))
}

#[no_mangle]
pub extern "system" fn Java_com_entrotunnel_android_core_Native_nativePlan(mut env: JNIEnv, _c: JClass, id: jlong) -> jstring {
    reply(&mut env, |_| plan_json(&*session(id).ok_or("no such session")?))
}

#[no_mangle]
pub extern "system" fn Java_com_entrotunnel_android_core_Native_nativeStop(mut env: JNIEnv, _c: JClass, id: jlong) -> jstring {
    reply(&mut env, |_| {
        stop(id);
        Ok(String::new())
    })
}

#[no_mangle]
pub extern "system" fn Java_com_entrotunnel_android_core_Native_nativeStatus(mut env: JNIEnv, _c: JClass, id: jlong) -> jstring {
    reply(&mut env, |_| Ok(status(id)))
}

/// Report the active physical network (`Network.getNetworkHandle()`), 0 = none.
#[no_mangle]
pub extern "system" fn Java_com_entrotunnel_android_core_Native_nativeNetwork(
    mut env: JNIEnv, _c: JClass, handle: jlong,
) -> jstring {
    reply(&mut env, |_| {
        NET.send_if_modified(|n| std::mem::replace(n, handle) != handle);
        Ok(String::new())
    })
}

#[no_mangle]
pub extern "system" fn Java_com_entrotunnel_android_core_Native_nativeImport(
    mut env: JNIEnv, _c: JClass, text: JString,
) -> jstring {
    reply(&mut env, |env| import(&arg(env, &text)?))
}

#[no_mangle]
pub extern "system" fn Java_com_entrotunnel_android_core_Native_nativeExport(
    mut env: JNIEnv, _c: JClass, profile: JString,
) -> jstring {
    reply(&mut env, |env| export(&arg(env, &profile)?))
}

/// Latency to one server in milliseconds. Blocks for up to 5 s.
#[no_mangle]
pub extern "system" fn Java_com_entrotunnel_android_core_Native_nativePing(
    mut env: JNIEnv, _c: JClass, server: JString,
) -> jstring {
    reply(&mut env, |env| ping(&arg(env, &server)?))
}

/// Log lines from cursor `since` on: `{"next": n, "lines": […]}`.
#[no_mangle]
pub extern "system" fn Java_com_entrotunnel_android_core_Native_nativeLogs(
    mut env: JNIEnv, _c: JClass, since: jlong,
) -> jstring {
    reply(&mut env, |_| {
        let (next, lines) = logs::since(since.max(0) as u64);
        Ok(serde_json::json!({ "next": next, "lines": lines }).to_string())
    })
}

#[no_mangle]
pub extern "system" fn Java_com_entrotunnel_android_core_Native_nativeClearLogs(mut env: JNIEnv, _c: JClass) -> jstring {
    reply(&mut env, |_| {
        logs::clear();
        Ok(String::new())
    })
}

/// Add a line from the Kotlin side to the same log.
#[no_mangle]
pub extern "system" fn Java_com_entrotunnel_android_core_Native_nativeLog(
    mut env: JNIEnv, _c: JClass, line: JString,
) -> jstring {
    reply(&mut env, |env| {
        tracing::info!(target: "app", "{}", arg(env, &line)?);
        Ok(String::new())
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn import_accepts_wrapped_links_and_toml_and_explains_failures() {
        let p = r#"{"name":"home","servers":[{"name":"a","host":"h.example","port":8443,"transport":"quic","token":"t","noise_psk":"p","tls_skip_verify":true}]}"#;
        let link = export(p).unwrap();
        let wrapped = format!("  {}\n  {}\n", &link[..30], &link[30..]);
        let got: Vec<Profile> = serde_json::from_str(&import(&wrapped).unwrap()).unwrap();
        assert_eq!((got[0].name.as_str(), got[0].servers[0].port), ("home", 8443));
        assert!(got[0].servers[0].tls_skip_verify);

        let toml = "[[profiles]]\nname='x'\n[[profiles.servers]]\nname='s'\nhost='h'\nport=1\ntoken='t'\nnoise_psk='k'\n";
        assert!(import(toml).unwrap().contains("\"x\""));

        assert!(import("entro://!!!").is_err());
        assert!(import("hello").is_err());
        let empty = export(r#"{"name":"e","servers":[]}"#).unwrap();
        assert!(import(&empty).unwrap_err().contains("no servers"));
    }

    #[test]
    fn status_without_a_session_is_stopped() {
        assert_eq!(status(-5), r#"{"phase":"stopped"}"#);
        assert!(set_tun(-5, -1).is_err());
    }

    #[test]
    fn a_session_stopped_before_it_started_never_runs() {
        let p = r#"{"name":"p","servers":[]}"#;
        stop(10);
        assert_eq!(connect(10, p, r#"{"mode":"vpn"}"#, true).unwrap_err(), "cancelled");
        assert!(connect(11, p, r#"{"mode":"vpn"}"#, true).unwrap_err().contains("no servers"));
        assert!(session(10).is_none() && session(11).is_some());
    }
}
