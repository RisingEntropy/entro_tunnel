//! Windows: a LocalSystem service reached over a named pipe.

use crate::server::{self, LogHub, Service};
use crate::AllowList;
use std::ffi::{c_void, OsStr, OsString};
use std::io;
use std::os::windows::ffi::{OsStrExt, OsStringExt};
use std::os::windows::io::AsRawHandle;
use std::path::{Path, PathBuf};
use std::time::Duration;
use tokio::net::windows::named_pipe::{ClientOptions, NamedPipeClient, NamedPipeServer, ServerOptions};
use tokio_util::sync::CancellationToken;
use windows_service::service::{
    ServiceAccess, ServiceAction, ServiceActionType, ServiceControl, ServiceControlAccept,
    ServiceErrorControl, ServiceExitCode, ServiceFailureActions, ServiceFailureResetPeriod,
    ServiceInfo, ServiceStartType, ServiceState, ServiceStatus, ServiceType,
};
use windows_service::service_control_handler::{self, ServiceControlHandlerResult};
use windows_service::service_manager::{ServiceManager, ServiceManagerAccess};
use windows_sys::Win32::Foundation::{
    CloseHandle, LocalFree, ERROR_CANCELLED, ERROR_PIPE_BUSY, HANDLE,
    ERROR_SERVICE_DOES_NOT_EXIST, ERROR_SERVICE_MARKED_FOR_DELETE,
};
use windows_sys::Win32::Security::Authorization::{
    ConvertSidToStringSidW, ConvertStringSecurityDescriptorToSecurityDescriptorW, SDDL_REVISION_1,
};
use windows_sys::Win32::Security::{
    GetTokenInformation, TokenUser, PSECURITY_DESCRIPTOR, SECURITY_ATTRIBUTES, TOKEN_QUERY, TOKEN_USER,
};
use windows_sys::Win32::System::Com::{CoInitializeEx, CoTaskMemFree, CoUninitialize, COINIT_APARTMENTTHREADED};
use windows_sys::Win32::System::Pipes::GetNamedPipeServerProcessId;
use windows_sys::Win32::System::Threading::{
    GetCurrentProcess, GetExitCodeProcess, OpenProcessToken, WaitForSingleObject, INFINITE,
};
use windows_sys::Win32::UI::Shell::{
    FOLDERID_ProgramFiles, SHGetKnownFolderPath, ShellExecuteExW, SEE_MASK_NOASYNC,
    SEE_MASK_NOCLOSEPROCESS, SHELLEXECUTEINFOW,
};
use windows_sys::Win32::UI::WindowsAndMessaging::SW_HIDE;

const NAME: &str = "EntroTunnelService";
const DISPLAY: &str = "EntroTunnel TUN Service";
const PIPE: &str = r"\\.\pipe\app.entrotunnel.service";
const BIN: &str = "entrotunnel-service.exe";
const DLL: &str = "wintun.dll";
const ALLOW: &str = "allow.json";
/// Why the last elevated install / uninstall failed. An elevated process cannot
/// inherit our stderr, so it leaves the message here (admin-writable only).
const ERROR: &str = "last-error.txt";
/// Covers the session teardown (netsh is slow).
const STOP_TIMEOUT: Duration = Duration::from_secs(50);

fn wide(s: impl AsRef<OsStr>) -> Vec<u16> {
    s.as_ref().encode_wide().chain([0]).collect()
}

/// # Safety
/// `p` must be a valid NUL-terminated UTF-16 string.
unsafe fn from_wide(p: *const u16) -> OsString {
    let len = (0..).take_while(|&i| *p.add(i) != 0).count();
    OsString::from_wide(std::slice::from_raw_parts(p, len))
}

fn show(e: windows_service::Error) -> String {
    match e {
        windows_service::Error::Winapi(e) => e.to_string(),
        e => e.to_string(),
    }
}

fn open_service(access: ServiceAccess) -> windows_service::Result<windows_service::service::Service> {
    ServiceManager::local_computer(None::<&str>, ServiceManagerAccess::CONNECT)?.open_service(NAME, access)
}

fn is_winapi(e: &windows_service::Error, code: u32) -> bool {
    matches!(e, windows_service::Error::Winapi(e) if e.raw_os_error() == Some(code as i32))
}

pub fn is_installed() -> bool {
    match open_service(ServiceAccess::QUERY_STATUS) {
        Ok(_) => true,
        Err(e) => !is_winapi(&e, ERROR_SERVICE_DOES_NOT_EXIST),
    }
}

/// The SID of the user running this (unelevated) app. Under UAC a different
/// administrator may approve the prompt, so it is captured before elevating.
pub fn current_user() -> Result<String, String> {
    unsafe {
        let mut token: HANDLE = std::ptr::null_mut();
        if OpenProcessToken(GetCurrentProcess(), TOKEN_QUERY, &mut token) == 0 {
            return Err(io::Error::last_os_error().to_string());
        }
        // u64s for alignment; a TOKEN_USER plus the largest SID is under 100 bytes.
        let mut buf = [0u64; 32];
        let mut len = 0u32;
        let ok = GetTokenInformation(
            token,
            TokenUser,
            buf.as_mut_ptr().cast(),
            std::mem::size_of_val(&buf) as u32,
            &mut len,
        );
        let err = io::Error::last_os_error();
        CloseHandle(token);
        if ok == 0 {
            return Err(err.to_string());
        }
        let user = &*(buf.as_ptr() as *const TOKEN_USER);
        let mut sid: *mut u16 = std::ptr::null_mut();
        if ConvertSidToStringSidW(user.User.Sid, &mut sid) == 0 {
            return Err(io::Error::last_os_error().to_string());
        }
        let s = from_wide(sid).to_string_lossy().into_owned();
        LocalFree(sid.cast());
        Ok(s)
    }
}

/// SIDs are spliced into the pipe's security descriptor, so be strict.
fn is_sid(s: &str) -> bool {
    s.len() < 200
        && s.strip_prefix("S-1-")
            .is_some_and(|r| r.split('-').all(|p| !p.is_empty() && p.bytes().all(|b| b.is_ascii_digit())))
}

/// Connect to the service, making sure the pipe really is served by it: the
/// session config carries credentials, and pipe names are first come, first
/// served.
pub async fn connect() -> io::Result<NamedPipeClient> {
    let mut tries = 0;
    let pipe = loop {
        match ClientOptions::new().open(PIPE) {
            Ok(p) => break p,
            Err(e) if e.raw_os_error() == Some(ERROR_PIPE_BUSY as i32) && tries < 20 => {
                tries += 1;
                tokio::time::sleep(Duration::from_millis(50)).await;
            }
            Err(e) => return Err(e),
        }
    };
    let mut server = 0u32;
    if unsafe { GetNamedPipeServerProcessId(pipe.as_raw_handle() as HANDLE, &mut server) } == 0 {
        return Err(io::Error::last_os_error());
    }
    let service = open_service(ServiceAccess::QUERY_STATUS)
        .and_then(|s| s.query_status())
        .map_err(|e| io::Error::other(show(e)))?;
    if service.process_id != Some(server) {
        return Err(io::Error::other("the TUN service pipe belongs to another program"));
    }
    Ok(pipe)
}

// ---- the service ----------------------------------------------------------------

windows_service::define_windows_service!(ffi_service_main, service_main);

pub fn run_service() -> Result<(), String> {
    windows_service::service_dispatcher::start(NAME, ffi_service_main).map_err(show)
}

fn service_main(_args: Vec<OsString>) {
    if let Err(e) = service_body() {
        tracing::error!("service failed: {e}");
    }
}

fn service_body() -> Result<(), String> {
    let logs = LogHub::install();
    let shutdown = CancellationToken::new();
    let on_control = shutdown.clone();
    let handle = service_control_handler::register(NAME, move |control| match control {
        ServiceControl::Stop | ServiceControl::Shutdown => {
            on_control.cancel();
            ServiceControlHandlerResult::NoError
        }
        ServiceControl::Interrogate => ServiceControlHandlerResult::NoError,
        _ => ServiceControlHandlerResult::NotImplemented,
    })
    .map_err(show)?;
    let report = |state, code: u32, wait| {
        let accept = if state == ServiceState::Running {
            ServiceControlAccept::STOP | ServiceControlAccept::SHUTDOWN
        } else {
            ServiceControlAccept::empty()
        };
        handle
            .set_service_status(ServiceStatus {
                service_type: ServiceType::OWN_PROCESS,
                current_state: state,
                controls_accepted: accept,
                exit_code: ServiceExitCode::Win32(code),
                checkpoint: 0,
                wait_hint: wait,
                process_id: None,
            })
            .map_err(show)
    };

    let result = serve(logs, shutdown, |state| {
        report(state, 0, if state == ServiceState::Running { Duration::ZERO } else { STOP_TIMEOUT })
    });
    // A non-zero code makes the SCM apply the restart policy.
    report(ServiceState::Stopped, u32::from(result.is_err()), Duration::ZERO)?;
    result
}

fn serve(
    logs: LogHub,
    shutdown: CancellationToken,
    report: impl Fn(ServiceState) -> Result<(), String>,
) -> Result<(), String> {
    let dir = std::env::current_exe().map_err(|e| e.to_string())?;
    let allow = AllowList::load(&dir.with_file_name(ALLOW));
    let sddl = sddl(&allow.allowed);
    tokio::runtime::Runtime::new().map_err(|e| e.to_string())?.block_on(async {
        let mut next = create_pipe(&sddl, true).map_err(|e| format!("create {PIPE}: {e}"))?;
        report(ServiceState::Running)?;
        tracing::info!("service {} ready", env!("CARGO_PKG_VERSION"));
        let run = server::run(Service::new(logs, shutdown.clone()), async || {
            // On failure the instance is unusable; replace it before retrying.
            let connected = next.connect().await;
            let used = std::mem::replace(&mut next, create_pipe(&sddl, false)?);
            connected.map(|()| used)
        });
        tokio::pin!(run);
        tokio::select! {
            _ = &mut run => {}
            _ = shutdown.cancelled() => {
                let _ = report(ServiceState::StopPending);
                run.await;
            }
        }
        Ok(())
    })
}

/// Pipe ACL: SYSTEM and Administrators in full, the listed users read/write,
/// nobody over the network.
fn sddl(sids: &[String]) -> String {
    let users: String = sids.iter().filter(|s| is_sid(s)).map(|s| format!("(A;;GRGW;;;{s})")).collect();
    format!("D:P(D;;GA;;;NU)(A;;GA;;;SY)(A;;GA;;;BA){users}")
}

fn create_pipe(sddl: &str, first: bool) -> io::Result<NamedPipeServer> {
    let sddl = wide(sddl);
    unsafe {
        let mut sd: PSECURITY_DESCRIPTOR = std::ptr::null_mut();
        if ConvertStringSecurityDescriptorToSecurityDescriptorW(
            sddl.as_ptr(),
            SDDL_REVISION_1,
            &mut sd,
            std::ptr::null_mut(),
        ) == 0
        {
            return Err(io::Error::last_os_error());
        }
        let mut attrs = SECURITY_ATTRIBUTES {
            nLength: std::mem::size_of::<SECURITY_ATTRIBUTES>() as u32,
            lpSecurityDescriptor: sd,
            bInheritHandle: 0,
        };
        let pipe = ServerOptions::new()
            .first_pipe_instance(first)
            .reject_remote_clients(true)
            .create_with_security_attributes_raw(PIPE, (&mut attrs as *mut SECURITY_ATTRIBUTES).cast::<c_void>());
        LocalFree(sd);
        pipe
    }
}

// ---- install / uninstall (running elevated) ---------------------------------------

/// `C:\Program Files\EntroTunnel Service`: writable by administrators only,
/// unlike the app itself, which may be installed per user. Asked from the shell
/// API because environment variables are under the user's control.
fn install_dir() -> Result<PathBuf, String> {
    unsafe {
        let mut p: *mut u16 = std::ptr::null_mut();
        let hr = SHGetKnownFolderPath(&FOLDERID_ProgramFiles, 0, std::ptr::null_mut(), &mut p);
        let dir = (hr >= 0).then(|| PathBuf::from(from_wide(p)));
        CoTaskMemFree(p.cast());
        dir.map(|d| d.join("EntroTunnel Service")).ok_or_else(|| format!("locate Program Files: {hr:#x}"))
    }
}

/// Leave `error` for the unelevated app to show.
pub fn save_error(error: &str) {
    if let Ok(dir) = install_dir() {
        let _ = std::fs::create_dir_all(&dir);
        let _ = std::fs::write(dir.join(ERROR), error);
    }
}

pub fn install_elevated(user: &str) -> Result<(), String> {
    if !is_sid(user) {
        return Err(format!("bad user SID {user:?}"));
    }
    let exe = std::env::current_exe().map_err(|e| e.to_string())?;
    let app_dir = exe.parent().ok_or("locate the app")?;
    let dll = [app_dir.join(DLL), app_dir.join("resources").join(DLL)]
        .into_iter()
        .find(|p| p.is_file())
        .ok_or("wintun.dll is missing from the app folder")?;

    let dir = install_dir()?;
    stop_service()?;
    std::fs::create_dir_all(&dir).map_err(|e| format!("create {}: {e}", dir.display()))?;
    let mut allow = AllowList::load(&dir.join(ALLOW));
    allow.add(user);
    let bin = dir.join(BIN);
    copy(&exe, &bin)?;
    copy(&dll, &dir.join(DLL))?;
    std::fs::write(dir.join(ALLOW), serde_json::to_vec(&allow).map_err(|e| e.to_string())?)
        .map_err(|e| format!("write {ALLOW}: {e}"))?;

    let info = ServiceInfo {
        name: NAME.into(),
        display_name: DISPLAY.into(),
        service_type: ServiceType::OWN_PROCESS,
        start_type: ServiceStartType::AutoStart,
        error_control: ServiceErrorControl::Normal,
        executable_path: bin,
        launch_arguments: vec![crate::ARG_RUN.into()],
        dependencies: vec![],
        account_name: None, // LocalSystem
        account_password: None,
    };
    let access = ServiceAccess::QUERY_STATUS | ServiceAccess::START | ServiceAccess::CHANGE_CONFIG;
    let manager = ServiceManager::local_computer(
        None::<&str>,
        ServiceManagerAccess::CONNECT | ServiceManagerAccess::CREATE_SERVICE,
    )
    .map_err(show)?;
    // Reconfigure an existing service in place; if it is on its way out (or was
    // never there) create a new one. Our own handle must be closed for that.
    let existing = manager.open_service(NAME, access).ok().map(|s| s.change_config(&info).map(|()| s));
    let service = match existing {
        Some(Ok(s)) => s,
        Some(Err(e)) if !is_winapi(&e, ERROR_SERVICE_MARKED_FOR_DELETE) => return Err(show(e)),
        _ => create_service(&manager, &info, access)?,
    };
    let _ = service.set_description("Runs EntroTunnel's virtual network adapter so the app does not need administrator rights.");
    let restart = |secs| ServiceAction { action_type: ServiceActionType::Restart, delay: Duration::from_secs(secs) };
    let _ = service.update_failure_actions(ServiceFailureActions {
        reset_period: ServiceFailureResetPeriod::After(Duration::from_secs(3600)),
        reboot_msg: None,
        command: None,
        actions: Some(vec![restart(1), restart(5), restart(30)]),
    });
    let _ = service.set_failure_actions_on_non_crash_failures(true);
    service.start::<&OsStr>(&[]).map_err(|e| format!("start the service: {}", show(e)))?;
    for _ in 0..100 {
        match service.query_status().map_err(show)?.current_state {
            ServiceState::Running => return Ok(()),
            ServiceState::Stopped => break,
            _ => std::thread::sleep(Duration::from_millis(100)),
        }
    }
    Err("the service was installed but did not start".into())
}

/// Create the service, waiting out the deletion of a previous one (it lingers
/// while anything, e.g. services.msc, still has it open).
fn create_service(
    manager: &ServiceManager,
    info: &ServiceInfo,
    access: ServiceAccess,
) -> Result<windows_service::service::Service, String> {
    for _ in 0..50 {
        match manager.create_service(info, access) {
            Err(e) if is_winapi(&e, ERROR_SERVICE_MARKED_FOR_DELETE) => {
                std::thread::sleep(Duration::from_millis(200))
            }
            r => return r.map_err(show),
        }
    }
    Err("the old service is still being removed; close the Services window or restart Windows".into())
}

/// Copy over a file that may stay locked for a moment after its process exits.
fn copy(from: &Path, to: &Path) -> Result<(), String> {
    let mut tries = 0;
    loop {
        match std::fs::copy(from, to) {
            Ok(_) => return Ok(()),
            Err(_) if tries < 25 => {
                tries += 1;
                std::thread::sleep(Duration::from_millis(200));
            }
            Err(e) => return Err(format!("write {}: {e}", to.display())),
        }
    }
}

/// Stop the service and wait for it (it restores routes and DNS on the way out).
/// Fine if it is not installed or not running.
fn stop_service() -> Result<(), String> {
    let service = match open_service(ServiceAccess::QUERY_STATUS | ServiceAccess::STOP) {
        Ok(s) => s,
        Err(e) if is_winapi(&e, ERROR_SERVICE_DOES_NOT_EXIST) => return Ok(()),
        Err(e) => return Err(show(e)),
    };
    let _ = service.stop(); // fails if already stopped; the loop below decides
    let deadline = std::time::Instant::now() + STOP_TIMEOUT;
    while std::time::Instant::now() < deadline {
        if service.query_status().map_err(show)?.current_state == ServiceState::Stopped {
            return Ok(());
        }
        std::thread::sleep(Duration::from_millis(100));
    }
    Err("the running service did not stop".into())
}

pub fn uninstall_elevated() -> Result<(), String> {
    stop_service()?;
    match open_service(ServiceAccess::DELETE) {
        Ok(s) => match s.delete() {
            Err(e) if !is_winapi(&e, ERROR_SERVICE_MARKED_FOR_DELETE) => return Err(show(e)),
            _ => {}
        },
        Err(e) if is_winapi(&e, ERROR_SERVICE_DOES_NOT_EXIST) => {}
        Err(e) => return Err(show(e)),
    }
    // Only our own files, then the directory if that left it empty.
    let dir = install_dir()?;
    for f in [BIN, DLL, ALLOW, ERROR] {
        let path = dir.join(f);
        for _ in 0..25 {
            match std::fs::remove_file(&path) {
                Err(e) if e.kind() != io::ErrorKind::NotFound => std::thread::sleep(Duration::from_millis(200)),
                _ => break,
            }
        }
    }
    let _ = std::fs::remove_dir(&dir);
    Ok(())
}

// ---- elevation ----------------------------------------------------------------------

/// Run this executable with `args` as administrator, behind one UAC prompt.
/// `args` are our own flags and a SID: nothing that needs quoting.
pub fn run_elevated(args: &[&str]) -> Result<(), String> {
    let exe = std::env::current_exe().map_err(|e| e.to_string())?;
    let (file, params, verb) = (wide(&exe), wide(args.join(" ")), wide("runas"));
    unsafe {
        let com = CoInitializeEx(std::ptr::null(), COINIT_APARTMENTTHREADED as u32) >= 0;
        let mut info: SHELLEXECUTEINFOW = std::mem::zeroed();
        info.cbSize = std::mem::size_of::<SHELLEXECUTEINFOW>() as u32;
        info.fMask = SEE_MASK_NOCLOSEPROCESS | SEE_MASK_NOASYNC;
        info.lpVerb = verb.as_ptr();
        info.lpFile = file.as_ptr();
        info.lpParameters = params.as_ptr();
        info.nShow = SW_HIDE;
        let ok = ShellExecuteExW(&mut info);
        let err = io::Error::last_os_error();
        if com {
            CoUninitialize();
        }
        if ok == 0 {
            return Err(if err.raw_os_error() == Some(ERROR_CANCELLED as i32) {
                "authorization was cancelled".into()
            } else {
                err.to_string()
            });
        }
        let mut code = 1u32;
        WaitForSingleObject(info.hProcess, INFINITE);
        GetExitCodeProcess(info.hProcess, &mut code);
        CloseHandle(info.hProcess);
        match code {
            0 => Ok(()),
            c if c == crate::EXIT_FAILED as u32 => Err(install_dir()
                .and_then(|d| std::fs::read_to_string(d.join(ERROR)).map_err(|e| e.to_string()))
                .unwrap_or_else(|_| "the operation failed".into())),
            _ => Err(format!("the operation failed (code {code})")),
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::client;
    use crate::proto::Channel;

    #[test]
    fn sids() {
        let me = current_user().unwrap();
        assert!(is_sid(&me), "{me}");
        for bad in ["", "S-1-", "S-1-5-", "S-1-5)(A;;GA;;;WD", "BA"] {
            assert!(!is_sid(bad), "{bad}");
        }
        assert!(!sddl(&["S-1-5)(A;;GA;;;WD".into()]).contains("WD"));
    }

    /// The real pipe and ACL, served from this process.
    #[tokio::test]
    async fn pipe_serves_the_listed_user() {
        let sddl = sddl(&[current_user().unwrap()]);
        let server = create_pipe(&sddl, true).unwrap();
        assert!(create_pipe(&sddl, true).is_err(), "the name must be claimed exclusively");
        let service = Service::new(LogHub::install(), CancellationToken::new());
        let task = tokio::spawn(async move {
            server.connect().await.unwrap();
            service.serve(server).await;
        });
        let pipe = ClientOptions::new().open(PIPE).unwrap();
        assert!(client::hello(&mut Channel::new(pipe)).await.unwrap().compatible());
        task.await.unwrap();
        // Served by us rather than the installed service, so the app refuses it.
        let _server = create_pipe(&sddl, true).unwrap();
        assert!(connect().await.is_err());
    }
}
