//! The app picker behind per-app split tunnelling: which programs are installed
//! or running, as paths fit for [`ConnectionSettings::bypass_apps`].
//!
//! [`ConnectionSettings::bypass_apps`]: entrotunnel_client::config::ConnectionSettings::bypass_apps

use std::collections::HashMap;
use std::path::{Path, PathBuf};

use serde::Serialize;

#[derive(Debug, Clone, PartialEq, Serialize)]
pub struct AppEntry {
    name: String,
    path: String,
    running: bool,
}

#[derive(Serialize)]
pub struct AppList {
    /// Whether this OS can split by app at all.
    supported: bool,
    apps: Vec<AppEntry>,
}

/// An app the user chose earlier.
#[derive(Serialize)]
pub struct ChosenApp {
    name: String,
    path: String,
    /// Still present on disk.
    found: bool,
}

#[derive(Serialize)]
pub struct ChosenApps {
    supported: bool,
    apps: Vec<ChosenApp>,
}

/// Everything the user can choose from, running apps first.
#[tauri::command]
pub async fn list_apps() -> Result<AppList, String> {
    let apps = tauri::async_runtime::spawn_blocking(|| merge(os::installed(), os::running()))
        .await
        .map_err(|e| e.to_string())?;
    Ok(AppList { supported: os::SUPPORTED, apps })
}

/// Names for the chosen `paths`, and whether each still exists. Unlike
/// [`list_apps`] this is quick.
#[tauri::command]
pub async fn check_apps(paths: Vec<String>) -> Result<ChosenApps, String> {
    let apps = tauri::async_runtime::spawn_blocking(|| paths.into_iter().map(check).collect())
        .await
        .map_err(|e| e.to_string())?;
    Ok(ChosenApps { supported: os::SUPPORTED, apps })
}

/// Let the user pick a program that is not in the list. `None` = cancelled.
#[cfg(any(target_os = "macos", windows))]
#[tauri::command]
pub async fn pick_app(window: tauri::WebviewWindow) -> Result<Option<AppEntry>, String> {
    let (tx, rx) = tokio::sync::oneshot::channel();
    let parent = window.clone();
    // AppKit panels must be created on the main thread.
    window
        .run_on_main_thread(move || {
            let dialog = rfd::AsyncFileDialog::new().set_title("Choose an app").set_parent(&parent);
            #[cfg(target_os = "macos")]
            let dialog = dialog.set_directory("/Applications");
            #[cfg(windows)]
            let dialog = dialog.add_filter("Programs", &["exe"]);
            let _ = tx.send(dialog.pick_file());
        })
        .map_err(|e| e.to_string())?;
    let Some(file) = rx.await.map_err(|e| e.to_string())?.await else {
        return Ok(None);
    };
    let path = file.path().to_path_buf();
    tauri::async_runtime::spawn_blocking(move || {
        if is_self(&path) {
            return Err("EntroTunnel itself cannot be added".into());
        }
        if !os::is_program(&path) {
            return Err("that file is not an app or an executable".into());
        }
        Ok(Some(entry(os::display_name(&path), &path, false)))
    })
    .await
    .map_err(|e| e.to_string())?
}

#[cfg(not(any(target_os = "macos", windows)))]
#[tauri::command]
pub async fn pick_app() -> Result<Option<AppEntry>, String> {
    Err("not available on this OS".into())
}

fn entry(name: String, path: &Path, running: bool) -> AppEntry {
    AppEntry { name, path: path.to_string_lossy().into_owned(), running }
}

fn check(path: String) -> ChosenApp {
    let p = Path::new(&path);
    ChosenApp {
        name: os::display_name(p),
        // Not being allowed to look is not the same as being gone.
        found: os::exists(p),
        path,
    }
}

/// One entry per program, running ones first, then by name.
fn merge(installed: Vec<(String, PathBuf)>, running: Vec<PathBuf>) -> Vec<AppEntry> {
    let mut apps: HashMap<String, AppEntry> = HashMap::new();
    for (name, path) in installed {
        if !is_self(&path) {
            apps.entry(os::key(&path)).or_insert_with(|| entry(name, &path, false));
        }
    }
    for path in running {
        if !is_self(&path) {
            apps.entry(os::key(&path))
                .or_insert_with(|| entry(os::display_name(&path), &path, true))
                .running = true;
        }
    }
    let mut apps: Vec<_> = apps.into_values().collect();
    apps.sort_by_cached_key(|a| (!a.running, a.name.to_lowercase(), a.path.clone()));
    apps
}

fn is_self(path: &Path) -> bool {
    stem(path).to_lowercase().starts_with("entrotunnel")
}

fn stem(path: &Path) -> String {
    path.file_stem().unwrap_or(path.as_os_str()).to_string_lossy().into_owned()
}

#[cfg(target_os = "macos")]
mod os {
    use super::*;
    use objc2_foundation::{NSFileManager, NSString};

    pub const SUPPORTED: bool = true;

    pub fn installed() -> Vec<(String, PathBuf)> {
        let mut dirs = vec!["/Applications".into(), "/System/Applications".into()];
        dirs.extend(home().map(|h| h.join("Applications")));
        let mut bundles = Vec::new();
        for dir in dirs {
            find_bundles(&dir, true, &mut bundles);
        }
        bundles.into_iter().map(|p| (display_name(&p), p)).collect()
    }

    /// The `.app` bundles in `dir` and, if `deeper`, in its direct subfolders.
    fn find_bundles(dir: &Path, deeper: bool, out: &mut Vec<PathBuf>) {
        for path in std::fs::read_dir(dir).into_iter().flatten().flatten().map(|e| e.path()) {
            if !path.is_dir() {
                continue;
            }
            if is_bundle(&path) {
                // iPhone apps do not run from here; see `bundle_of`.
                if !path.join("Wrapper").exists() {
                    out.push(path);
                }
            } else if deeper {
                find_bundles(&path, false, out);
            }
        }
    }

    pub fn running() -> Vec<PathBuf> {
        let mut bundles: Vec<_> = pids().into_iter().filter_map(exe_of).filter_map(|p| bundle_of(&p)).collect();
        bundles.sort();
        bundles.dedup();
        bundles
    }

    fn pids() -> Vec<libc::pid_t> {
        // Room for processes started between the two calls.
        let count = unsafe { libc::proc_listallpids(std::ptr::null_mut(), 0) }.max(0) as usize + 64;
        let mut pids = vec![0 as libc::pid_t; count];
        let size = std::mem::size_of_val(&pids[..]) as libc::c_int;
        let n = unsafe { libc::proc_listallpids(pids.as_mut_ptr().cast(), size) };
        pids.truncate(n.max(0) as usize);
        pids
    }

    fn exe_of(pid: libc::pid_t) -> Option<PathBuf> {
        use std::os::unix::ffi::OsStringExt;
        let mut buf = vec![0u8; libc::PROC_PIDPATHINFO_MAXSIZE as usize];
        let n = unsafe { libc::proc_pidpath(pid, buf.as_mut_ptr().cast(), buf.len() as u32) };
        if n <= 0 {
            return None;
        }
        buf.truncate(n as usize);
        Some(std::ffi::OsString::from_vec(buf).into())
    }

    /// The outermost bundle `exe` runs from: helpers count as their app. None for
    /// parts of the OS, and for apps run from a random, temporary path
    /// (translocation, which includes all iPhone apps), which would not match next
    /// time.
    pub(super) fn bundle_of(exe: &Path) -> Option<PathBuf> {
        if exe.starts_with("/System/Library") || exe.starts_with("/private/var/folders") {
            return None;
        }
        exe.ancestors().skip(1).filter(|p| is_bundle(p)).last().map(Path::to_path_buf)
    }

    fn is_bundle(path: &Path) -> bool {
        path.extension().is_some_and(|e| e.eq_ignore_ascii_case("app"))
    }

    pub fn is_program(path: &Path) -> bool {
        use std::os::unix::fs::PermissionsExt;
        std::fs::metadata(path)
            .is_ok_and(|m| if m.is_dir() { is_bundle(path) } else { m.permissions().mode() & 0o111 != 0 })
    }

    /// The name Finder shows, in the user's language.
    pub fn display_name(path: &Path) -> String {
        // Elsewhere in the home folder, looking inside the bundle could raise a
        // privacy prompt (Downloads, Documents, ...).
        let private = home().is_some_and(|h| path.starts_with(&h) && !path.starts_with(h.join("Applications")));
        if private || !is_bundle(path) {
            return stem(path);
        }
        let name = NSFileManager::defaultManager()
            .displayNameAtPath(&NSString::from_str(&path.to_string_lossy()))
            .to_string();
        name.strip_suffix(".app").map(str::to_string).unwrap_or(name)
    }

    pub fn exists(path: &Path) -> bool {
        path.try_exists().unwrap_or(true)
    }

    /// Safari in /Applications is a link to where it really runs from.
    pub fn key(path: &Path) -> String {
        let real = path.canonicalize().unwrap_or_else(|_| path.to_path_buf());
        real.to_string_lossy().into_owned()
    }

    fn home() -> Option<PathBuf> {
        std::env::var_os("HOME").map(PathBuf::from)
    }
}

#[cfg(windows)]
mod os {
    use super::*;
    use std::os::windows::ffi::OsStringExt;
    use std::os::windows::process::CommandExt;
    use windows_sys::Win32::Foundation::{CloseHandle, INVALID_HANDLE_VALUE};
    use windows_sys::Win32::System::Diagnostics::ToolHelp::*;
    use windows_sys::Win32::System::Threading::{
        OpenProcess, QueryFullProcessImageNameW, PROCESS_NAME_WIN32, PROCESS_QUERY_LIMITED_INFORMATION,
    };

    pub const SUPPORTED: bool = true;

    const CREATE_NO_WINDOW: u32 = 0x0800_0000;

    /// Start Menu shortcuts as JSON. Written as raw bytes because the console
    /// encoding is the OEM code page.
    const SHORTCUTS: &str = r#"
$ErrorActionPreference = 'SilentlyContinue'
$shell = New-Object -ComObject WScript.Shell
$dirs = @('Programs', 'CommonPrograms' | ForEach-Object { [Environment]::GetFolderPath($_) } | Where-Object { $_ })
$found = @(Get-ChildItem -LiteralPath $dirs -Filter '*.lnk' -Recurse | ForEach-Object {
    $link = $shell.CreateShortcut($_.FullName)
    if ($link.TargetPath -like '*.exe') {
        [pscustomobject]@{ name = $_.BaseName; target = $link.TargetPath; args = $link.Arguments }
    }
})
$bytes = [Text.Encoding]::UTF8.GetBytes((ConvertTo-Json -InputObject $found -Compress))
[Console]::OpenStandardOutput().Write($bytes, 0, $bytes.Length)
"#;

    pub fn installed() -> Vec<(String, PathBuf)> {
        let mut cmd = std::process::Command::new("powershell");
        cmd.args(["-NoProfile", "-NonInteractive", "-Command", SHORTCUTS]).creation_flags(CREATE_NO_WINDOW);
        let json = output_within(cmd, std::time::Duration::from_secs(15)).unwrap_or_default();
        shortcut_apps(&json).into_iter().filter(|(_, p)| !is_system(p) && p.is_file()).collect()
    }

    pub fn running() -> Vec<PathBuf> {
        let mut found = Vec::new();
        unsafe {
            let snapshot = CreateToolhelp32Snapshot(TH32CS_SNAPPROCESS, 0);
            if snapshot == INVALID_HANDLE_VALUE {
                return found;
            }
            let mut process: PROCESSENTRY32W = std::mem::zeroed();
            process.dwSize = std::mem::size_of::<PROCESSENTRY32W>() as u32;
            let mut more = Process32FirstW(snapshot, &mut process);
            while more != 0 {
                found.extend(exe_of(process.th32ProcessID).filter(|p| is_program(p) && !is_system(p)));
                more = Process32NextW(snapshot, &mut process);
            }
            CloseHandle(snapshot);
        }
        found
    }

    unsafe fn exe_of(pid: u32) -> Option<PathBuf> {
        let process = OpenProcess(PROCESS_QUERY_LIMITED_INFORMATION, 0, pid);
        if process.is_null() {
            return None;
        }
        let mut buf = vec![0u16; 32768];
        let mut len = buf.len() as u32;
        let ok = QueryFullProcessImageNameW(process, PROCESS_NAME_WIN32, buf.as_mut_ptr(), &mut len);
        CloseHandle(process);
        (ok != 0).then(|| std::ffi::OsString::from_wide(&buf[..len as usize]).into())
    }

    fn is_system(path: &Path) -> bool {
        let root = std::env::var("SystemRoot").unwrap_or_else(|_| r"C:\Windows".into());
        Path::new(&key(path)).starts_with(root.to_lowercase())
    }

    pub fn is_program(path: &Path) -> bool {
        path.extension().is_some_and(|e| e.eq_ignore_ascii_case("exe")) && path.is_file()
    }

    pub fn display_name(path: &Path) -> String {
        stem(path)
    }

    pub fn key(path: &Path) -> String {
        entrotunnel_client::procs::windows_key(&path.to_string_lossy())
    }

    /// Whether the program is there, be it as another version of itself.
    pub fn exists(path: &Path) -> bool {
        if path.try_exists().unwrap_or(true) {
            return true;
        }
        // Discord\app-1.0.9013\Discord.exe
        let (Some(file), Some(versions)) = (path.file_name(), path.parent().and_then(Path::parent)) else {
            return false;
        };
        std::fs::read_dir(versions).into_iter().flatten().flatten().any(|e| {
            let other = e.path().join(file);
            key(&other) == key(path) && other.is_file()
        })
    }
}

#[cfg(not(any(target_os = "macos", windows)))]
mod os {
    use super::*;

    pub const SUPPORTED: bool = false;

    pub fn installed() -> Vec<(String, PathBuf)> {
        Vec::new()
    }
    pub fn running() -> Vec<PathBuf> {
        Vec::new()
    }
    pub fn display_name(path: &Path) -> String {
        stem(path)
    }
    pub fn key(path: &Path) -> String {
        path.to_string_lossy().into_owned()
    }
    pub fn exists(path: &Path) -> bool {
        path.exists()
    }
}

// ---- Windows shortcuts (free of Windows APIs, so tested everywhere) --------

#[cfg(any(windows, test))]
#[derive(serde::Deserialize)]
struct Shortcut {
    name: String,
    target: PathBuf,
    #[serde(default)]
    args: String,
}

/// The programs a JSON list of [`Shortcut`]s starts, without uninstallers.
#[cfg(any(windows, test))]
fn shortcut_apps(json: &[u8]) -> Vec<(String, PathBuf)> {
    serde_json::from_slice::<Vec<Shortcut>>(json)
        .unwrap_or_default()
        .into_iter()
        .filter(|s| !is_uninstaller(&s.name) && !is_uninstaller(&stem(&s.target)))
        .map(|s| {
            let path = squirrel_target(&s.target, &s.args).unwrap_or(s.target);
            (s.name, path)
        })
        .collect()
}

#[cfg(any(windows, test))]
fn is_uninstaller(name: &str) -> bool {
    let name = name.to_lowercase();
    // "unins000.exe" is Inno Setup's.
    name.starts_with("unins") || name.contains("uninstall") || name.contains("卸载")
}

/// Squirrel-packaged apps (Discord, ...) have shortcuts to
/// `Update.exe --processStart App.exe`, which starts the newest `app-*\App.exe`.
#[cfg(any(windows, test))]
fn squirrel_target(target: &Path, args: &str) -> Option<PathBuf> {
    if !stem(target).eq_ignore_ascii_case("update") {
        return None;
    }
    let (_, rest) = args.split_once("--processStart")?;
    let rest = rest.trim_start_matches([' ', '=']);
    let exe = match rest.strip_prefix('"') {
        Some(quoted) => quoted.split('"').next()?,
        None => rest.split(' ').next()?,
    };
    std::fs::read_dir(target.parent()?)
        .ok()?
        .flatten()
        .filter_map(|e| {
            let name = e.file_name().into_string().ok()?;
            let version: Vec<u64> = name.strip_prefix("app-")?.split('.').map(|n| n.parse().unwrap_or(0)).collect();
            Some((version, e.path().join(exe)))
        })
        .filter(|(_, path)| path.is_file())
        .max()
        .map(|(_, path)| path)
}

/// What `cmd` prints, or None (and it is killed) if that takes longer than `limit`.
#[cfg(any(windows, test))]
fn output_within(mut cmd: std::process::Command, limit: std::time::Duration) -> Option<Vec<u8>> {
    use std::io::Read;
    use std::process::Stdio;
    let mut child = cmd.stdin(Stdio::null()).stdout(Stdio::piped()).stderr(Stdio::null()).spawn().ok()?;
    let mut stdout = child.stdout.take()?;
    let (tx, rx) = std::sync::mpsc::channel();
    std::thread::spawn(move || {
        let mut out = Vec::new();
        let _ = tx.send(stdout.read_to_end(&mut out).ok().map(|_| out));
    });
    let out = rx.recv_timeout(limit).ok().flatten();
    if out.is_none() {
        let _ = child.kill();
    }
    let _ = child.wait();
    out
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn merges_running_into_installed() {
        let app = |name: &str| (name.to_string(), PathBuf::from(format!("/nowhere/{name}.app")));
        let list = merge(
            vec![app("zeta"), app("Beta"), app("alpha"), app("Beta"), app("EntroTunnel")],
            vec![app("zeta").1, app("other").1, app("other").1, app("entrotunnel-app").1],
        );
        let got: Vec<_> = list.iter().map(|a| (a.name.as_str(), a.running)).collect();
        assert_eq!(got, [("other", true), ("zeta", true), ("alpha", false), ("Beta", false)]);
    }

    #[test]
    fn reports_missing_apps() {
        let exe = std::env::current_exe().unwrap().to_string_lossy().into_owned();
        assert!(check(exe).found);
        let gone = check("/nowhere/Some App.app".into());
        assert!(!gone.found);
        assert_eq!(gone.name, "Some App");
    }

    #[test]
    fn reads_shortcuts() {
        let json = r#"[{"name":"微信","target":"/x/WeChat.exe","args":""},
            {"name":"Uninstall Foo","target":"/x/foo.exe","args":""},
            {"name":"Remove Bar","target":"/x/unins000.exe","args":""},
            {"name":"Baz","target":"/x/Update.exe","args":"--help"}]"#;
        let want = [("微信".to_string(), "/x/WeChat.exe".into()), ("Baz".to_string(), "/x/Update.exe".into())];
        assert_eq!(shortcut_apps(json.as_bytes()), want);
        assert!(shortcut_apps(b"").is_empty());
    }

    #[test]
    fn follows_squirrel_shortcuts() {
        let dir = std::env::temp_dir().join(format!("et-squirrel-{}", std::process::id()));
        for (version, exe) in [("app-1.0.9", "My App.exe"), ("app-1.0.10", "My App.exe"), ("app-1.0.11", "x.exe")] {
            std::fs::create_dir_all(dir.join(version)).unwrap();
            std::fs::write(dir.join(version).join(exe), "").unwrap();
        }
        let update = dir.join("Update.exe");
        let newest = Some(dir.join("app-1.0.10").join("My App.exe"));
        assert_eq!(squirrel_target(&update, r#"--processStart "My App.exe" --foo"#), newest);
        assert_eq!(squirrel_target(&update, "--processStart x.exe"), Some(dir.join("app-1.0.11").join("x.exe")));
        assert_eq!(squirrel_target(&update, "--processStart gone.exe"), None);
        assert_eq!(squirrel_target(&dir.join("other.exe"), "--processStart x.exe"), None);
        std::fs::remove_dir_all(dir).unwrap();
    }

    #[cfg(unix)]
    #[test]
    fn slow_commands_are_cut_off() {
        use std::process::Command;
        use std::time::{Duration, Instant};
        let mut echo = Command::new("echo");
        echo.arg("hi");
        assert_eq!(output_within(echo, Duration::from_secs(10)).as_deref(), Some(&b"hi\n"[..]));
        let mut sleep = Command::new("sleep");
        sleep.arg("30");
        let start = Instant::now();
        assert_eq!(output_within(sleep, Duration::from_millis(100)), None);
        assert!(start.elapsed() < Duration::from_secs(10));
    }

    #[cfg(target_os = "macos")]
    #[test]
    fn finds_the_outermost_bundle() {
        let of = |p: &str| os::bundle_of(Path::new(p)).map(|b| b.to_string_lossy().into_owned());
        let helper = "/Applications/A B.app/Contents/Frameworks/Helper.app/Contents/MacOS/Helper";
        assert_eq!(of(helper).as_deref(), Some("/Applications/A B.app"));
        assert_eq!(of("/usr/bin/ssh"), None);
        assert_eq!(of("/System/Library/CoreServices/Dock.app/Contents/MacOS/Dock"), None);
        assert_eq!(of("/private/var/folders/x/AppTranslocation/1/d/X.app/Contents/MacOS/X"), None);
    }

    /// Against the real machine; reports counts only.
    #[cfg(target_os = "macos")]
    #[test]
    fn lists_apps_on_this_mac() {
        let list = merge(os::installed(), os::running());
        let running = list.iter().filter(|a| a.running).count();
        println!("{} apps, {running} running", list.len());
        assert!(list.iter().any(|a| a.path == "/System/Applications/Calculator.app"));
        assert!(list.iter().any(|a| a.path == "/System/Applications/Utilities/Terminal.app"));
        assert!(list.iter().all(|a| !a.name.is_empty() && !a.name.ends_with(".app") && os::is_program(Path::new(&a.path))));
        assert!(list.iter().all(|a| !is_self(Path::new(&a.path))));
        let mut keys: Vec<_> = list.iter().map(|a| os::key(Path::new(&a.path))).collect();
        keys.sort();
        keys.dedup();
        assert_eq!(keys.len(), list.len());
    }
}
