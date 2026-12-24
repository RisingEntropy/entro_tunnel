//! Which program owns a local socket (macOS + Windows), for per-app split
//! tunnelling.

use std::net::SocketAddr;
use std::path::{Path, PathBuf};
use std::time::{Duration, Instant};

/// How long a socket table may answer for the sockets it lists.
const FRESH: Duration = Duration::from_millis(100);

#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum Proto {
    Tcp,
    Udp,
}

/// Socket → program lookup, with whatever short-lived caching it needs.
#[derive(Default)]
pub struct Owners {
    tcp: Option<Table>,
    udp: Option<Table>,
    programs: sys::Programs,
}

impl Owners {
    /// Executables answerable for the socket bound to `local`: the owning
    /// process first, then the program it acts for. Empty if unknown. Blocking.
    pub fn of(&mut self, proto: Proto, local: SocketAddr, remote: SocketAddr) -> Vec<PathBuf> {
        let (local, remote) = (canonical(local), canonical(remote));
        let table = match proto {
            Proto::Tcp => &mut self.tcp,
            Proto::Udp => &mut self.udp,
        };
        let mut pids = match table {
            Some(t) if t.at.elapsed() < FRESH => t.owners(proto, local, remote),
            _ => Vec::new(),
        };
        if pids.is_empty() {
            // Stamped before reading, so its age is never understated.
            let at = Instant::now();
            let socks = sys::sockets(proto);
            pids = table
                .insert(Table { at, socks })
                .owners(proto, local, remote);
        }

        // Sockets sharing a port (mDNS) are indistinguishable from here: only
        // name what all their owners agree on.
        let mut owners = pids.into_iter().map(|p| self.programs.of(p));
        let mut exes = owners.next().unwrap_or_default();
        for other in owners {
            exes.retain(|e| other.contains(e));
        }
        exes
    }
}

struct Table {
    at: Instant,
    socks: Vec<Sock>,
}

struct Sock {
    local: SocketAddr,
    /// Port 0 when unconnected (or not reported: Windows UDP).
    remote: SocketAddr,
    /// An IPv6 wildcard socket that also carries IPv4.
    dual: bool,
    pids: Pids,
}

/// The process a socket acts for, then the one using it; 0 = none.
type Pids = [u32; 2];

impl Table {
    /// Owners of the best-matching socket; several if equally good ones differ.
    fn owners(&self, proto: Proto, local: SocketAddr, remote: SocketAddr) -> Vec<Pids> {
        let mut best = 0;
        let mut pids = Vec::new();
        for s in &self.socks {
            let Some(rank) = s.rank(proto, local, remote) else {
                continue;
            };
            if rank > best {
                best = rank;
                pids.clear();
            }
            if rank == best && !pids.contains(&s.pids) {
                pids.push(s.pids);
            }
        }
        pids
    }
}

impl Sock {
    /// How well this socket explains a flow (higher is better, never 0).
    fn rank(&self, proto: Proto, local: SocketAddr, remote: SocketAddr) -> Option<u8> {
        if self.local.port() != local.port() {
            return None;
        }
        let bound = self.local.ip() == local.ip();
        let family = self.local.is_ipv4() == local.is_ipv4();
        if !bound && !(self.local.ip().is_unspecified() && (family || self.dual)) {
            return None;
        }
        let peer = if (self.remote.ip(), self.remote.port()) == (remote.ip(), remote.port()) {
            3
        } else if proto == Proto::Tcp {
            return None; // a listener, or another connection from this port
        } else if self.remote.port() == 0 {
            2
        } else {
            1 // reconnected since it sent the datagram
        };
        Some(peer * 4 + u8::from(bound) * 2 + u8::from(!self.dual))
    }
}

fn canonical(a: SocketAddr) -> SocketAddr {
    SocketAddr::new(a.ip().to_canonical(), a.port())
}

/// Whether executable `exe` belongs to the configured `app` (an executable, or
/// a macOS `.app` bundle).
#[cfg(target_os = "macos")]
pub fn matches(app: &str, exe: &Path) -> bool {
    let within = |app: &Path| {
        if app.extension().is_some_and(|e| e == "app") {
            exe.starts_with(app)
        } else {
            exe == app
        }
    };
    let app = Path::new(app);
    // The kernel reports real paths, and an entry may be a symlink (Safari,
    // Homebrew). Mounted volumes are left alone: a dead share would block.
    within(app)
        || (app.is_absolute()
            && !app.starts_with("/Volumes")
            && app.canonicalize().is_ok_and(|real| within(&real)))
}

/// Whether executable `exe` belongs to the configured `app` (an executable, or
/// a macOS `.app` bundle).
#[cfg(windows)]
pub fn matches(app: &str, exe: &Path) -> bool {
    windows_key(app) == windows_key(&exe.to_string_lossy())
}

/// A form of a Windows path that is equal for the same program. Self-updating apps
/// live in a folder named after their version, which is left out of it.
#[cfg(any(windows, test))]
pub fn windows_key(path: &str) -> String {
    let path = path.replace('/', r"\");
    let path = match path.strip_prefix(r"\\?\UNC\") {
        Some(share) => format!(r"\\{share}"),
        None => path.strip_prefix(r"\\?\").unwrap_or(&path).to_owned(),
    };
    let path = path.to_lowercase();
    let mut parts: Vec<String> = path.split('\\').map(str::to_owned).collect();
    for i in 0..parts.len() {
        // Discord\app-1.0.9013\Discord.exe
        let version = |v: &str| v.contains('.') && v.bytes().all(|b| b.is_ascii_digit() || b == b'.');
        if parts[i].strip_prefix("app-").is_some_and(version) {
            parts[i] = "app-*".into();
        }
        // WindowsApps\Vendor.App_1.2.3.0_x64__publisher\App.exe
        if i > 0 && parts[i - 1] == "windowsapps" {
            if let (Some((name, _)), Some((_, publisher))) = (parts[i].split_once('_'), parts[i].rsplit_once('_')) {
                parts[i] = format!("{name}_*_{publisher}");
            }
        }
    }
    parts.join(r"\")
}

#[cfg(target_os = "macos")]
mod sys {
    use super::{canonical, Pids, Proto, Sock};
    use std::ffi::{CStr, OsStr};
    use std::net::{IpAddr, Ipv4Addr, Ipv6Addr, SocketAddr};
    use std::os::unix::ffi::OsStrExt;
    use std::path::PathBuf;
    use std::ptr::null_mut;
    use std::sync::OnceLock;

    // Record kinds (xnu bsd/sys/socketvar.h).
    const XSO_SOCKET: u32 = 0x001;
    const XSO_INPCB: u32 = 0x010;

    pub fn sockets(proto: Proto) -> Vec<Sock> {
        parse(&pcblist(match proto {
            Proto::Tcp => c"net.inet.tcp.pcblist_n",
            Proto::Udp => c"net.inet.udp.pcblist_n",
        }))
    }

    fn pcblist(name: &CStr) -> Vec<u8> {
        // The size asked for includes slack; retry if sockets outgrow it still.
        for _ in 0..4 {
            let mut len = 0;
            // SAFETY: a null buffer only queries the size.
            let r =
                unsafe { libc::sysctlbyname(name.as_ptr(), null_mut(), &mut len, null_mut(), 0) };
            if r != 0 {
                break;
            }
            let mut buf = vec![0u8; len];
            // SAFETY: `buf` has room for `len` bytes.
            let r = unsafe {
                libc::sysctlbyname(
                    name.as_ptr(),
                    buf.as_mut_ptr().cast(),
                    &mut len,
                    null_mut(),
                    0,
                )
            };
            if r == 0 {
                buf.truncate(len);
                return buf;
            }
        }
        Vec::new()
    }

    /// An `xinpgen` header, then for each socket a run of records, each led by
    /// its length and kind and padded to 8 bytes: `xinpcb_n`, `xsocket_n`, … A
    /// second `xinpgen` ends the list. Field offsets are those of xnu's
    /// 4-byte-packed structs.
    pub(super) fn parse(buf: &[u8]) -> Vec<Sock> {
        fn at<const N: usize>(rec: &[u8], off: usize) -> Option<[u8; N]> {
            rec.get(off..off + N)?.try_into().ok()
        }
        let long = |rec: &[u8], off| at(rec, off).map(u32::from_ne_bytes);
        let addr = |rec: &[u8], v6: bool, ip: usize, port: usize| {
            let ip = if v6 {
                IpAddr::from(Ipv6Addr::from(at::<16>(rec, ip)?))
            } else {
                IpAddr::from(Ipv4Addr::from(at::<4>(rec, ip + 12)?))
            };
            let port = u16::from_be_bytes(at(rec, port)?);
            Some(canonical(SocketAddr::new(ip, port)))
        };
        let inpcb = |rec: &[u8]| {
            let vflag = *rec.get(44)?;
            let v6 = vflag & 2 != 0;
            let (remote, local) = (addr(rec, v6, 48, 16)?, addr(rec, v6, 64, 18)?);
            Some((local, remote, vflag & 3 == 3))
        };

        let mut socks = Vec::new();
        let mut pcb = None;
        let mut rest = buf;
        let header = long(rest, 0).unwrap_or(0) as usize;
        let mut len = header;
        while len >= 8 {
            rest = rest.get(len.next_multiple_of(8)..).unwrap_or_default();
            len = long(rest, 0).unwrap_or(0) as usize;
            let Some(rec) = rest.get(..len).filter(|_| len > header) else {
                break;
            };
            match long(rec, 4) {
                Some(XSO_INPCB) => pcb = inpcb(rec),
                Some(XSO_SOCKET) => {
                    let pids = long(rec, 72).zip(long(rec, 68)); // so_e_pid, so_last_pid
                    if let (Some((local, remote, dual)), Some(pids)) = (pcb.take(), pids) {
                        socks.push(Sock {
                            local,
                            remote,
                            dual,
                            pids: pids.into(),
                        });
                    }
                }
                _ => {}
            }
        }
        socks
    }

    /// Nothing is cached: asking the kernel takes microseconds.
    #[derive(Default)]
    pub struct Programs;

    impl Programs {
        pub fn of(&mut self, pids: Pids) -> Vec<PathBuf> {
            let mut exes = Vec::new();
            let answerable = pids
                .into_iter()
                .chain(pids.into_iter().filter_map(responsible));
            for exe in answerable.filter_map(path) {
                if !exes.contains(&exe) {
                    exes.push(exe);
                }
            }
            exes
        }
    }

    fn path(pid: u32) -> Option<PathBuf> {
        let mut buf = [0u8; libc::PROC_PIDPATHINFO_MAXSIZE as usize];
        // SAFETY: the buffer's size is passed along; the length is returned.
        let n =
            unsafe { libc::proc_pidpath(pid as i32, buf.as_mut_ptr().cast(), buf.len() as u32) };
        let path = buf.get(..usize::try_from(n).ok()?)?;
        (pid != 0 && n > 0).then(|| OsStr::from_bytes(path).into())
    }

    /// The app macOS holds responsible for a process (what privacy prompts
    /// name): Safari for its WebKit networking process, say. Private API.
    fn responsible(pid: u32) -> Option<u32> {
        type Lookup = unsafe extern "C" fn(libc::pid_t) -> libc::pid_t;
        static LOOKUP: OnceLock<Option<Lookup>> = OnceLock::new();
        let lookup = (*LOOKUP.get_or_init(|| {
            let name = c"responsibility_get_pid_responsible_for_pid";
            // SAFETY: if present, the symbol has this signature.
            unsafe {
                let sym = libc::dlsym(libc::RTLD_DEFAULT, name.as_ptr());
                std::mem::transmute::<*mut libc::c_void, Option<Lookup>>(sym)
            }
        }))?;
        if pid == 0 {
            return None;
        }
        // SAFETY: takes and returns plain integers; negative on failure.
        u32::try_from(unsafe { lookup(pid as i32) }).ok()
    }
}

#[cfg(windows)]
mod sys {
    use super::{canonical, Pids, Proto, Sock};
    use std::collections::HashMap;
    use std::ffi::OsString;
    use std::mem::{size_of, zeroed};
    use std::net::{IpAddr, SocketAddr};
    use std::os::windows::ffi::OsStringExt;
    use std::path::{Path, PathBuf};
    use windows_sys::Win32::Foundation::{
        CloseHandle, ERROR_INSUFFICIENT_BUFFER, FILETIME, HANDLE, INVALID_HANDLE_VALUE, NO_ERROR,
    };
    use windows_sys::Win32::NetworkManagement::IpHelper::*;
    use windows_sys::Win32::Networking::WinSock::{AF_INET, AF_INET6};
    use windows_sys::Win32::System::Diagnostics::ToolHelp::*;
    use windows_sys::Win32::System::Threading::{
        GetProcessTimes, OpenProcess, QueryFullProcessImageNameW, PROCESS_NAME_WIN32,
        PROCESS_QUERY_LIMITED_INFORMATION,
    };

    pub fn sockets(proto: Proto) -> Vec<Sock> {
        let mut socks = Vec::new();
        let mut add = |local: (IpAddr, u32), remote: (IpAddr, u32), pid| {
            // Ports are in network order in the low half.
            let addr = |(ip, port): (IpAddr, u32)| {
                canonical(SocketAddr::new(ip, u16::from_be(port as u16)))
            };
            let (local, remote) = (addr(local), addr(remote));
            // Not reported, so an IPv6 wildcard is taken to be dual-stack; an
            // IPv4 socket on the same port outranks it.
            let dual = local.is_ipv6() && local.ip().is_unspecified();
            socks.push(Sock {
                local,
                remote,
                dual,
                pids: [pid, 0],
            });
        };
        // Addresses are in network order in memory.
        let v4 = |ip: u32| IpAddr::from(ip.to_ne_bytes());
        match proto {
            Proto::Tcp => {
                for r in rows::<MIB_TCPROW_OWNER_PID>(&table(proto, AF_INET)) {
                    let remote = (v4(r.dwRemoteAddr), r.dwRemotePort);
                    add((v4(r.dwLocalAddr), r.dwLocalPort), remote, r.dwOwningPid);
                }
                for r in rows::<MIB_TCP6ROW_OWNER_PID>(&table(proto, AF_INET6)) {
                    let remote = (r.ucRemoteAddr.into(), r.dwRemotePort);
                    add((r.ucLocalAddr.into(), r.dwLocalPort), remote, r.dwOwningPid);
                }
            }
            Proto::Udp => {
                for r in rows::<MIB_UDPROW_OWNER_PID>(&table(proto, AF_INET)) {
                    add(
                        (v4(r.dwLocalAddr), r.dwLocalPort),
                        (v4(0), 0),
                        r.dwOwningPid,
                    );
                }
                for r in rows::<MIB_UDP6ROW_OWNER_PID>(&table(proto, AF_INET6)) {
                    add(
                        (r.ucLocalAddr.into(), r.dwLocalPort),
                        (v4(0), 0),
                        r.dwOwningPid,
                    );
                }
            }
        }
        socks
    }

    /// A `MIB_*TABLE_OWNER_PID`, in words because it is 4-byte aligned.
    fn table(proto: Proto, family: u16) -> Vec<u32> {
        let mut len = 16 * 1024u32;
        for _ in 0..4 {
            let mut buf = vec![0u32; len.div_ceil(4) as usize];
            let (ptr, family) = (buf.as_mut_ptr().cast(), family.into());
            // SAFETY: `buf` has room for `len` bytes.
            let r = unsafe {
                match proto {
                    Proto::Tcp => {
                        GetExtendedTcpTable(ptr, &mut len, 0, family, TCP_TABLE_OWNER_PID_ALL, 0)
                    }
                    Proto::Udp => {
                        GetExtendedUdpTable(ptr, &mut len, 0, family, UDP_TABLE_OWNER_PID, 0)
                    }
                }
            };
            match r {
                NO_ERROR => return buf,
                // `len` is now what it takes; leave room for new sockets.
                ERROR_INSUFFICIENT_BUFFER => len += len / 8 + 1024,
                _ => break,
            }
        }
        Vec::new()
    }

    /// The rows after a table's leading count. `T` must be the table's row type.
    fn rows<T: Copy>(table: &[u32]) -> impl Iterator<Item = T> + '_ {
        let (count, body) = table.split_first().unwrap_or((&0, &[]));
        body.chunks_exact(size_of::<T>() / 4)
            .take(*count as usize)
            // SAFETY: the chunk is the size of `T`, a struct of integers.
            .map(|row| unsafe { row.as_ptr().cast::<T>().read_unaligned() })
    }

    /// Programs by process id, each with the creation time that tells it from a
    /// later process given the same id.
    #[derive(Default)]
    pub struct Programs(HashMap<u32, (u64, Vec<PathBuf>)>);

    impl Programs {
        pub fn of(&mut self, [pid, _]: Pids) -> Vec<PathBuf> {
            let Some(owner) = Process::open(pid) else {
                return Vec::new();
            };
            if let Some((_, exes)) = self.0.get(&pid).filter(|(t, _)| *t == owner.created) {
                return exes.clone();
            }
            let Some(exe) = owner.path() else {
                return Vec::new();
            };
            let mut exes = vec![exe];
            ancestors(pid, owner.created, &mut exes);
            if self.0.len() >= 1024 {
                self.0.clear();
            }
            self.0.insert(pid, (owner.created, exes.clone()));
            exes
        }
    }

    /// Append the programs `pid` was started by, as far as they are the same
    /// product: `Steam\steam.exe` answers for `Steam\bin\steamwebhelper.exe`, but
    /// not for the browser it opened a link in. Up to the shell or service manager,
    /// which start everything.
    fn ancestors(mut pid: u32, mut created: u64, exes: &mut Vec<PathBuf>) {
        let parents = parents();
        for _ in 0..16 {
            let Some(parent) = parents.get(&pid).and_then(|p| Process::open(*p)) else {
                return;
            };
            // Parent ids outlive the parent: a younger process merely reuses it.
            if parent.created > created {
                return;
            }
            let Some(exe) = parent.path().filter(|e| !starts_everything(e)) else {
                return;
            };
            if !exes.contains(&exe) && same_product(&exes[0], &exe) {
                exes.push(exe);
            }
            (pid, created) = (parents[&pid], parent.created);
        }
    }

    /// Whether `exe` is installed in or below the folder of `starter`.
    pub(super) fn same_product(exe: &Path, starter: &Path) -> bool {
        starter.parent().is_some_and(|dir| dir.parent().is_some() && exe.starts_with(dir))
    }

    fn starts_everything(exe: &Path) -> bool {
        const NAMES: [&str; 11] = [
            "explorer.exe",
            "services.exe",
            "svchost.exe",
            "sihost.exe",
            "taskhostw.exe",
            "userinit.exe",
            "winlogon.exe",
            "wininit.exe",
            "csrss.exe",
            "smss.exe",
            "lsass.exe",
        ];
        exe.file_name()
            .is_some_and(|n| NAMES.iter().any(|s| n.eq_ignore_ascii_case(s)))
    }

    /// Every process's parent id.
    fn parents() -> HashMap<u32, u32> {
        let mut map = HashMap::new();
        // SAFETY: the entry is plain data with its size set as the API requires.
        unsafe {
            let snap = CreateToolhelp32Snapshot(TH32CS_SNAPPROCESS, 0);
            if snap == INVALID_HANDLE_VALUE {
                return map;
            }
            let mut e: PROCESSENTRY32W = zeroed();
            e.dwSize = size_of::<PROCESSENTRY32W>() as u32;
            let mut more = Process32FirstW(snap, &mut e);
            while more != 0 {
                map.insert(e.th32ProcessID, e.th32ParentProcessID);
                more = Process32NextW(snap, &mut e);
            }
            CloseHandle(snap);
        }
        map
    }

    struct Process {
        handle: HANDLE,
        created: u64,
    }

    impl Process {
        fn open(pid: u32) -> Option<Self> {
            // SAFETY: the handle is checked before use and closed on drop.
            unsafe {
                let handle = OpenProcess(PROCESS_QUERY_LIMITED_INFORMATION, 0, pid);
                if handle.is_null() {
                    return None;
                }
                let mut process = Self { handle, created: 0 };
                let [mut created, mut exited, mut kernel, mut user]: [FILETIME; 4] = zeroed();
                if GetProcessTimes(handle, &mut created, &mut exited, &mut kernel, &mut user) == 0 {
                    return None;
                }
                process.created =
                    u64::from(created.dwHighDateTime) << 32 | u64::from(created.dwLowDateTime);
                Some(process)
            }
        }

        fn path(&self) -> Option<PathBuf> {
            let mut buf = [0u16; 2048];
            let mut len = buf.len() as u32;
            // SAFETY: `len` is the buffer's size; it becomes the path's length.
            let ok = unsafe {
                QueryFullProcessImageNameW(
                    self.handle,
                    PROCESS_NAME_WIN32,
                    buf.as_mut_ptr(),
                    &mut len,
                )
            };
            (ok != 0).then(|| OsString::from_wide(&buf[..len as usize]).into())
        }
    }

    impl Drop for Process {
        fn drop(&mut self) {
            // SAFETY: opened in `open`, closed once.
            unsafe { CloseHandle(self.handle) };
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use socket2::{Domain, Socket, Type};
    use std::net::{TcpListener, TcpStream, UdpSocket};

    #[track_caller]
    fn assert_ours(exes: &[PathBuf]) {
        let me = std::env::current_exe().unwrap();
        let first = exes.first().expect("no owner found");
        assert!(matches(me.to_str().unwrap(), first), "{exes:?}");
    }

    fn sock(local: &str, remote: &str, dual: bool, pid: u32) -> Sock {
        Sock {
            local: local.parse().unwrap(),
            remote: remote.parse().unwrap(),
            dual,
            pids: [pid, 0],
        }
    }

    #[test]
    fn procs_best_socket_wins() {
        let table = Table {
            at: Instant::now(),
            socks: vec![
                sock("0.0.0.0:53", "0.0.0.0:0", false, 1),
                sock("[::]:53", "[::]:0", true, 2),
                sock("10.0.0.2:53", "0.0.0.0:0", false, 3),
                sock("10.0.0.2:53", "1.1.1.1:443", false, 4),
                sock("0.0.0.0:5353", "0.0.0.0:0", false, 5),
                sock("0.0.0.0:5353", "0.0.0.0:0", false, 6),
                sock("[::]:99", "[::]:0", false, 7),
            ],
        };
        let of = |proto, local: &str, remote: &str| -> Vec<u32> {
            let pids = table.owners(proto, local.parse().unwrap(), remote.parse().unwrap());
            pids.into_iter().map(|p| p[0]).collect()
        };
        assert_eq!(of(Proto::Udp, "10.0.0.2:53", "1.1.1.1:443"), [4]);
        assert_eq!(of(Proto::Udp, "10.0.0.2:53", "9.9.9.9:443"), [3]);
        assert_eq!(of(Proto::Udp, "10.0.0.3:53", "9.9.9.9:443"), [1]);
        assert_eq!(of(Proto::Udp, "[fd00::1]:53", "[fd00::2]:443"), [2]);
        assert_eq!(of(Proto::Udp, "10.0.0.2:5353", "224.0.0.251:5353"), [5, 6]);
        assert!(of(Proto::Udp, "10.0.0.2:99", "9.9.9.9:443").is_empty());
        assert_eq!(of(Proto::Tcp, "10.0.0.2:53", "1.1.1.1:443"), [4]);
        assert!(of(Proto::Tcp, "10.0.0.2:53", "9.9.9.9:443").is_empty());
    }

    #[test]
    fn procs_finds_tcp() {
        let mut owners = Owners::default();
        for host in ["127.0.0.1:0", "[::1]:0"] {
            let server = TcpListener::bind(host).unwrap();
            let client = TcpStream::connect(server.local_addr().unwrap()).unwrap();
            let (local, remote) = (client.local_addr().unwrap(), client.peer_addr().unwrap());
            assert_ours(&owners.of(Proto::Tcp, local, remote));
            // The listener is not an owner of flows it has not accepted.
            let stranger = SocketAddr::new(local.ip(), 9);
            assert!(owners.of(Proto::Tcp, remote, stranger).is_empty());
        }
    }

    /// Connections still waiting for the SYN's answer, as they are when asked
    /// about: macOS leaves them so once the listener's backlog is full.
    #[cfg(target_os = "macos")]
    #[test]
    fn procs_finds_connecting_tcp() {
        // IPv4 over a dual-stack socket as well as natively.
        for (domain, host) in [
            (Domain::IPV4, "127.0.0.1"),
            (Domain::IPV6, "::ffff:127.0.0.1"),
        ] {
            let server = Socket::new(Domain::IPV4, Type::STREAM, None).unwrap();
            server
                .bind(&"127.0.0.1:0".parse::<SocketAddr>().unwrap().into())
                .unwrap();
            server.listen(1).unwrap();
            let port = server.local_addr().unwrap().as_socket().unwrap().port();
            let remote = SocketAddr::new(host.parse().unwrap(), port);
            let clients: Vec<_> = (0..8)
                .map(|_| {
                    let s = Socket::new(domain, Type::STREAM, None).unwrap();
                    s.set_nonblocking(true).unwrap();
                    let _ = s.connect(&remote.into());
                    s
                })
                .collect();
            assert!(
                clients.iter().any(|s| s.peer_addr().is_err()),
                "none left connecting"
            );
            let mut owners = Owners::default();
            for s in &clients {
                let local = s.local_addr().unwrap().as_socket().unwrap();
                assert_ours(&owners.of(Proto::Tcp, canonical(local), canonical(remote)));
            }
        }
    }

    #[test]
    fn procs_finds_udp() {
        let mut owners = Owners::default();
        let sink = UdpSocket::bind("127.0.0.1:0").unwrap();
        let remote = sink.local_addr().unwrap();

        let v4 = UdpSocket::bind("0.0.0.0:0").unwrap();
        v4.send_to(b"x", remote).unwrap();
        let local = SocketAddr::new(remote.ip(), v4.local_addr().unwrap().port());
        assert_ours(&owners.of(Proto::Udp, local, remote));

        let dual = Socket::new(Domain::IPV6, Type::DGRAM, None).unwrap();
        dual.set_only_v6(false).unwrap();
        dual.bind(&"[::]:0".parse::<SocketAddr>().unwrap().into())
            .unwrap();
        let mapped: SocketAddr = format!("[::ffff:127.0.0.1]:{}", remote.port())
            .parse()
            .unwrap();
        dual.send_to(b"x", &mapped.into()).unwrap();
        let port = dual.local_addr().unwrap().as_socket().unwrap().port();
        assert_ours(&owners.of(Proto::Udp, SocketAddr::new(remote.ip(), port), remote));
        let v6 = |port| SocketAddr::new("::1".parse().unwrap(), port);
        assert_ours(&owners.of(Proto::Udp, v6(port), v6(9)));
    }

    #[test]
    fn procs_unknown_port_is_empty() {
        let mut owners = Owners::default();
        let remote = "127.0.0.1:9".parse().unwrap();
        let local = "127.0.0.1:1".parse().unwrap();
        assert!(owners.of(Proto::Udp, local, remote).is_empty());
        assert!(owners.of(Proto::Tcp, local, remote).is_empty());
    }

    #[test]
    fn procs_timing() {
        let remote = "127.0.0.1:9".parse().unwrap();
        let mut owners = Owners::default();
        let mut time = |what: &str, socks: &[UdpSocket]| {
            let mut took: Vec<_> = socks
                .iter()
                .map(|s| {
                    let start = Instant::now();
                    assert_ours(&owners.of(Proto::Udp, s.local_addr().unwrap(), remote));
                    start.elapsed()
                })
                .collect();
            took.sort();
            println!(
                "{what}: median {:?}, max {:?}",
                took[took.len() / 2],
                took[took.len() - 1]
            );
        };
        let open = || UdpSocket::bind("127.0.0.1:0").unwrap();
        let socks: Vec<_> = (0..200).map(|_| open()).collect();
        time("one table", &socks);
        for _ in 0..3 {
            time("new socket, new table", &[open()]);
        }

        let exe = std::env::current_exe().unwrap();
        let start = Instant::now();
        for _ in 0..1000 {
            std::hint::black_box(matches("/Applications/Safari.app", &exe));
        }
        println!("matches: {:?}", start.elapsed() / 1000);
    }

    #[cfg(target_os = "macos")]
    #[test]
    fn procs_matches_macos() {
        let exe = Path::new("/A/Foo.app/Contents/Frameworks/H.app/Contents/MacOS/H");
        assert!(matches("/A/Foo.app", exe));
        assert!(matches("/A/Foo.app/", exe));
        assert!(!matches("/A/Foo.app", Path::new("/A/Foo.app2/x")));
        assert!(!matches("/A/Fo.app", exe));
        assert!(!matches("/A", exe));
        assert!(!matches("", exe));
        assert!(matches("/usr/bin/curl", Path::new("/usr/bin/curl")));
        assert!(!matches("/usr/bin/curl", Path::new("/usr/bin/curl2")));
        // Symlinks: /var is one.
        let dir = std::env::temp_dir();
        assert!(matches(dir.to_str().unwrap(), &dir.canonicalize().unwrap()));
    }

    #[cfg(target_os = "macos")]
    #[test]
    fn procs_parse_survives_garbage() {
        let mut buf = vec![0u8; 24];
        buf[0] = 24;
        assert!(sys::parse(&buf).is_empty());
        for len in [0u32, 1, 8, 25, 30, 72, 1000, u32::MAX] {
            for kind in [1u32, 0x10] {
                let mut b = buf.clone();
                b.extend(len.to_ne_bytes());
                b.extend(kind.to_ne_bytes());
                b.extend([0xff; 90]);
                for cut in 0..=b.len() {
                    assert!(sys::parse(&b[..cut]).is_empty());
                }
            }
        }
        assert!(sys::parse(&[0xff; 64]).is_empty());
    }

    #[test]
    fn procs_windows_paths() {
        let key = windows_key(r"C:\Program Files\Foo\foo.exe");
        assert_eq!(key, windows_key("c:/program files/foo/FOO.EXE"));
        assert_eq!(key, windows_key(r"\\?\C:\Program Files\Foo\foo.exe"));
        assert_ne!(key, windows_key(r"C:\Program Files\Foo\foo.exe2"));
        assert_eq!(
            windows_key(r"\\?\UNC\nas\x.exe"),
            windows_key(r"\\NAS\x.exe")
        );
        let same = |a: &str, b: &str| windows_key(a) == windows_key(b);
        assert!(same(r"C:\D\app-1.0.9013\D.exe", r"C:\D\app-1.0.9014\D.exe"));
        assert!(!same(r"C:\D\app-1.0.9013\D.exe", r"C:\D\app-data\D.exe"));
        let store = |v: &str| format!(r"C:\Program Files\WindowsApps\{v}\App.exe");
        assert!(same(&store("V.App_1.2.3.0_x64__8wek"), &store("V.App_1.3.0.0_x64__8wek")));
        assert!(!same(&store("V.App_1.2.3.0_x64__8wek"), &store("V.App_1.2.3.0_x64__evil")));
        assert!(!same(&store("V.App_1.2.3.0_x64__8wek"), &store("V.Other_1.2.3.0_x64__8wek")));
    }

    #[cfg(windows)]
    #[test]
    fn procs_starter_answers_only_for_its_own_product() {
        use std::process::{Command, Stdio};
        let same = |exe: &str, starter: &str| sys::same_product(Path::new(exe), Path::new(starter));
        assert!(same(r"C:\Steam\bin\web.exe", r"C:\Steam\steam.exe"));
        assert!(!same(r"C:\Chrome\chrome.exe", r"C:\Slack\slack.exe"));
        assert!(!same(r"C:\Chrome\chrome.exe", r"C:\portable.exe"));

        // A real child: we started it, but it is no part of us. Waits for input
        // until dropped.
        let mut child = Command::new("cmd.exe")
            .stdin(Stdio::piped())
            .stdout(Stdio::null())
            .spawn()
            .unwrap();
        let mut programs = sys::Programs::default();
        let exes = programs.of([child.id(), 0]);
        let cached = programs.of([child.id(), 0]);
        child.kill().unwrap();
        child.wait().unwrap();
        assert!(exes[0].ends_with("cmd.exe"), "{exes:?}");
        let me = std::env::current_exe().unwrap();
        assert!(!exes.iter().any(|e| matches(me.to_str().unwrap(), e)), "{exes:?}");
        assert_eq!(exes, cached);
    }
}
