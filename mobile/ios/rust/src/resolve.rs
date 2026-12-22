//! Name resolution with the system resolver.

use std::ffi::{CStr, CString};
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr};
use std::time::Duration;
use tokio::sync::Semaphore;
use tokio::task::JoinHandle;

/// `AI_UNUSABLE` from Apple's <netdb.h>; missing from the libc crate.
const AI_UNUSABLE: libc::c_int = 0x1000_0000;

/// Lookups for rules at a time, so that dead names cannot keep the server's own
/// name from being resolved.
pub const MAX_ROUTE_LOOKUPS: usize = 12;
static ROUTE_LOOKUPS: Semaphore = Semaphore::const_new(MAX_ROUTE_LOOKUPS);

#[derive(Clone, Copy, Debug)]
pub enum Purpose {
    /// Addresses to connect to on the current network.
    Dial,
    /// Addresses to route: of both families, even if the current network has only
    /// one, since the device can roam while the tunnel is up.
    Route,
}

/// Resolve `host`, a name or an address literal. Literals go to the resolver as
/// well: on IPv6-only (NAT64) networks it turns an IPv4 literal into an address
/// that can be reached there, which Rust's own lookup does not.
pub async fn resolve(host: &str, purpose: Purpose, timeout: Duration) -> Result<Vec<IpAddr>, String> {
    let name = CString::new(host).map_err(|_| "invalid host name".to_string())?;
    if timeout.is_zero() {
        return Err("name resolution timed out".into()); // a fast lookup could still win
    }
    let lookup = async {
        let permit = match purpose {
            Purpose::Dial => None,
            Purpose::Route => ROUTE_LOOKUPS.acquire().await.ok(),
        };
        let mut task = AbortOnDrop(tokio::task::spawn_blocking(move || {
            let _held_until_it_returns = permit;
            getaddrinfo(&name, purpose)
        }));
        (&mut task.0).await
    };
    match tokio::time::timeout(timeout, lookup).await {
        Ok(Ok(result)) => result,
        Ok(Err(e)) => Err(format!("resolver failed: {e}")),
        Err(_) => Err("name resolution timed out".into()),
    }
}

/// Keeps lookups that did not get a thread yet from piling up while DNS hangs.
struct AbortOnDrop<T>(JoinHandle<T>);

impl<T> Drop for AbortOnDrop<T> {
    fn drop(&mut self) {
        self.0.abort();
    }
}

fn getaddrinfo(name: &CStr, purpose: Purpose) -> Result<Vec<IpAddr>, String> {
    // SAFETY: `addrinfo` is plain data for which all zeroes is a valid value.
    let mut hints: libc::addrinfo = unsafe { std::mem::zeroed() };
    hints.ai_family = libc::AF_UNSPEC;
    hints.ai_socktype = libc::SOCK_STREAM;
    hints.ai_flags = match purpose {
        Purpose::Dial => libc::AI_DEFAULT,
        Purpose::Route => AI_UNUSABLE,
    };
    let mut list: *mut libc::addrinfo = std::ptr::null_mut();
    // SAFETY: `name` is NUL-terminated, `hints` is initialized, `list` is writable.
    let code = unsafe { libc::getaddrinfo(name.as_ptr(), std::ptr::null(), &hints, &mut list) };
    if code != 0 {
        // SAFETY: gai_strerror returns a static NUL-terminated string.
        let message = unsafe { CStr::from_ptr(libc::gai_strerror(code)) };
        return Err(message.to_string_lossy().into_owned());
    }
    let mut found = Vec::new();
    let mut item = list;
    while !item.is_null() {
        // SAFETY: `item` is a node of the list getaddrinfo returned, not yet freed,
        // and `ai_addr` points to a socket address of the type `ai_family` tells.
        unsafe {
            let info = &*item;
            let ip = match info.ai_family {
                _ if info.ai_addr.is_null() => None,
                libc::AF_INET => {
                    let a = &*info.ai_addr.cast::<libc::sockaddr_in>();
                    Some(IpAddr::V4(Ipv4Addr::from(u32::from_be(a.sin_addr.s_addr))))
                }
                libc::AF_INET6 => {
                    let a = &*info.ai_addr.cast::<libc::sockaddr_in6>();
                    Some(IpAddr::V6(Ipv6Addr::from(a.sin6_addr.s6_addr)).to_canonical())
                }
                _ => None,
            };
            if let Some(ip) = ip.filter(|ip| !found.contains(ip)) {
                found.push(ip);
            }
            item = info.ai_next;
        }
    }
    // SAFETY: `list` came from getaddrinfo and is freed exactly once.
    unsafe { libc::freeaddrinfo(list) };
    if found.is_empty() {
        return Err("no address found".into());
    }
    Ok(found)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[tokio::test]
    async fn literals_and_names() {
        let t = Duration::from_secs(5);
        for literal in ["203.0.113.7", "2001:db8::7"] {
            let ip: IpAddr = literal.parse().unwrap();
            assert_eq!(resolve(literal, Purpose::Route, t).await.unwrap(), [ip]);
        }
        let local = resolve("localhost", Purpose::Route, t).await.unwrap();
        assert!(local.contains(&IpAddr::V4(Ipv4Addr::LOCALHOST)));
        assert!(local.contains(&IpAddr::V6(Ipv6Addr::LOCALHOST)));
        assert!(resolve("bad\0name", Purpose::Dial, t).await.is_err());
        assert!(resolve("does-not-exist.invalid", Purpose::Dial, t).await.is_err());
    }
}
