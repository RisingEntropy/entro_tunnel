//! The `VpnService` TUN file descriptor, plus the small amount of raw-packet
//! handling the Android side needs.

use entrotunnel_core::{Error, Result};
use std::net::{Ipv4Addr, Ipv6Addr};
use std::os::unix::io::{AsRawFd, OwnedFd};
use tokio::io::{unix::AsyncFd, Interest};

/// An OWNED TUN fd. Kotlin hands ownership over with `detachFd()`, so the fd is
/// closed exactly once — here, when the last user drops it. Closing it is what
/// makes Android tear the VPN interface down.
pub struct Tun(AsyncFd<OwnedFd>);

fn last_err() -> std::io::Error {
    std::io::Error::last_os_error()
}

impl Tun {
    /// Must be called within a Tokio runtime context.
    pub fn new(fd: OwnedFd) -> Result<Self> {
        let raw = fd.as_raw_fd();
        // SAFETY: plain fcntl on an fd we own.
        unsafe {
            let flags = libc::fcntl(raw, libc::F_GETFL);
            if flags < 0 || libc::fcntl(raw, libc::F_SETFL, flags | libc::O_NONBLOCK) < 0 {
                return Err(Error::Io(last_err()));
            }
        }
        Ok(Tun(AsyncFd::new(fd)?))
    }

    /// Read one IP packet.
    pub async fn read(&self, buf: &mut [u8]) -> Result<usize> {
        loop {
            // A TUN whose device was removed reports only an error condition.
            let mut guard = self.0.ready(Interest::READABLE | Interest::ERROR).await?;
            let error = guard.ready().is_error();
            let res = guard.try_io(|fd| {
                // SAFETY: `buf` is valid for `buf.len()` bytes; the fd is owned.
                let n = unsafe { libc::read(fd.as_raw_fd(), buf.as_mut_ptr().cast(), buf.len()) };
                if n < 0 { Err(last_err()) } else { Ok(n as usize) }
            });
            match res {
                Ok(Err(e)) if e.kind() == std::io::ErrorKind::Interrupted => continue,
                Ok(Ok(0)) => return Err(Error::Closed),
                Ok(r) => return Ok(r?),
                Err(_would_block) if error => return Err(Error::Closed),
                Err(_would_block) => continue,
            }
        }
    }

    /// Write one IP packet.
    pub async fn write(&self, pkt: &[u8]) -> Result<()> {
        loop {
            let mut guard = self.0.writable().await?;
            let res = guard.try_io(|fd| {
                // SAFETY: `pkt` is valid for `pkt.len()` bytes; the fd is owned.
                let n = unsafe { libc::write(fd.as_raw_fd(), pkt.as_ptr().cast(), pkt.len()) };
                if n < 0 { Err(last_err()) } else { Ok(()) }
            });
            match res {
                Ok(Err(e)) if e.kind() == std::io::ErrorKind::Interrupted => continue,
                Ok(r) => return Ok(r?),
                Err(_would_block) => continue,
            }
        }
    }
}

pub fn is_ipv6(pkt: &[u8]) -> bool {
    pkt.first().is_some_and(|b| b >> 4 == 6)
}

/// Build the ICMPv6 "destination unreachable, no route" answer to `pkt`.
///
/// Used when an IPv6 packet reaches the TUN but the server has no IPv6: it must
/// not leave the phone outside the tunnel, and answering (rather than silently
/// dropping) makes apps fall back to IPv4 at once instead of timing out.
/// Returns `None` for packets that must not be answered (RFC 4443 §2.4 e).
pub fn icmp6_unreachable(pkt: &[u8]) -> Option<Vec<u8>> {
    const MAX: usize = 1280; // never exceed the IPv6 minimum MTU
    if pkt.len() < 40 || !is_ipv6(pkt) {
        return None;
    }
    let src = Ipv6Addr::from(<[u8; 16]>::try_from(&pkt[8..24]).ok()?);
    let dst = Ipv6Addr::from(<[u8; 16]>::try_from(&pkt[24..40]).ok()?);
    if src.is_unspecified() || src.is_multicast() || dst.is_multicast() {
        return None;
    }
    // Never answer an ICMPv6 error message (types 0–127).
    if pkt[6] == 58 && pkt.get(40).is_none_or(|t| *t < 128) {
        return None;
    }
    let quoted = &pkt[..pkt.len().min(MAX - 48)];
    let len = 8 + quoted.len();
    let mut out = Vec::with_capacity(40 + len);
    out.extend_from_slice(&[0x60, 0, 0, 0]);
    out.extend_from_slice(&(len as u16).to_be_bytes());
    out.extend_from_slice(&[58, 64]);
    out.extend_from_slice(&pkt[24..40]); // from the address the app was calling
    out.extend_from_slice(&pkt[8..24]);
    out.extend_from_slice(&[1, 0, 0, 0, 0, 0, 0, 0]); // type 1, code 0, csum 0
    out.extend_from_slice(quoted);
    let csum = icmp6_checksum(&out);
    out[42..44].copy_from_slice(&csum.to_be_bytes());
    Some(out)
}

/// Checksum over the ICMPv6 payload + pseudo-header of a full IPv6 packet.
fn icmp6_checksum(pkt: &[u8]) -> u16 {
    let payload = &pkt[40..];
    checksum(payload.len() as u32 + 58, &[&pkt[8..40], payload])
}

/// The Internet checksum (RFC 1071) over `parts`, each of even length but the last.
fn checksum(mut sum: u32, parts: &[&[u8]]) -> u16 {
    for c in parts.iter().flat_map(|p| p.chunks(2)) {
        sum += u16::from_be_bytes([c[0], *c.get(1).unwrap_or(&0)]) as u32;
    }
    while sum >> 16 != 0 {
        sum = (sum & 0xffff) + (sum >> 16);
    }
    !(sum as u16)
}

/// Marks our own pings, so that their replies are never mistaken for an app's.
const ECHO_TAG: &[u8; 16] = b"entrotunnel-echo";

/// An ICMP echo request, for checking that packets make it to the gateway and back.
pub fn echo_request(from: Ipv4Addr, to: Ipv4Addr, seq: u16) -> Vec<u8> {
    let mut p = vec![0x45, 0, 0, 44, 0, 0, 0x40, 0, 64, 1, 0, 0];
    p.extend_from_slice(&from.octets());
    p.extend_from_slice(&to.octets());
    p.extend_from_slice(&[8, 0, 0, 0, 0x45, 0x54]);
    p.extend_from_slice(&seq.to_be_bytes());
    p.extend_from_slice(ECHO_TAG);
    let (ip, icmp) = (checksum(0, &[&p[..20]]), checksum(0, &[&p[20..]]));
    p[10..12].copy_from_slice(&ip.to_be_bytes());
    p[22..24].copy_from_slice(&icmp.to_be_bytes());
    p
}

/// If `pkt` is the gateway's answer to an [`echo_request`], that request's `seq`.
pub fn echo_reply(pkt: &[u8], gateway: Ipv4Addr) -> Option<u16> {
    let ours = pkt.len() == 44 && pkt[0] == 0x45 && pkt[9] == 1 && pkt[12..16] == gateway.octets() && pkt[20] == 0 && &pkt[28..] == ECHO_TAG;
    ours.then(|| u16::from_be_bytes([pkt[26], pkt[27]]))
}

#[cfg(test)]
mod tests {
    use super::*;

    fn v6_packet(next: u8, src: &str, dst: &str, body: &[u8]) -> Vec<u8> {
        let mut p = vec![0x60, 0, 0, 0];
        p.extend_from_slice(&(body.len() as u16).to_be_bytes());
        p.extend_from_slice(&[next, 64]);
        p.extend_from_slice(&src.parse::<Ipv6Addr>().unwrap().octets());
        p.extend_from_slice(&dst.parse::<Ipv6Addr>().unwrap().octets());
        p.extend_from_slice(body);
        p
    }

    #[test]
    fn unreachable_reply_is_addressed_back_and_checksums() {
        let req = v6_packet(6, "fd66::2", "2001:db8::1", &[7u8; 33]);
        let rep = icmp6_unreachable(&req).unwrap();
        assert_eq!(&rep[8..24], &req[24..40]);
        assert_eq!(&rep[24..40], &req[8..24]);
        assert_eq!((rep[6], rep[40], rep[41]), (58, 1, 0));
        assert_eq!(u16::from_be_bytes([rep[4], rep[5]]) as usize, rep.len() - 40);
        // A correct checksum makes the sum over the message come out as zero.
        assert_eq!(icmp6_checksum(&rep), 0);
        assert_eq!(&rep[48..], &req[..]);
    }

    #[test]
    fn echo_is_well_formed_and_recognised() {
        let (me, gw) = (Ipv4Addr::new(10, 66, 0, 9), Ipv4Addr::new(10, 66, 0, 1));
        let req = echo_request(me, gw, 7);
        assert_eq!(u16::from_be_bytes([req[2], req[3]]) as usize, req.len());
        assert_eq!((checksum(0, &[&req[..20]]), checksum(0, &[&req[20..]])), (0, 0));
        assert_eq!(echo_reply(&req, gw), None);
        let mut rep = req.clone();
        rep.copy_within(12..16, 16);
        rep[12..16].copy_from_slice(&gw.octets());
        rep[20] = 0;
        assert_eq!((echo_reply(&rep, gw), echo_reply(&rep, me)), (Some(7), None));
        *rep.last_mut().unwrap() ^= 1; // an app's own ping of the gateway
        assert_eq!((echo_reply(&rep, gw), echo_reply(&[], gw)), (None, None));
    }

    #[test]
    fn unreachable_reply_is_capped_at_min_mtu() {
        let req = v6_packet(17, "fd66::2", "2001:db8::1", &[1u8; 1300]);
        assert_eq!(icmp6_unreachable(&req).unwrap().len(), 1280);
    }

    #[test]
    fn never_answers_errors_multicast_or_garbage() {
        assert!(icmp6_unreachable(&v6_packet(58, "fd66::2", "2001:db8::1", &[1, 0])).is_none());
        assert!(icmp6_unreachable(&v6_packet(58, "fd66::2", "2001:db8::1", &[])).is_none());
        assert!(icmp6_unreachable(&v6_packet(58, "fd66::2", "2001:db8::1", &[128, 0])).is_some());
        assert!(icmp6_unreachable(&v6_packet(17, "fe80::1", "ff02::fb", &[0; 8])).is_none());
        assert!(icmp6_unreachable(&v6_packet(17, "::", "2001:db8::1", &[0; 8])).is_none());
        assert!(icmp6_unreachable(&[0x60; 10]).is_none());
        assert!(icmp6_unreachable(&[0x45; 60]).is_none());
        assert!(icmp6_unreachable(&[]).is_none());
    }
}
