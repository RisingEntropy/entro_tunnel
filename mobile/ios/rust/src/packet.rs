//! IP packet building and parsing: the gateway echo used as a liveness probe and
//! the local answers to IPv6 packets that must not leave the device.

use std::net::Ipv4Addr;

const ICMP: u8 = 1;
const TCP: u8 = 6;
const ICMP6: u8 = 58;
const V6_HEADER: usize = 40;
/// RFC 4443 §2.4(c): an ICMPv6 error must fit the minimum IPv6 MTU.
const V6_MIN_MTU: usize = 1280;
const ECHO_MAGIC: [u8; 8] = *b"etprobe\0";
const ECHO_LEN: usize = 20 + 8 + ECHO_MAGIC.len();

/// Address family of an IP packet, or `None` if it is not one.
pub fn family(packet: &[u8]) -> Option<i32> {
    match packet.first()? >> 4 {
        4 if packet.len() >= 20 => Some(libc::AF_INET),
        6 if packet.len() >= V6_HEADER => Some(libc::AF_INET6),
        _ => None,
    }
}

/// RFC 1071 checksum over the concatenation of `parts`. All but the last part
/// must have an even length.
fn checksum(parts: &[&[u8]]) -> u16 {
    let mut sum = 0u32;
    for part in parts {
        for word in part.chunks(2) {
            sum += u32::from(u16::from_be_bytes([word[0], *word.get(1).unwrap_or(&0)]));
        }
        sum = (sum & 0xffff) + (sum >> 16);
    }
    while sum > 0xffff {
        sum = (sum & 0xffff) + (sum >> 16);
    }
    !(sum as u16)
}

/// An ICMP echo request to `gateway` that [`is_echo_reply`] recognizes.
pub fn echo_request(source: Ipv4Addr, gateway: Ipv4Addr, id: u16, seq: u16) -> Vec<u8> {
    let mut p = vec![0u8; ECHO_LEN];
    p[0] = 0x45;
    p[2..4].copy_from_slice(&(ECHO_LEN as u16).to_be_bytes());
    p[4..6].copy_from_slice(&seq.to_be_bytes());
    p[8] = 64;
    p[9] = ICMP;
    p[12..16].copy_from_slice(&source.octets());
    p[16..20].copy_from_slice(&gateway.octets());
    let sum = checksum(&[&p[..20]]);
    p[10..12].copy_from_slice(&sum.to_be_bytes());

    p[20] = 8;
    p[24..26].copy_from_slice(&id.to_be_bytes());
    p[26..28].copy_from_slice(&seq.to_be_bytes());
    p[28..].copy_from_slice(&ECHO_MAGIC);
    let sum = checksum(&[&p[20..]]);
    p[22..24].copy_from_slice(&sum.to_be_bytes());
    p
}

/// Whether `packet` answers one of our own echo requests with this `id`.
pub fn is_echo_reply(packet: &[u8], gateway: Ipv4Addr, id: u16) -> bool {
    if packet.len() < ECHO_LEN || packet[0] >> 4 != 4 || packet[9] != ICMP {
        return false;
    }
    let header = usize::from(packet[0] & 0x0f) * 4;
    let Some(icmp) = packet.get(header..) else { return false };
    header >= 20
        && packet[12..16] == gateway.octets()
        && icmp.len() >= 8 + ECHO_MAGIC.len()
        && icmp[0] == 0
        && icmp[4..6] == id.to_be_bytes()
        && icmp[8..8 + ECHO_MAGIC.len()] == ECHO_MAGIC
}

/// The answer that makes the sender of this IPv6 packet give up at once: a RST
/// for TCP, otherwise ICMPv6 "administratively prohibited". `None` when there must be no
/// answer (malformed packets, RSTs, ICMPv6 errors, multicast).
pub fn reject_v6(packet: &[u8]) -> Option<Vec<u8>> {
    if packet.len() < V6_HEADER || packet[0] >> 4 != 6 {
        return None;
    }
    let end = V6_HEADER + usize::from(u16::from_be_bytes([packet[4], packet[5]]));
    let packet = packet.get(..end)?;
    let (source, dest) = (&packet[8..24], &packet[24..40]);
    if source[0] == 0xff || dest[0] == 0xff || source == [0; 16] {
        return None;
    }
    match upper_layer(packet)? {
        (TCP, segment) => reset(source, dest, segment),
        (ICMP6, message) => {
            // Errors are below 128; 133..=137 is neighbor discovery.
            let kind = *message.first()?;
            (kind >= 128 && !(133..=137).contains(&kind)).then(|| unreachable(packet, source, dest))
        }
        _ => Some(unreachable(packet, source, dest)),
    }
}

/// Skip the extension headers: upper-layer protocol and its bytes. `None` if the
/// chain is malformed, or for a later fragment, whose protocol data is unknown.
fn upper_layer(packet: &[u8]) -> Option<(u8, &[u8])> {
    let mut next = packet[6];
    let mut at = V6_HEADER;
    loop {
        let rest = packet.get(at..)?;
        let length = match next {
            // hop-by-hop, routing, destination options
            0 | 43 | 60 => (usize::from(*rest.get(1)?) + 1) * 8,
            44 => {
                let offset = u16::from_be_bytes([*rest.get(2)?, *rest.get(3)?]) >> 3;
                if offset != 0 {
                    return None;
                }
                8
            }
            // authentication header
            51 => (usize::from(*rest.get(1)?) + 2) * 4,
            _ => return Some((next, rest)),
        };
        next = rest[0];
        at += length;
    }
}

fn v6_packet(source: &[u8], dest: &[u8], next: u8, body: &[u8]) -> Vec<u8> {
    let mut p = Vec::with_capacity(V6_HEADER + body.len());
    p.extend_from_slice(&[0x60, 0, 0, 0]);
    p.extend_from_slice(&(body.len() as u16).to_be_bytes());
    p.extend_from_slice(&[next, 64]);
    p.extend_from_slice(source);
    p.extend_from_slice(dest);
    p.extend_from_slice(body);
    p
}

fn checksum_v6(source: &[u8], dest: &[u8], next: u8, body: &[u8]) -> [u8; 2] {
    let length = (body.len() as u32).to_be_bytes();
    checksum(&[source, dest, &length, &[0, 0, 0, next], body]).to_be_bytes()
}

/// RFC 9293 §3.5.2: the reset for a segment that belongs to no connection.
fn reset(source: &[u8], dest: &[u8], segment: &[u8]) -> Option<Vec<u8>> {
    const FIN: u8 = 0x01;
    const SYN: u8 = 0x02;
    const RST: u8 = 0x04;
    const ACK: u8 = 0x10;
    if segment.len() < 20 {
        return None;
    }
    let flags = segment[13];
    let header = usize::from(segment[12] >> 4) * 4;
    if flags & RST != 0 || header < 20 || header > segment.len() {
        return None;
    }
    let mut r = [0u8; 20];
    r[0..2].copy_from_slice(&segment[2..4]);
    r[2..4].copy_from_slice(&segment[0..2]);
    r[12] = 5 << 4;
    if flags & ACK != 0 {
        r[4..8].copy_from_slice(&segment[8..12]);
        r[13] = RST;
    } else {
        let seq = u32::from_be_bytes([segment[4], segment[5], segment[6], segment[7]]);
        let length = (segment.len() - header) as u32
            + u32::from(flags & SYN != 0)
            + u32::from(flags & FIN != 0);
        r[8..12].copy_from_slice(&seq.wrapping_add(length).to_be_bytes());
        r[13] = RST | ACK;
    }
    let sum = checksum_v6(dest, source, TCP, &r);
    r[16..18].copy_from_slice(&sum);
    Some(v6_packet(dest, source, TCP, &r))
}

fn unreachable(packet: &[u8], source: &[u8], dest: &[u8]) -> Vec<u8> {
    const DESTINATION_UNREACHABLE: u8 = 1;
    // Unlike "no route", this one also fails connected UDP sockets on Darwin.
    const ADMINISTRATIVELY_PROHIBITED: u8 = 1;
    let quote = &packet[..packet.len().min(V6_MIN_MTU - V6_HEADER - 8)];
    let mut m = Vec::with_capacity(8 + quote.len());
    m.extend_from_slice(&[DESTINATION_UNREACHABLE, ADMINISTRATIVELY_PROHIBITED, 0, 0, 0, 0, 0, 0]);
    m.extend_from_slice(quote);
    let sum = checksum_v6(dest, source, ICMP6, &m);
    m[2..4].copy_from_slice(&sum);
    v6_packet(dest, source, ICMP6, &m)
}

#[cfg(test)]
mod tests {
    use super::*;

    const APP: [u8; 16] = [0xfd, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 1];
    const HOST: [u8; 16] = [0x20, 1, 0x0d, 0xb8, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 7];

    fn tcp(flags: u8, payload: &[u8]) -> Vec<u8> {
        let mut s = vec![0u8; 20];
        s[0..2].copy_from_slice(&50000u16.to_be_bytes());
        s[2..4].copy_from_slice(&443u16.to_be_bytes());
        s[4..8].copy_from_slice(&u32::MAX.to_be_bytes());
        s[8..12].copy_from_slice(&77u32.to_be_bytes());
        s[12] = 5 << 4;
        s[13] = flags;
        s.extend_from_slice(payload);
        v6_packet(&APP, &HOST, TCP, &s)
    }

    /// Checks addresses, lengths and the checksum; returns the upper layer.
    fn verified(reply: &[u8], next: u8) -> &[u8] {
        assert_eq!(reply[0] >> 4, 6);
        assert_eq!(usize::from(u16::from_be_bytes([reply[4], reply[5]])), reply.len() - 40);
        assert_eq!(reply[6], next);
        assert_eq!(reply[8..24], HOST);
        assert_eq!(reply[24..40], APP);
        assert_eq!(checksum_v6(&HOST, &APP, next, &reply[40..]), [0, 0], "bad checksum");
        &reply[40..]
    }

    #[test]
    fn syn_gets_reset_with_ack() {
        let reply = reject_v6(&tcp(0x02, b"")).unwrap();
        let r = verified(&reply, TCP);
        assert_eq!(r[0..2], 443u16.to_be_bytes());
        assert_eq!(r[2..4], 50000u16.to_be_bytes());
        assert_eq!(r[4..8], [0; 4]);
        assert_eq!(r[8..12], 0u32.to_be_bytes(), "seq + 1 wraps");
        assert_eq!(r[13], 0x14);
    }

    #[test]
    fn segment_with_ack_gets_plain_reset() {
        let reply = reject_v6(&tcp(0x18, b"hello")).unwrap();
        let r = verified(&reply, TCP);
        assert_eq!(r[4..8], 77u32.to_be_bytes());
        assert_eq!(r[13], 0x04);
    }

    #[test]
    fn data_and_fin_are_acknowledged() {
        let reply = reject_v6(&tcp(0x01, b"hello")).unwrap();
        assert_eq!(verified(&reply, TCP)[8..12], 5u32.to_be_bytes());
    }

    #[test]
    fn udp_gets_bounded_unreachable() {
        for size in [0, 1, 9, 1500, 9000] {
            let packet = v6_packet(&APP, &HOST, 17, &vec![0xab; size]);
            let reply = reject_v6(&packet).unwrap();
            assert!(reply.len() <= 1280);
            let m = verified(&reply, ICMP6);
            assert_eq!(m[..2], [1, 1]);
            assert_eq!(m[8..], packet[..packet.len().min(1232)]);
        }
    }

    #[test]
    fn silence_where_required() {
        assert!(reject_v6(&tcp(0x04, b"")).is_none(), "RST");
        assert!(reject_v6(&tcp(0x14, b"")).is_none(), "RST+ACK");
        for kind in [1, 2, 3, 4, 127, 133, 135, 137] {
            assert!(reject_v6(&v6_packet(&APP, &HOST, ICMP6, &[kind; 8])).is_none());
        }
        assert!(reject_v6(&v6_packet(&APP, &HOST, ICMP6, &[128; 8])).is_some(), "echo request");
        let mut multicast = HOST;
        multicast[0] = 0xff;
        assert!(reject_v6(&v6_packet(&APP, &multicast, 17, &[0; 8])).is_none());
        assert!(reject_v6(&v6_packet(&multicast, &HOST, 17, &[0; 8])).is_none());
        assert!(reject_v6(&v6_packet(&[0; 16], &HOST, 17, &[0; 8])).is_none());
    }

    #[test]
    fn extension_headers_are_skipped() {
        let syn = tcp(0x02, b"")[40..].to_vec();
        let mut body = vec![44, 0, 0, 0, 0, 0, 0, 0]; // hop-by-hop -> fragment
        body.extend_from_slice(&[TCP, 0, 0, 1, 0, 0, 0, 9]); // first fragment -> tcp
        body.extend_from_slice(&syn);
        assert_eq!(verified(&reject_v6(&v6_packet(&APP, &HOST, 0, &body)).unwrap(), TCP)[13], 0x14);
        body[8 + 3] = 8; // now a later fragment
        assert!(reject_v6(&v6_packet(&APP, &HOST, 0, &body)).is_none());
    }

    #[test]
    fn arbitrary_bytes_never_panic() {
        let mut state = 0x2545_f491_4f6c_dd1du64;
        let mut next = || {
            state ^= state << 13;
            state ^= state >> 7;
            state ^= state << 17;
            state
        };
        for round in 0..200_000u32 {
            let mut p: Vec<u8> = (0..next() % 96).map(|_| next() as u8).collect();
            if p.len() >= 40 && round % 4 != 0 {
                p[0] = 0x60;
                let body = (p.len() - 40) as u16;
                p[4..6].copy_from_slice(&body.to_be_bytes());
                p[6] = [0, 6, 43, 44, 51, 58, 60, 17][(next() % 8) as usize];
            }
            family(&p);
            is_echo_reply(&p, Ipv4Addr::LOCALHOST, 1);
            if let Some(reply) = reject_v6(&p) {
                assert!(reply.len() <= 1280);
            }
        }
        for length in 0..60 {
            assert!(reject_v6(&tcp(0x02, b"")[..length]).is_none(), "truncated to {length}");
        }
    }

    #[test]
    fn echo_round_trip() {
        let (me, gateway) = (Ipv4Addr::new(10, 66, 0, 2), Ipv4Addr::new(10, 66, 0, 1));
        let mut p = echo_request(me, gateway, 0x1234, 1);
        assert_eq!(checksum(&[&p[..20]]), 0);
        assert_eq!(checksum(&[&p[20..]]), 0);
        assert!(!is_echo_reply(&p, gateway, 0x1234), "a request is not a reply");
        p[12..16].copy_from_slice(&gateway.octets());
        p[16..20].copy_from_slice(&me.octets());
        p[20] = 0;
        assert!(is_echo_reply(&p, gateway, 0x1234));
        assert!(!is_echo_reply(&p, gateway, 0x1235), "someone else's identifier");
        assert!(!is_echo_reply(&p, me, 0x1234), "someone else's address");
        p[30] ^= 1;
        assert!(!is_echo_reply(&p, gateway, 0x1234), "someone else's payload");
    }
}
