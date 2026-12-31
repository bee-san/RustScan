//! ICMP echo probes, for host discovery on Linux.
//!
//! A host that answers an echo request is up. Nothing else counts: an echo
//! reply that never comes says only that we don't know, just like a TCP probe
//! without an answer.
//!
//! The kernel only lets a process open an ICMP socket in two ways: an
//! unprivileged "ping" socket (a datagram socket, on systems where the group
//! of this process is in `/proc/sys/net/ipv4/ping_group_range`), or a raw
//! socket, which needs root or `CAP_NET_RAW`. A ping socket is tried first.
//! Linux checksums ICMPv6 itself for both kinds; ICMPv4 is checksummed here.

use std::convert::TryFrom;
use std::io;
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr};
use std::os::fd::AsRawFd;
use std::time::{Duration, Instant};

use socket2::{Domain, Protocol, SockAddr, Socket, Type};

/// How many echo requests may wait for an answer at the same time. A host
/// that answers is done; the others are sent more requests as room frees up,
/// so replies don't overflow the receive buffer.
const WINDOW: usize = 256;
/// The most hosts one pass handles: the sequence number has 16 bits.
const PIECE: usize = 65_534;
/// The identifier of our echo requests. A raw socket sees the replies to
/// other programs' probes too; this tells them apart.
const ID: u16 = 0x52_53;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Family {
    V4,
    V6,
}

impl Family {
    fn of(ip: IpAddr) -> Self {
        if ip.is_ipv4() {
            Self::V4
        } else {
            Self::V6
        }
    }

    /// The type of an echo request / of the echo reply we wait for.
    fn request(self) -> u8 {
        match self {
            Self::V4 => 8,
            Self::V6 => 128,
        }
    }

    fn reply(self) -> u8 {
        match self {
            Self::V4 => 0,
            Self::V6 => 129,
        }
    }
}

/// Sends an echo request to every host, and says which ones answered within
/// `timeout`. Returns `Ok(None)` when this process may not open an ICMP
/// socket for the addresses given (no root, no `CAP_NET_RAW`, and no ping
/// socket); returns an error only when something else went wrong, such as
/// running out of file descriptors.
pub(super) fn sweep(hosts: &[IpAddr], timeout: Duration) -> io::Result<Option<Vec<bool>>> {
    if hosts.is_empty() {
        return Ok(None);
    }
    let mut answered = vec![false; hosts.len()];
    let mut ran = false;
    for family in [Family::V4, Family::V6] {
        let group: Vec<(usize, IpAddr)> = hosts
            .iter()
            .enumerate()
            .filter(|(_, ip)| Family::of(**ip) == family)
            .map(|(i, ip)| (i, *ip))
            .collect();
        if group.is_empty() {
            continue;
        }
        let Some(indices) = sweep_family(family, &group, timeout)? else {
            continue;
        };
        ran = true;
        for index in indices {
            answered[index] = true;
        }
    }
    Ok(ran.then_some(answered))
}

fn sweep_family(
    family: Family,
    group: &[(usize, IpAddr)],
    timeout: Duration,
) -> io::Result<Option<Vec<usize>>> {
    let Some((socket, raw)) = open(family)? else {
        return Ok(None);
    };
    socket.set_nonblocking(true)?;
    // Replies that don't fit in the receive buffer are dropped.
    let _ = socket.set_recv_buffer_size(4 << 20);

    let mut answered = Vec::new();
    for piece in group.chunks(PIECE) {
        answered.extend(probe_piece(family, &socket, raw, piece, timeout)?);
    }
    Ok(Some(answered))
}

/// Opens a socket for ICMP echo: a ping socket if this process may use one,
/// else a raw socket. `Ok(None)` when it may use neither.
fn open(family: Family) -> io::Result<Option<(Socket, bool)>> {
    let (domain, protocol) = match family {
        Family::V4 => (Domain::IPV4, Protocol::ICMPV4),
        Family::V6 => (Domain::IPV6, Protocol::ICMPV6),
    };
    for (kind, raw) in [(Type::DGRAM, false), (Type::RAW, true)] {
        match Socket::new(domain, kind, Some(protocol)) {
            Ok(socket) => return Ok(Some((socket, raw))),
            Err(error) if not_allowed(&error) => {}
            Err(error) => return Err(error),
        }
    }
    Ok(None)
}

/// Whether opening the socket failed because this process has no right to
/// it, or the system has no ICMP sockets for that family at all.
fn not_allowed(error: &io::Error) -> bool {
    if error.kind() == io::ErrorKind::PermissionDenied {
        return true;
    }
    matches!(
        error.raw_os_error(),
        Some(
            libc::EACCES
                | libc::EPERM
                | libc::EAFNOSUPPORT
                | libc::EPROTONOSUPPORT
                | libc::ESOCKTNOSUPPORT
                | libc::EOPNOTSUPP
                | libc::EINVAL
        )
    )
}

/// Whether `sendto` failed for one address only, so that the host stays
/// unanswered: it can't be reached, or it is a broadcast address that
/// `sendto` won't take without permission (a CIDR block has one in it).
///
/// A network that can't be reached at all is not that: it is an error of
/// ours, and the caller reports it.
fn unreachable(error: &io::Error) -> bool {
    matches!(
        error.raw_os_error(),
        Some(
            libc::EHOSTUNREACH
                | libc::EHOSTDOWN
                | libc::EADDRNOTAVAIL
                | libc::EINVAL
                | libc::EACCES
        )
    )
}

fn probe_piece(
    family: Family,
    socket: &Socket,
    raw: bool,
    piece: &[(usize, IpAddr)],
    timeout: Duration,
) -> io::Result<Vec<usize>> {
    let deadline = Instant::now() + timeout;
    let mut answered = vec![false; piece.len()];
    let mut answered_count = 0;
    let mut sent = 0;
    let mut buf = [0_u8; 512];

    loop {
        // Send while fewer than WINDOW requests wait for an answer.
        while sent < piece.len() && sent - answered_count < WINDOW {
            let (_, ip) = piece[sent];
            let seq = u16::try_from(sent + 1).expect("a piece has at most 65534 hosts");
            let packet = echo_request(family, seq);
            match send_to(socket, &packet, ip) {
                Ok(()) => sent += 1,
                Err(error) if error.kind() == io::ErrorKind::WouldBlock => break,
                Err(error) if error.kind() == io::ErrorKind::Interrupted => {}
                // The request never left: this host stays unanswered. A
                // broadcast address of a local network is one of them: the
                // kernel won't route to it (a CIDR block has one in it).
                Err(error) if unreachable(&error) || super::is_local_broadcast(ip) => sent += 1,
                Err(error) => return Err(error),
            }
        }
        if answered_count == piece.len() || (sent == piece.len() && sent == answered_count) {
            break;
        }

        // Wait for the next reply until the timeout is over.
        let left = deadline.saturating_duration_since(Instant::now());
        if left.is_zero() || !wait_readable(socket, left)? {
            break;
        }
        while let Some((len, from)) = recv_from(socket, &mut buf)? {
            if let Some(index) = match_reply(family, raw, &buf[..len], from, piece) {
                if !answered[index] {
                    answered[index] = true;
                    answered_count += 1;
                }
            }
        }
    }

    Ok(piece
        .iter()
        .zip(&answered)
        .filter(|(_, is_answered)| **is_answered)
        .map(|((index, _), _)| *index)
        .collect())
}

/// The echo request for `seq`: the 8-byte ICMP header and no payload.
fn echo_request(family: Family, seq: u16) -> Vec<u8> {
    let mut packet = Vec::with_capacity(8);
    packet.push(family.request());
    packet.push(0); // code
    packet.extend_from_slice(&[0, 0]); // checksum
    packet.extend_from_slice(&ID.to_be_bytes());
    packet.extend_from_slice(&seq.to_be_bytes());
    if family == Family::V4 {
        // The kernel does not checksum ICMPv4 for us.
        let sum = checksum(&packet);
        packet[2..4].copy_from_slice(&sum.to_be_bytes());
    }
    packet
}

/// The one's complement checksum of `data`, as ICMP uses it (RFC 1071).
fn checksum(data: &[u8]) -> u16 {
    let mut sum = 0_u32;
    let (chunks, remainder) = data.as_chunks::<2>();
    for chunk in chunks {
        sum += u32::from(u16::from_be_bytes(*chunk));
    }
    if let [last] = remainder {
        sum += u32::from(*last) << 8;
    }
    while sum > 0xffff {
        sum = (sum & 0xffff) + (sum >> 16);
    }
    !(sum as u16)
}

/// The index in `piece` of the host that `packet` is a reply from, if it is
/// one of ours.
fn match_reply(
    family: Family,
    raw: bool,
    packet: &[u8],
    from: IpAddr,
    piece: &[(usize, IpAddr)],
) -> Option<usize> {
    let icmp = match family {
        // A raw IPv4 socket is given the IPv4 header as well.
        Family::V4 if raw => {
            if packet.len() < 20 || packet[0] >> 4 != 4 {
                return None;
            }
            let header = usize::from(packet[0] & 0x0f) * 4;
            packet.get(header.max(20)..)?
        }
        // Ping sockets, and raw ICMPv6 sockets, start at the ICMP header.
        _ => packet,
    };
    if icmp.len() < 8 || icmp[0] != family.reply() || icmp[1] != 0 {
        return None;
    }
    let id = u16::from_be_bytes([icmp[4], icmp[5]]);
    if raw && id != ID {
        // A raw socket sees the replies to every echo request of this host.
        return None;
    }
    let seq = u16::from_be_bytes([icmp[6], icmp[7]]);
    let index = usize::from(seq).checked_sub(1)?;
    let (_, host) = piece.get(index)?;
    (*host == from).then_some(index)
}

fn send_to(socket: &Socket, packet: &[u8], ip: IpAddr) -> io::Result<()> {
    socket
        .send_to(packet, &SockAddr::from(std::net::SocketAddr::new(ip, 0)))
        .map(|_| ())
}

/// Waits until the socket has something to read, or `timeout` is over.
fn wait_readable(socket: &Socket, timeout: Duration) -> io::Result<bool> {
    let mut poll = libc::pollfd {
        fd: socket.as_raw_fd(),
        events: libc::POLLIN,
        revents: 0,
    };
    let millis = i32::try_from(timeout.as_millis().max(1)).unwrap_or(i32::MAX);
    loop {
        // SAFETY: one initialized pollfd, and the length says so.
        let ready = unsafe { libc::poll(&mut poll, 1, millis) };
        if ready > 0 {
            return Ok(true);
        }
        if ready == 0 {
            return Ok(false);
        }
        let error = io::Error::last_os_error();
        if error.kind() != io::ErrorKind::Interrupted {
            return Err(error);
        }
    }
}

/// Reads one packet, or `Ok(None)` when nothing is waiting.
fn recv_from(socket: &Socket, buf: &mut [u8]) -> io::Result<Option<(usize, IpAddr)>> {
    let mut storage = std::mem::MaybeUninit::<libc::sockaddr_storage>::zeroed();
    let mut len = u32::try_from(std::mem::size_of::<libc::sockaddr_storage>()).unwrap_or(u32::MAX);
    // SAFETY: `buf` is writable for its length, and `storage` is a
    // `sockaddr_storage` whose length is passed in `len`.
    let received = unsafe {
        libc::recvfrom(
            socket.as_raw_fd(),
            buf.as_mut_ptr().cast(),
            buf.len(),
            0,
            storage.as_mut_ptr().cast(),
            &mut len,
        )
    };
    if received < 0 {
        let error = io::Error::last_os_error();
        return match error.kind() {
            io::ErrorKind::WouldBlock => Ok(None),
            io::ErrorKind::Interrupted => Ok(None),
            _ => Err(error),
        };
    }
    // SAFETY: `recvfrom` succeeded, so `storage` is initialized.
    let storage = unsafe { storage.assume_init() };
    let from = match storage.ss_family as libc::c_int {
        libc::AF_INET => {
            // SAFETY: the family says this is a sockaddr_in.
            let addr = unsafe { *(std::ptr::addr_of!(storage).cast::<libc::sockaddr_in>()) };
            Some(IpAddr::from(Ipv4Addr::from(
                addr.sin_addr.s_addr.to_ne_bytes(),
            )))
        }
        libc::AF_INET6 => {
            // SAFETY: the family says this is a sockaddr_in6.
            let addr = unsafe { *(std::ptr::addr_of!(storage).cast::<libc::sockaddr_in6>()) };
            Some(IpAddr::from(Ipv6Addr::from(addr.sin6_addr.s6_addr)))
        }
        _ => None,
    };
    Ok(from.map(|from| (usize::try_from(received).unwrap_or(0), from)))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn checksums_follow_rfc_1071() {
        // The example of RFC 1071: no carry at the end.
        assert_eq!(
            checksum(&[0x00, 0x01, 0xf2, 0x03, 0xf4, 0xf5, 0xf6, 0xf7]),
            0x220d
        );
        // An odd number of bytes is padded with a zero byte.
        assert_eq!(
            checksum(&[0x00, 0x01, 0xf2]),
            checksum(&[0x00, 0x01, 0xf2, 0x00])
        );
    }

    #[test]
    fn a_checksummed_packet_adds_up_to_all_ones() {
        for family in [Family::V4, Family::V6] {
            for seq in [0, 1, 0x1234, u16::MAX] {
                let packet = echo_request(family, seq);
                assert_eq!(packet.len(), 8);
                assert_eq!(packet[0], family.request());
                assert_eq!(u16::from_be_bytes([packet[6], packet[7]]), seq);
                if family == Family::V4 {
                    assert_eq!(checksum(&packet), 0);
                    assert_ne!(&packet[2..4], &[0, 0]);
                } else {
                    // Linux fills in the ICMPv6 checksum, which needs our address.
                    assert_eq!(&packet[2..4], &[0, 0]);
                }
            }
        }
    }

    #[test]
    fn a_reply_is_matched_to_its_host() {
        let piece: Vec<(usize, IpAddr)> = vec![
            (7, "192.0.2.1".parse().unwrap()),
            (8, "192.0.2.80".parse().unwrap()),
        ];
        let reply = |kind: u8, id: u16, seq: u16| {
            let mut packet = vec![kind, 0, 0, 0];
            packet.extend_from_slice(&id.to_be_bytes());
            packet.extend_from_slice(&seq.to_be_bytes());
            packet
        };
        let host = piece[1].1;

        // A ping socket only sees echo replies, without the IPv4 header.
        assert_eq!(
            match_reply(Family::V4, false, &reply(0, 0, 2), host, &piece),
            Some(1)
        );
        // A raw socket gets the IPv4 header, and our own requests as well.
        let mut raw = vec![0x45, 0, 0, 28, 0, 0, 0, 0, 64, 1, 0, 0];
        raw.extend_from_slice(&[192, 0, 2, 80]);
        raw.extend_from_slice(&[192, 0, 2, 1]);
        let request = raw.len();
        raw.extend_from_slice(&reply(0, ID, 2));
        assert_eq!(match_reply(Family::V4, true, &raw, host, &piece), Some(1));
        raw[request] = 8;
        assert_eq!(
            match_reply(Family::V4, true, &raw, host, &piece),
            None,
            "our own request"
        );
        raw[request] = 0;
        raw[request + 5] = 9;
        assert_eq!(
            match_reply(Family::V4, true, &raw, host, &piece),
            None,
            "another program's reply"
        );

        // ICMPv6 has no IPv4 header, with either kind of socket.
        for raw in [false, true] {
            assert_eq!(
                match_reply(Family::V6, raw, &reply(129, ID, 1), piece[0].1, &piece),
                Some(0)
            );
            assert_eq!(
                match_reply(Family::V6, raw, &reply(128, ID, 1), piece[0].1, &piece),
                None
            );
        }
        // A reply from another address is not this host's.
        assert_eq!(
            match_reply(Family::V4, false, &reply(0, 0, 2), piece[0].1, &piece),
            None
        );
        // A sequence number we never sent.
        assert_eq!(
            match_reply(Family::V4, false, &reply(0, 0, 3), host, &piece),
            None
        );
        assert_eq!(
            match_reply(Family::V4, false, &reply(0, 0, 0), host, &piece),
            None
        );
        // Too short to be an ICMP echo reply.
        assert_eq!(
            match_reply(Family::V4, false, &[0, 0, 0, 0], host, &piece),
            None
        );
    }
}
