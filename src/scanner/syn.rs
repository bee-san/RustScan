//! SYN ("half-open") scanning, for Linux.
//!
//! A connect scan asks the kernel for a whole TCP connection per port. A SYN
//! scan sends only the first packet of the handshake and reads the answer: a
//! SYN/ACK means the port is open, a RST that it is closed. Our own kernel
//! knows nothing about the connection, so it answers the SYN/ACK with a RST,
//! which ends the handshake before the target's application sees it.
//!
//! One raw socket per address family sends every probe and receives every
//! answer, so the scan needs no file descriptor per port. Raw sockets need
//! root or `CAP_NET_RAW`.

use super::errors::{diagnostic_error, ScanErrors};
use super::{timed_out, PortStatus, Scanner, SocketIterator, WORK_PER_TURN};

use itertools::Itertools;
use log::debug;
use socket2::{Domain, Protocol, SockFilter, Socket, Type};
use std::cmp::Reverse;
use std::collections::hash_map::{Entry, RandomState};
use std::collections::{BinaryHeap, HashMap};
use std::convert::TryInto;
use std::future::poll_fn;
use std::hash::BuildHasher;
use std::io;
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr, SocketAddr};
use std::task::Poll;
use std::time::Duration;
use tokio::net::UdpSocket;
use tokio::time::{sleep, timeout_at, Instant};

/// How long a SYN may stay unanswered before it is sent again within the same
/// try. The kernel does the same for the connections of a connect scan.
const RESEND_AFTER: Duration = Duration::from_secs(1);

/// Room for the answers that arrive while the scan is busy sending. The
/// kernel lowers this to its own limit (`net.core.rmem_max`).
const RECEIVE_BUFFER: usize = 4 * 1024 * 1024;

const TCP: u8 = 6;
const SYN: u8 = 0x02;
const RST: u8 = 0x04;
const ACK: u8 = 0x10;

/// Checks whether a SYN scan of `ips` is possible.
///
/// # Errors
///
/// Returns an error when the raw sockets cannot be opened, usually because
/// the process has neither root nor `CAP_NET_RAW`, or when the platform is
/// not supported.
pub fn check_syn_scan(ips: &[IpAddr]) -> io::Result<()> {
    domains(ips).try_for_each(|domain| raw_socket(domain).map(drop))
}

/// A port that has not answered yet.
struct Probe {
    tries_left: u8,
    try_ends: Instant,
}

impl Scanner {
    /// Scans `ports` on every address with SYN probes.
    ///
    /// Fails only when the raw sockets cannot be set up, before any probe is
    /// sent.
    pub(super) async fn syn_scan(&self, ports: &[u16]) -> io::Result<Vec<PortStatus>> {
        // Answers are matched by address and port, so probe every pair once.
        let ips: Vec<IpAddr> = self.ips.iter().copied().map(wire_ip).unique().collect();
        let ports: Vec<u16> = ports.iter().copied().unique().collect();

        let mut sockets = RawSockets::open(&ips)?;
        let mut found = Vec::new();
        let mut errors = ScanErrors::new(log::log_enabled!(log::Level::Debug), ips.len() * 1000);

        // With an interval, scan one port (on every address) at a time.
        let ports_per_round = if self.interval.is_zero() {
            ports.len().max(1)
        } else {
            1
        };
        for (i, ports) in ports.chunks(ports_per_round).enumerate() {
            if i > 0 {
                sleep(self.interval).await;
            }
            let targets = SocketIterator::new(&ips, ports);
            self.probe(targets, &mut sockets, &mut found, &mut errors)
                .await;
            if self.found_enough(&found) {
                break;
            }
        }

        debug!("Typical SYN scan errors {:?}", errors.messages());
        debug!("Sockets found: {found:?}");
        Ok(found)
    }

    /// Probes every target, keeping at most `batch_size` of them unanswered.
    ///
    /// Like `scan_sockets`, it works in rounds of [`WORK_PER_TURN`] packets,
    /// so that answers are read while a large batch is still being sent. It
    /// returns early once `with_stop_after`'s count is reached.
    async fn probe(
        &self,
        mut targets: SocketIterator<'_>,
        sockets: &mut RawSockets,
        found: &mut Vec<PortStatus>,
        errors: &mut ScanErrors,
    ) {
        let debugging = log::log_enabled!(log::Level::Debug);
        let mut waiting: HashMap<SocketAddr, Probe> = HashMap::new();
        // When each waiting target needs its next packet, or runs out of
        // time. Targets that answered are skipped once they come up.
        let mut due = BinaryHeap::new();

        loop {
            // Read the answers first, so that none is mistaken for a timeout.
            while let Some((target, open)) = sockets.receive() {
                if waiting.remove(&target).is_none() {
                    continue;
                }
                if open {
                    self.fmt_ports(target);
                    if self.record(Ok(PortStatus::Open(target)), found, errors) {
                        return;
                    }
                } else if self.report_closed {
                    self.fmt_closed_port(target);
                    self.record(Ok(PortStatus::Closed(target)), found, errors);
                }
            }

            let now = Instant::now();
            let room = self.batch_size.saturating_sub(waiting.len());
            for target in targets.by_ref().take(room.min(WORK_PER_TURN)) {
                let probe = Probe {
                    tries_left: self.tries.get(),
                    try_ends: now,
                };
                waiting.insert(target, probe);
                due.push(Reverse((now, target)));
            }
            if waiting.is_empty() {
                return;
            }

            let mut blocked = None;
            for _ in 0..WORK_PER_TURN {
                let Some(&Reverse((when, target))) = due.peek() else {
                    break;
                };
                if when > now {
                    break;
                }
                due.pop();
                let Some(probe) = waiting.get_mut(&target) else {
                    continue;
                };

                if probe.try_ends <= now {
                    if probe.tries_left == 0 {
                        waiting.remove(&target);
                        let error = diagnostic_error(timed_out(), target.ip(), debugging);
                        self.record(Err(error), found, errors);
                        continue;
                    }
                    probe.tries_left -= 1;
                    probe.try_ends = now + self.timeout;
                }

                match sockets.send_syn(target) {
                    Ok(()) => {
                        let next = probe.try_ends.min(now + RESEND_AFTER);
                        due.push(Reverse((next, target)));
                    }
                    Err(e) if e.kind() == io::ErrorKind::WouldBlock => {
                        due.push(Reverse((now, target)));
                        blocked = Some(target);
                        break;
                    }
                    Err(e) => {
                        waiting.remove(&target);
                        let error = diagnostic_error(e, target.ip(), debugging);
                        self.record(Err(error), found, errors);
                    }
                }
            }

            let more_to_start = waiting.len() < self.batch_size && targets.size_hint().0 > 0;
            match due.peek() {
                // Nothing to do until a packet arrives or can be sent, or
                // the next target is due.
                Some(&Reverse((when, _)))
                    if blocked.is_some()
                        || (when > now && !more_to_start && !waiting.is_empty()) =>
                {
                    let when = when.max(now + Duration::from_millis(1));
                    let _ = timeout_at(when, sockets.ready(blocked)).await;
                }
                _ => tokio::task::yield_now().await,
            }
        }
    }
}

/// The raw sockets of one scan, at most one per address family.
struct RawSockets {
    sockets: Vec<RawSocket>,
    /// The local address each target is reached from.
    sources: HashMap<IpAddr, IpAddr>,
    /// Derives the sequence numbers. It is seeded randomly for every scan, so
    /// other hosts cannot guess them and forge an answer.
    secret: RandomState,
}

struct RawSocket {
    /// Tokio and std have no raw socket type. A UDP socket is only a wrapper
    /// around `sendto` and `recvfrom`, which is all a raw socket needs.
    raw: UdpSocket,
    domain: Domain,
    source_port: u16,
    /// Keeps `source_port` from being given to another program. It is neither
    /// connected nor listening, so the kernel still resets the handshakes.
    _reservation: Socket,
}

impl RawSockets {
    /// Must be called from within a Tokio runtime.
    fn open(ips: &[IpAddr]) -> io::Result<Self> {
        Ok(Self {
            sockets: domains(ips)
                .map(RawSocket::open)
                .collect::<io::Result<_>>()?,
            sources: HashMap::new(),
            secret: RandomState::new(),
        })
    }

    /// The sequence number of the SYN for `target`, which its answer has to
    /// acknowledge.
    fn sequence(&self, target: SocketAddr) -> u32 {
        self.secret.hash_one(target) as u32
    }

    fn socket_for(&self, target: SocketAddr) -> io::Result<&RawSocket> {
        self.sockets
            .iter()
            .find(|socket| socket.domain == Domain::for_address(target))
            .ok_or_else(|| io::ErrorKind::Unsupported.into())
    }

    fn send_syn(&mut self, target: SocketAddr) -> io::Result<()> {
        let source = match self.sources.entry(target.ip()) {
            Entry::Occupied(entry) => *entry.get(),
            Entry::Vacant(entry) => *entry.insert(source_ip(target)?),
        };
        let socket = self.socket_for(target)?;
        let source = SocketAddr::new(source, socket.source_port);
        let segment = syn_segment(source, target, self.sequence(target));

        // The port is in the segment. In the address of a raw socket it would
        // be taken for a protocol number.
        socket
            .raw
            .try_send_to(&segment, SocketAddr::new(target.ip(), 0))
            .map(drop)
    }

    /// Returns the next target that answered, and whether its port is open.
    fn receive(&self) -> Option<(SocketAddr, bool)> {
        self.sockets.iter().find_map(|socket| {
            while let Some((from, answer)) = socket.receive() {
                let target = SocketAddr::new(from, answer.source_port);
                if answer.acknowledges == self.sequence(target).wrapping_add(1) {
                    return Some((target, answer.open));
                }
            }
            None
        })
    }

    /// Waits until a packet has arrived or, if sending to `blocked` failed
    /// because the send buffer was full, until there is room again.
    async fn ready(&self, blocked: Option<SocketAddr>) {
        let blocked = blocked.and_then(|target| self.socket_for(target).ok());
        poll_fn(|cx| {
            // Poll them all, so that each of them can wake up the scan.
            let mut ready = blocked.is_some_and(|s| s.raw.poll_send_ready(cx).is_ready());
            for socket in &self.sockets {
                ready |= socket.raw.poll_recv_ready(cx).is_ready();
            }
            if ready {
                Poll::Ready(())
            } else {
                Poll::Pending
            }
        })
        .await;
    }
}

impl RawSocket {
    fn open(domain: Domain) -> io::Result<Self> {
        let unspecified: IpAddr = if domain == Domain::IPV4 {
            Ipv4Addr::UNSPECIFIED.into()
        } else {
            Ipv6Addr::UNSPECIFIED.into()
        };
        let reservation = Socket::new(domain, Type::STREAM, Some(Protocol::TCP))?;
        reservation.bind(&SocketAddr::new(unspecified, 0).into())?;
        let source_port = reservation
            .local_addr()?
            .as_socket()
            .map_or(0, |address| address.port());

        let raw = raw_socket(domain)?;
        raw.set_recv_buffer_size(RECEIVE_BUFFER)?;
        raw.attach_filter(&port_filter(domain, source_port))?;

        Ok(Self {
            raw: UdpSocket::from_std(raw.into())?,
            domain,
            source_port,
            _reservation: reservation,
        })
    }

    /// Reads packets until one is an answer to a SYN. Returns the address it
    /// came from as well.
    fn receive(&self) -> Option<(IpAddr, Answer)> {
        // Only the headers matter; the rest of a longer packet is cut off.
        let mut buf = [0; 128];
        loop {
            match self.raw.try_recv_from(&mut buf) {
                Ok((size, from)) => {
                    let packet = &buf[..size];
                    let segment = if self.domain == Domain::IPV4 {
                        skip_ipv4_header(packet)
                    } else {
                        Some(packet)
                    };
                    if let Some(answer) = segment.and_then(Answer::parse) {
                        return Some((from.ip(), answer));
                    }
                }
                Err(e) if e.kind() == io::ErrorKind::Interrupted => {}
                Err(e) => {
                    if e.kind() != io::ErrorKind::WouldBlock {
                        debug!("Error reading from the raw socket: {e}");
                    }
                    return None;
                }
            }
        }
    }
}

/// What a TCP segment says about the port it came from.
#[derive(Debug, PartialEq, Eq)]
struct Answer {
    source_port: u16,
    acknowledges: u32,
    open: bool,
}

impl Answer {
    /// Returns `None` for segments that do not answer a SYN.
    fn parse(segment: &[u8]) -> Option<Self> {
        let header: &[u8; 20] = segment.get(..20)?.try_into().ok()?;
        let flags = header[13];
        if flags & ACK == 0 || flags & (SYN | RST) == 0 {
            return None;
        }
        Some(Self {
            source_port: u16::from_be_bytes([header[0], header[1]]),
            acknowledges: u32::from_be_bytes([header[8], header[9], header[10], header[11]]),
            open: flags & RST == 0,
        })
    }
}

/// Raw IPv4 sockets deliver the IP header too, raw IPv6 sockets do not.
fn skip_ipv4_header(packet: &[u8]) -> Option<&[u8]> {
    let length = usize::from(packet.first()? & 0x0f) * 4;
    packet.get(length..)
}

/// The address families that occur in `ips`.
fn domains(ips: &[IpAddr]) -> impl Iterator<Item = Domain> {
    let v4 = ips.iter().any(IpAddr::is_ipv4).then_some(Domain::IPV4);
    let v6 = ips.iter().any(IpAddr::is_ipv6).then_some(Domain::IPV6);
    v4.into_iter().chain(v6)
}

fn raw_socket(domain: Domain) -> io::Result<Socket> {
    Socket::new(domain, Type::RAW.nonblocking(), Some(Protocol::TCP)).map_err(|e| {
        if e.kind() == io::ErrorKind::PermissionDenied {
            io::Error::new(e.kind(), "raw sockets need root or CAP_NET_RAW")
        } else {
            e
        }
    })
}

/// A raw socket gets a copy of every TCP packet the host receives. This lets
/// the kernel drop those that are not for our port, so that other traffic
/// cannot fill up the receive buffer.
fn port_filter(domain: Domain, port: u16) -> [SockFilter; 5] {
    use libc::{BPF_B, BPF_H, BPF_IND, BPF_JEQ, BPF_JMP, BPF_K, BPF_LD, BPF_LDX, BPF_MSH, BPF_RET};

    let op = |code: u32, jt, jf, k| SockFilter::new(code as u16, jt, jf, k);
    // X = where the TCP header starts: after the IPv4 header, whose length is
    // in its first byte, or at 0 for IPv6.
    let load_offset = if domain == Domain::IPV4 {
        op(BPF_LDX | BPF_B | BPF_MSH, 0, 0, 0)
    } else {
        op(BPF_LDX | libc::BPF_IMM, 0, 0, 0)
    };
    [
        load_offset,
        op(BPF_LD | BPF_H | BPF_IND, 0, 0, 2),
        op(BPF_JMP | BPF_JEQ | BPF_K, 0, 1, u32::from(port)),
        op(BPF_RET | BPF_K, 0, 0, u32::MAX),
        op(BPF_RET | BPF_K, 0, 0, 0),
    ]
}

/// The address `ip` is really contacted at, and answers from: an IPv4-mapped
/// IPv6 address means IPv4, and Linux takes `0.0.0.0` and `::` for localhost.
fn wire_ip(ip: IpAddr) -> IpAddr {
    match ip.to_canonical() {
        IpAddr::V4(ip) if ip.is_unspecified() => Ipv4Addr::LOCALHOST.into(),
        IpAddr::V6(ip) if ip.is_unspecified() => Ipv6Addr::LOCALHOST.into(),
        ip => ip,
    }
}

/// The local address the kernel uses to reach `target`, which the checksum
/// covers. Connecting a UDP socket looks it up without sending anything.
fn source_ip(target: SocketAddr) -> io::Result<IpAddr> {
    let socket = Scanner::udp_bind(target)?;
    socket.connect(target)?;
    Ok(socket.local_addr()?.ip())
}

/// Builds the first segment of a TCP handshake.
fn syn_segment(source: SocketAddr, target: SocketAddr, sequence: u32) -> [u8; 24] {
    let mut segment = [0; 24];
    segment[..2].copy_from_slice(&source.port().to_be_bytes());
    segment[2..4].copy_from_slice(&target.port().to_be_bytes());
    segment[4..8].copy_from_slice(&sequence.to_be_bytes());
    segment[12] = 6 << 4; // header length, in 32-bit words
    segment[13] = SYN;
    segment[14..16].copy_from_slice(&64240_u16.to_be_bytes()); // window size
    segment[20..].copy_from_slice(&[2, 4, 0x05, 0xb4]); // option: MSS 1460

    let checksum = checksum(source.ip(), target.ip(), &segment);
    segment[16..18].copy_from_slice(&checksum.to_be_bytes());
    segment
}

/// The TCP checksum (RFC 9293) of a segment with an even length.
fn checksum(source: IpAddr, target: IpAddr, segment: &[u8]) -> u16 {
    fn sum(bytes: &[u8]) -> u32 {
        bytes
            .chunks(2)
            .map(|word| u32::from(u16::from_be_bytes([word[0], word[1]])))
            .sum()
    }
    let sum_ip = |ip| match ip {
        IpAddr::V4(ip) => sum(&ip.octets()),
        IpAddr::V6(ip) => sum(&ip.octets()),
    };

    let pseudo_header = sum_ip(source) + sum_ip(target) + u32::from(TCP) + segment.len() as u32;
    let mut total = pseudo_header + sum(segment);
    while total > 0xffff {
        total = (total & 0xffff) + (total >> 16);
    }
    !(total as u16)
}

#[cfg(test)]
mod tests {
    // Like the other unit tests, these never open a socket. The scan itself
    // is covered by tests/syn_scan.rs, which needs root.
    use super::*;

    fn segment(flags: u8) -> [u8; 20] {
        let mut segment = [0; 20];
        segment[..2].copy_from_slice(&443_u16.to_be_bytes());
        segment[8..12].copy_from_slice(&0x0102_0304_u32.to_be_bytes());
        segment[13] = flags;
        segment
    }

    #[test]
    fn syn_segment_has_the_expected_bytes() {
        let v4 = syn_segment(
            "192.0.2.1:40000".parse().unwrap(),
            "192.0.2.2:80".parse().unwrap(),
            0x1234_5678,
        );
        assert_eq!(
            v4,
            [
                0x9c, 0x40, 0x00, 0x50, 0x12, 0x34, 0x56, 0x78, 0, 0, 0, 0, 0x60, 0x02, 0xfa, 0xf0,
                0x13, 0xf5, 0, 0, 0x02, 0x04, 0x05, 0xb4
            ]
        );
    }

    #[test]
    fn checksums_verify_for_both_families() {
        for (source, target) in [
            ("192.0.2.1:40000", "198.51.100.7:65535"),
            ("[2001:db8::1]:40000", "[2001:db8:ffff::2]:22"),
        ] {
            let source: SocketAddr = source.parse().unwrap();
            let target: SocketAddr = target.parse().unwrap();
            let segment = syn_segment(source, target, u32::MAX);

            // Summing a segment with its checksum in place gives zero.
            assert_eq!(checksum(source.ip(), target.ip(), &segment), 0);
        }
    }

    #[test]
    fn syn_ack_is_open_and_rst_is_closed() {
        let answer = |open| {
            Some(Answer {
                source_port: 443,
                acknowledges: 0x0102_0304,
                open,
            })
        };

        assert_eq!(Answer::parse(&segment(SYN | ACK)), answer(true));
        assert_eq!(Answer::parse(&segment(RST | ACK)), answer(false));
    }

    #[test]
    fn other_segments_are_not_answers() {
        for flags in [0, SYN, ACK, RST, ACK | 0x01] {
            assert_eq!(Answer::parse(&segment(flags)), None, "flags {flags:#04x}");
        }
        assert_eq!(Answer::parse(&segment(SYN | ACK)[..19]), None);
    }

    #[test]
    fn ipv4_headers_are_skipped_by_their_length() {
        let mut packet = vec![0x46; 24];
        packet.extend([1, 2, 3]);

        assert_eq!(skip_ipv4_header(&packet), Some(&[1, 2, 3][..]));
        assert_eq!(skip_ipv4_header(&packet[..10]), None);
        assert_eq!(skip_ipv4_header(&[]), None);
    }

    #[test]
    fn addresses_are_scanned_where_they_answer_from() {
        for (ip, expected) in [
            ("0.0.0.0", "127.0.0.1"),
            ("::", "::1"),
            ("::ffff:192.0.2.1", "192.0.2.1"),
            ("192.0.2.1", "192.0.2.1"),
            ("2001:db8::1", "2001:db8::1"),
        ] {
            let ip: IpAddr = ip.parse().unwrap();
            assert_eq!(wire_ip(ip), expected.parse::<IpAddr>().unwrap());
        }
    }
}
