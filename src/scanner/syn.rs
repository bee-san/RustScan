//! SYN ("half-open") scanning, for Linux.
//!
//! A connect scan asks the kernel for a whole TCP connection per port. A SYN
//! scan sends only the first packet of the handshake and reads the answer: a
//! SYN/ACK means the port is open, a RST that it is closed. Our own kernel
//! knows nothing about the connection, so it answers the SYN/ACK with a RST,
//! which ends the handshake before the target's application sees it.
//!
//! One raw socket per address family sends every probe, and one
//! [`PacketRing`] receives every answer, so the scan needs no file descriptor
//! per port. Both need root or `CAP_NET_RAW`.

use super::errors::diagnostic_error;
use super::packet_ring::PacketRing;
use super::timing::{Probe, Timing, RESEND_AFTER};
use super::{
    timed_out, GroupedSocketIterator, Next, PortStatus, ScanResults, Scanner, SocketIterator,
    WORK_PER_TURN,
};

use itertools::{iproduct, Itertools};
use libc::{BPF_ABS, BPF_B, BPF_H, BPF_IMM, BPF_IND, BPF_JEQ, BPF_JMP};
use libc::{BPF_K, BPF_LD, BPF_LDX, BPF_MSH, BPF_RET};
use socket2::{Domain, Protocol, SockFilter, Socket, Type};
use std::cmp::Reverse;
use std::collections::hash_map::{Entry, RandomState};
use std::collections::{BinaryHeap, HashMap, VecDeque};
use std::convert::TryInto;
use std::future::poll_fn;
use std::hash::BuildHasher;
use std::io;
use std::iter::Peekable;
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr, SocketAddr};
use std::task::Poll;
use std::time::Duration;
use tokio::io::unix::AsyncFd;
use tokio::net::UdpSocket;
use tokio::time::{sleep, timeout_at, Instant};

const TCP: u32 = 6;
const IPV6_HEADER: usize = 40;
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
struct Port {
    probe: Probe,
    /// When the current try began, or the last one between two tries.
    try_started: Instant,
    /// The SYNs sent in this try.
    sent: u32,
    /// Not between two tries.
    in_flight: bool,
}

impl Port {
    fn new(probe: Probe, now: Instant) -> Self {
        Self {
            probe,
            try_started: now,
            sent: 0,
            in_flight: true,
        }
    }

    fn start_try(&mut self) {
        self.sent = 0;
        self.in_flight = true;
    }
}

impl Scanner {
    /// Scans `ports` on every address with SYN probes.
    ///
    /// Fails only when the raw sockets cannot be set up, before any probe is
    /// sent.
    pub(super) async fn syn_scan(
        &self,
        ports: &[u16],
        results: &mut ScanResults<'_>,
    ) -> io::Result<()> {
        // Answers are matched by address and port, so probe every pair once.
        let ips: Vec<IpAddr> = self.ips.iter().copied().map(wire_ip).unique().collect();
        let ports: Vec<u16> = ports.iter().copied().unique().collect();

        let mut network = Network::open(&ips)?;
        let mut timing = self.timing();
        if let Some(hosts) = &mut results.hosts {
            hosts.set_ports_per_host(ports.len());
        }
        results.start(ports.len());

        let groups = self.host_groups(&ips);
        if self.interval.is_zero() {
            let targets = GroupedSocketIterator::new(groups, &ports);
            self.probe(targets, &mut network, &mut timing, results)
                .await;
        } else {
            // Scan one port (on every address of the group) at a time.
            for (i, (ips, port)) in iproduct!(groups, &ports).enumerate() {
                if i > 0 {
                    sleep(self.interval).await;
                }
                let targets = SocketIterator::new(ips, std::slice::from_ref(port));
                self.probe(targets, &mut network, &mut timing, results)
                    .await;
                if results.found_enough() {
                    break;
                }
            }
        }
        Ok(())
    }

    /// Probes every target. `timing` says how many of them may be unanswered
    /// at a time, and for how long.
    ///
    /// Like `scan_sockets`, it works in rounds of [`WORK_PER_TURN`] packets,
    /// so that answers are read while a large batch is still being sent. It
    /// returns early once `with_stop_after`'s count is reached.
    async fn probe(
        &self,
        targets: impl Iterator<Item = SocketAddr>,
        network: &mut Network,
        timing: &mut Timing,
        results: &mut ScanResults<'_>,
    ) {
        let mut targets = targets.peekable();
        let debugging = log::log_enabled!(log::Level::Debug);
        let mut waiting: HashMap<SocketAddr, Port> = HashMap::new();
        // When to look at each target again: it may need its next packet, be
        // out of time, or be ready for its next try. Targets that answered are
        // skipped once they come up.
        let mut due = BinaryHeap::new();
        // Targets that are ready for their next try.
        let mut retries = VecDeque::new();
        let mut in_flight = 0;

        loop {
            // Read the answers first, so that none is mistaken for a timeout.
            while let Some((target, open)) = network.receive() {
                let Some(port) = waiting.remove(&target) else {
                    continue;
                };
                in_flight -= usize::from(port.in_flight);
                timing.answered(target.ip(), port.probe, port.try_started.elapsed());
                let next = if open {
                    self.fmt_ports(target);
                    results.record(target.ip(), Ok(PortStatus::Open(target)))
                } else if self.report_closed {
                    self.fmt_closed_port(target);
                    results.record(target.ip(), Ok(PortStatus::Closed(target)))
                } else {
                    let refused = io::ErrorKind::ConnectionRefused.into();
                    let error = diagnostic_error(refused, target.ip(), debugging);
                    results.record(target.ip(), Err(error))
                };
                match next {
                    Next::CarryOn => {}
                    Next::StopHost(ip) => stop_host(ip, &mut waiting, &mut in_flight, timing),
                    Next::StopScan => return,
                }
            }

            let now = Instant::now();
            let batch_size = timing.batch_size();
            for _ in 0..WORK_PER_TURN {
                if in_flight >= batch_size {
                    break;
                }
                let mut new_target = None;
                if retries.is_empty() || timing.wants_new_ports() {
                    // A host that reached its open-port limit is not probed
                    // any more.
                    for target in targets.by_ref() {
                        if !results.is_stopped(target.ip()) {
                            new_target = Some(target);
                            break;
                        }
                    }
                }
                let target = if let Some(target) = new_target {
                    waiting.insert(target, Port::new(timing.start(), now));
                    target
                } else if let Some(target) = retries.pop_front() {
                    let Some(port) = waiting.get_mut(&target) else {
                        continue;
                    };
                    port.start_try();
                    target
                } else {
                    break;
                };
                due.push(Reverse((now, target)));
                in_flight += 1;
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
                let Some(port) = waiting.get_mut(&target) else {
                    continue;
                };

                if !port.in_flight {
                    if timing.is_urgent(&port.probe) {
                        retries.push_front(target);
                    } else {
                        retries.push_back(target);
                    }
                    continue;
                }
                if port.sent == 0 {
                    port.try_started = now;
                }
                let elapsed = now - port.try_started;
                let (error, next) =
                    if let Some(check) = timing.next_check(target.ip(), &port.probe, elapsed) {
                        let sent = if elapsed >= RESEND_AFTER * port.sent {
                            port.sent += 1;
                            network.send_syn(target)
                        } else {
                            Ok(())
                        };
                        match sent {
                            Ok(()) => {
                                let next = check.min(RESEND_AFTER * port.sent);
                                due.push(Reverse((port.try_started + next, target)));
                                continue;
                            }
                            Err(e) if e.kind() == io::ErrorKind::WouldBlock => {
                                port.sent -= 1;
                                due.push(Reverse((now, target)));
                                blocked = Some(target);
                                break;
                            }
                            Err(e) => (e, timing.failed(port.probe, elapsed)),
                        }
                    } else {
                        let next = timing.unanswered(target.ip(), port.probe, elapsed);
                        (timed_out(), next)
                    };

                in_flight -= 1;
                if let Some(probe) = next {
                    let pause = timing.pause(target.ip(), &probe, elapsed);
                    port.probe = probe;
                    port.in_flight = false;
                    due.push(Reverse((now + pause, target)));
                } else {
                    waiting.remove(&target);
                    let error = diagnostic_error(error, target.ip(), debugging);
                    // An open port is the only thing that stops a host or the
                    // scan, and this is not one.
                    results.record(target.ip(), Err(error));
                }
            }

            skip_stopped(&mut targets, results);
            let more_to_start = in_flight < timing.batch_size()
                && (!retries.is_empty() || targets.peek().is_some());
            match due.peek() {
                // Nothing to do until a packet arrives or can be sent, or
                // the next target is due.
                Some(&Reverse((when, _)))
                    if blocked.is_some()
                        || (when > now && !more_to_start && !waiting.is_empty()) =>
                {
                    let when = when.max(now + Duration::from_millis(1));
                    let _ = timeout_at(when, network.ready(blocked)).await;
                }
                _ => tokio::task::yield_now().await,
            }
        }
    }
}

/// Drops the ports of `ip` that are waiting for an answer, for a host that
/// reached its open-port limit. `timing` hears of them, so that the round
/// they were part of can end.
fn stop_host(
    ip: IpAddr,
    waiting: &mut HashMap<SocketAddr, Port>,
    in_flight: &mut usize,
    timing: &mut Timing,
) {
    waiting.retain(|target, port| {
        let is_ours = target.ip() == ip;
        if is_ours {
            if port.in_flight {
                *in_flight -= 1;
            }
            timing.cancelled(&port.probe);
        }
        !is_ours
    });
}

/// Removes the targets of hosts that reached their open-port limit, so that
/// the one at the front of `targets` is a target that will be probed.
fn skip_stopped(
    targets: &mut Peekable<impl Iterator<Item = SocketAddr>>,
    results: &ScanResults<'_>,
) {
    while targets
        .peek()
        .is_some_and(|target| results.is_stopped(target.ip()))
    {
        targets.next();
    }
}

/// Sends the probes of one scan and receives the answers.
struct Network {
    /// At most one per address family.
    links: Vec<Link>,
    /// The local address each target is reached from.
    sources: HashMap<IpAddr, IpAddr>,
    /// Derives the sequence numbers. It is seeded randomly for every scan, so
    /// other hosts cannot guess them and forge an answer.
    secret: RandomState,
}

/// The sockets for one address family, registered with Tokio.
struct Link {
    domain: Domain,
    /// Tokio and std have no raw socket type. A UDP socket is only a wrapper
    /// around `sendto` and `recvfrom`, which is all a raw socket needs.
    sender: UdpSocket,
    receiver: AsyncFd<PacketRing>,
    source_port: u16,
    _reservation: Socket,
}

impl Network {
    /// Must be called from within a Tokio runtime.
    fn open(ips: &[IpAddr]) -> io::Result<Self> {
        let links = domains(ips).map(|domain| {
            let sockets = Sockets::open(domain)?;
            Ok(Link {
                domain,
                sender: UdpSocket::from_std(sockets.sender.into())?,
                // SAFETY: the ring owns its socket and only closes it when dropped.
                receiver: unsafe { AsyncFd::register(sockets.receiver)? },
                source_port: sockets.source_port,
                _reservation: sockets.reservation,
            })
        });
        Ok(Self {
            links: links.collect::<io::Result<_>>()?,
            sources: HashMap::new(),
            secret: RandomState::new(),
        })
    }

    fn send_syn(&mut self, target: SocketAddr) -> io::Result<()> {
        let source = match self.sources.entry(target.ip()) {
            Entry::Occupied(entry) => *entry.get(),
            Entry::Vacant(entry) => *entry.insert(source_ip(target)?),
        };
        let domain = Domain::for_address(target);
        let link = self
            .links
            .iter()
            .find(|link| link.domain == domain)
            .ok_or(io::ErrorKind::Unsupported)?;
        let source = SocketAddr::new(source, link.source_port);
        let segment = syn_segment(source, target, sequence(&self.secret, target));

        // The port is in the segment. In the address of a raw socket it would
        // be taken for a protocol number.
        link.sender
            .try_send_to(&segment, SocketAddr::new(target.ip(), 0))
            .map(drop)
    }

    /// Returns the next target that answered, and whether its port is open.
    fn receive(&mut self) -> Option<(SocketAddr, bool)> {
        for link in &mut self.links {
            while let Some(answer) = link.receiver.get_mut().next_packet(Answer::parse) {
                let Some(answer) = answer else { continue };
                if answer.acknowledges == sequence(&self.secret, answer.from).wrapping_add(1) {
                    return Some((answer.from, answer.open));
                }
            }
        }
        None
    }

    /// Waits until a packet has arrived or, if sending to `blocked` failed
    /// because the send buffer was full, until there is room again.
    async fn ready(&mut self, blocked: Option<SocketAddr>) {
        let blocked = blocked.map(Domain::for_address);
        poll_fn(|cx| {
            // Poll them all, so that each of them can wake up the scan.
            let mut ready = false;
            for link in &mut self.links {
                if let Poll::Ready(guard) = link.receiver.poll_read_ready_mut(cx) {
                    // The caller now reads until the ring is empty.
                    let _ = guard.map(|mut guard| guard.clear_ready());
                    ready = true;
                }
                if blocked == Some(link.domain) {
                    ready |= link.sender.poll_send_ready(cx).is_ready();
                }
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

/// The sequence number of the SYN for `target`, which its answer has to
/// acknowledge.
fn sequence(secret: &RandomState, target: SocketAddr) -> u32 {
    secret.hash_one(target) as u32
}

/// The sockets for one address family.
struct Sockets {
    /// Sends TCP segments; the kernel adds the IP header.
    sender: Socket,
    receiver: PacketRing,
    /// The source port of every probe.
    source_port: u16,
    /// Keeps `source_port` from being given to another program. It is neither
    /// connected nor listening, so the kernel still resets the handshakes.
    reservation: Socket,
}

impl Sockets {
    fn open(domain: Domain) -> io::Result<Self> {
        let sender = raw_socket(domain)?;
        // It would also receive a copy of every TCP packet. Drop them all.
        sender.attach_filter(&[SockFilter::new((BPF_RET | BPF_K) as u16, 0, 0, 0)])?;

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

        Ok(Self {
            sender,
            receiver: PacketRing::open(domain, &port_filter(domain, source_port))?,
            source_port,
            reservation,
        })
    }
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

/// What a packet says about the port it came from.
#[derive(Debug, PartialEq, Eq)]
struct Answer {
    from: SocketAddr,
    acknowledges: u32,
    open: bool,
}

impl Answer {
    /// Returns `None` for packets that do not answer a SYN.
    fn parse(packet: &[u8]) -> Option<Self> {
        let (ip, header) = if packet.first()? >> 4 == 4 {
            let ip: [u8; 4] = packet.get(12..16)?.try_into().ok()?;
            (IpAddr::from(ip), usize::from(packet[0] & 0x0f) * 4)
        } else {
            let ip: [u8; 16] = packet.get(8..24)?.try_into().ok()?;
            (IpAddr::from(ip), IPV6_HEADER)
        };
        let tcp: &[u8; 20] = packet.get(header..header + 20)?.try_into().ok()?;

        let flags = tcp[13];
        if flags & ACK == 0 || flags & (SYN | RST) == 0 {
            return None;
        }
        Some(Self {
            from: SocketAddr::new(ip, u16::from_be_bytes([tcp[0], tcp[1]])),
            acknowledges: u32::from_be_bytes([tcp[8], tcp[9], tcp[10], tcp[11]]),
            open: flags & RST == 0,
        })
    }
}

/// The address families that occur in `ips`.
fn domains(ips: &[IpAddr]) -> impl Iterator<Item = Domain> {
    let v4 = ips.iter().any(IpAddr::is_ipv4).then_some(Domain::IPV4);
    let v6 = ips.iter().any(IpAddr::is_ipv6).then_some(Domain::IPV6);
    v4.into_iter().chain(v6)
}

/// Lets the kernel drop every packet that is not TCP or not for `port`.
fn port_filter(domain: Domain, port: u16) -> [SockFilter; 7] {
    let op = |code: u32, jt, jf, k| SockFilter::new(code as u16, jt, jf, k);
    // Where the IP header has the protocol, and how to get its own length.
    let (protocol, header_length) = if domain == Domain::IPV4 {
        (9, op(BPF_LDX | BPF_B | BPF_MSH, 0, 0, 0))
    } else {
        (6, op(BPF_LDX | BPF_IMM, 0, 0, IPV6_HEADER as u32))
    };
    [
        op(BPF_LD | BPF_B | BPF_ABS, 0, 0, protocol),
        op(BPF_JMP | BPF_JEQ | BPF_K, 0, 4, TCP),
        header_length,
        op(BPF_LD | BPF_H | BPF_IND, 0, 0, 2), // the destination port
        op(BPF_JMP | BPF_JEQ | BPF_K, 0, 1, u32::from(port)),
        op(BPF_RET | BPF_K, 0, 0, u32::MAX), // keep the packet
        op(BPF_RET | BPF_K, 0, 0, 0),        // drop it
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

    let pseudo_header = sum_ip(source) + sum_ip(target) + TCP + segment.len() as u32;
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

    const V4: &str = "192.0.2.1:443";
    const V6: &str = "[2001:db8::1]:443";

    /// A packet from `source` with the given TCP flags that acknowledges
    /// 0x01020304. The IPv4 header has an option, so it is 24 bytes long.
    fn packet(source: &str, flags: u8) -> Vec<u8> {
        let source: SocketAddr = source.parse().unwrap();
        let mut packet = match source.ip() {
            IpAddr::V4(ip) => {
                let mut header = vec![0; 24];
                header[0] = 0x46;
                header[12..16].copy_from_slice(&ip.octets());
                header
            }
            IpAddr::V6(ip) => {
                let mut header = vec![0; 40];
                header[0] = 0x60;
                header[8..24].copy_from_slice(&ip.octets());
                header
            }
        };
        let mut tcp = [0; 20];
        tcp[..2].copy_from_slice(&source.port().to_be_bytes());
        tcp[8..12].copy_from_slice(&[1, 2, 3, 4]);
        tcp[13] = flags;
        packet.extend(tcp);
        packet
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
        for source in [V4, V6] {
            for (flags, open) in [(SYN | ACK, true), (RST | ACK, false)] {
                let answer = Answer {
                    from: source.parse().unwrap(),
                    acknowledges: 0x0102_0304,
                    open,
                };
                assert_eq!(Answer::parse(&packet(source, flags)), Some(answer));
            }
        }
    }

    #[test]
    fn other_packets_are_not_answers() {
        for source in [V4, V6] {
            for flags in [0, SYN, ACK, RST, ACK | 0x01] {
                assert_eq!(Answer::parse(&packet(source, flags)), None);
            }
            // Cut off anywhere.
            let packet = packet(source, SYN | ACK);
            for length in 0..packet.len() {
                assert_eq!(Answer::parse(&packet[..length]), None);
            }
        }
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
