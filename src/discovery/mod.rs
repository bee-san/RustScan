//! Finding out which hosts are up before scanning their ports.
//!
//! This is what `--host-discovery` and `--list-hosts` use. A host is "up" when
//! a probe proves that something is there: a TCP connection that opens, one
//! that is refused, or, where this system allows ICMP sockets, an ICMP echo
//! reply. Hosts that no probe proves are reported as skipped and are not
//! scanned by the caller.
//!
//! The user guide is `docs/host-discovery.md`.

#[cfg(target_os = "linux")]
mod icmp;

/// ICMP echo probes exist on Linux only; elsewhere the TCP probes decide.
#[cfg(not(target_os = "linux"))]
mod icmp {
    use std::io;
    use std::net::IpAddr;
    use std::time::Duration;

    pub(super) fn sweep(_hosts: &[IpAddr], _timeout: Duration) -> io::Result<Option<Vec<bool>>> {
        Ok(None)
    }
}

use std::fmt;
use std::io;
use std::net::{IpAddr, Shutdown, SocketAddr};
#[cfg(unix)]
use std::net::{Ipv4Addr, Ipv6Addr};
use std::time::Duration;

use futures::stream::{self, StreamExt};
use tokio::net::TcpStream;
use tokio::time::timeout as wait;

use crate::scanner::is_descriptor_exhaustion;

/// The ports that probes connect to when the user names none: the most common
/// ones, so that the first probe round proves most hosts that run a service.
pub const DEFAULT_PORTS: [u16; 3] = [22, 80, 443];

/// Adds the duplicates and the port 0 filter listed in `ports` out: the ports
/// that probes should try, in the order given.
fn probe_ports(ports: &[u16]) -> Vec<u16> {
    let mut seen = Vec::new();
    for &port in ports {
        if port != 0 && !seen.contains(&port) {
            seen.push(port);
        }
    }
    seen
}

pub fn open_port_is_scanned(
    socket: SocketAddr,
    scan_ports: &[u16],
    cdn_hosts: &[IpAddr],
    cdn_ports: &[u16],
) -> bool {
    let ports = if cdn_hosts.contains(&socket.ip()) {
        cdn_ports
    } else {
        scan_ports
    };
    ports.contains(&socket.port())
}

/// What the probes found out about the targets.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct Discovery {
    /// Hosts that answered a probe, in the order of the addresses given.
    pub live: Vec<IpAddr>,
    /// Hosts that no probe could prove to be up, in the order of the
    /// addresses given. These were not scanned by the caller.
    pub skipped: Vec<IpAddr>,
    /// Open ports that a TCP probe found, in address and port order. A probe
    /// connects to these ports, so they are open; the caller reports them
    /// when they are within the ports it scans.
    pub open_ports: Vec<SocketAddr>,
    /// Whether ICMP echo probes ran (Linux, and this process may open an
    /// ICMP socket).
    pub icmp: bool,
}

/// Why host discovery could not finish. None of these means the host is down.
#[derive(Debug)]
pub enum DiscoveryError {
    /// This system has no route to the address. Every host of that family
    /// would look dead, so the caller must not treat them that way.
    NetworkUnreachable(IpAddr),
    /// The process ran out of open files.
    TooManyFiles,
    /// Any other failure to probe: something is wrong on our side.
    Io {
        ip: IpAddr,
        port: u16,
        error: io::Error,
    },
}

impl fmt::Display for DiscoveryError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::NetworkUnreachable(ip) => write!(
                f,
                "the network is unreachable for {ip}, so host discovery cannot tell \
                 which hosts are up. Check the route, or scan without --host-discovery."
            ),
            Self::TooManyFiles => write!(
                f,
                "too many open files: host discovery ran out of file descriptors, \
                 which says nothing about the hosts. Raise the limit with --ulimit, \
                 or lower --batch-size."
            ),
            Self::Io { ip, port, error } => {
                write!(f, "could not probe {ip} port {port}: {error}")
            }
        }
    }
}

impl std::error::Error for DiscoveryError {
    fn source(&self) -> Option<&(dyn std::error::Error + 'static)> {
        match self {
            Self::Io { error, .. } => Some(error),
            Self::NetworkUnreachable(_) | Self::TooManyFiles => None,
        }
    }
}

/// What one TCP probe said about its host.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Probe {
    /// The connection opened: the host is up and the port is open.
    Open,
    /// The host refused the connection: it is up.
    Refused,
    /// Nothing came back in time, or the host can't be reached: no answer.
    NoAnswer,
}

/// Probes `ips` and sorts them into the hosts that answered and the hosts
/// that did not.
///
/// ICMP echo is tried first where this process may open an ICMP socket, then
/// each port of `ports` in turn: a host that has answered is not probed
/// again. Each probe waits `timeout`, and at most `batch_size` probes are in
/// flight at a time.
///
/// # Errors
///
/// Returns an error when the system has no route to an address, when the
/// process runs out of file descriptors, or when a probe fails for another
/// reason: none of those mean that a host is down.
pub async fn discover(
    ips: &[IpAddr],
    ports: &[u16],
    timeout: Duration,
    batch_size: usize,
) -> Result<Discovery, DiscoveryError> {
    let ports = probe_ports(ports);
    let batch_size = batch_size.max(1);
    let mut up = vec![false; ips.len()];
    let mut open_ports = Vec::new();
    let mut icmp = false;

    // ICMP echo, where the system lets us send it.
    if !ips.is_empty() {
        let hosts = ips.to_vec();
        let replies = tokio::task::spawn_blocking(move || icmp::sweep(&hosts, timeout))
            .await
            .map_err(|e| DiscoveryError::Io {
                ip: ips[0],
                port: 0,
                error: io::Error::other(e),
            })?;
        match replies {
            Ok(Some(answered)) => {
                icmp = true;
                for (i, answered) in answered.into_iter().enumerate() {
                    up[i] = answered;
                }
            }
            // No ICMP socket for these addresses: the TCP probes decide.
            Ok(None) => {}
            Err(error) => {
                return Err(if is_descriptor_exhaustion(&error) {
                    DiscoveryError::TooManyFiles
                } else if error.kind() == io::ErrorKind::NetworkUnreachable {
                    DiscoveryError::NetworkUnreachable(ips[0])
                } else {
                    DiscoveryError::Io {
                        ip: ips[0],
                        port: 0,
                        error,
                    }
                });
            }
        }
    }

    // TCP probes: one round per probe port, for the hosts that have not
    // answered yet.
    for &port in &ports {
        let todo: Vec<usize> = (0..ips.len()).filter(|&i| !up[i]).collect();
        if todo.is_empty() {
            break;
        }
        let probes: Vec<(usize, io::Result<Probe>)> =
            stream::iter(todo.iter().map(|&i| (i, SocketAddr::new(ips[i], port))))
                .map(|(i, socket)| async move { (i, probe_tcp(socket, timeout).await) })
                .buffer_unordered(batch_size)
                .collect()
                .await;

        for (i, result) in probes {
            match result {
                Ok(Probe::Open) => {
                    up[i] = true;
                    open_ports.push(SocketAddr::new(ips[i], port));
                }
                Ok(Probe::Refused) => up[i] = true,
                Ok(Probe::NoAnswer) => {}
                Err(error) => {
                    return Err(if is_descriptor_exhaustion(&error) {
                        DiscoveryError::TooManyFiles
                    } else if error.kind() == io::ErrorKind::NetworkUnreachable {
                        DiscoveryError::NetworkUnreachable(ips[i])
                    } else {
                        DiscoveryError::Io {
                            ip: ips[i],
                            port,
                            error,
                        }
                    });
                }
            }
        }
    }

    open_ports.sort_unstable_by_key(|socket| (socket.ip(), socket.port()));
    let mut live = Vec::new();
    let mut skipped = Vec::new();
    for (i, &ip) in ips.iter().enumerate() {
        if up[i] {
            live.push(ip);
        } else {
            skipped.push(ip);
        }
    }
    Ok(Discovery {
        live,
        skipped,
        open_ports,
        icmp,
    })
}

/// Connects to `socket` and says what the answer means for the host.
///
/// Returns an error only for failures that say something is wrong on our
/// side (a missing route, no file descriptor, ...); "no answer" and a refusal
/// are outcomes, not errors.
async fn probe_tcp(socket: SocketAddr, timeout: Duration) -> io::Result<Probe> {
    match wait(timeout, TcpStream::connect(socket)).await {
        // Nothing came back before the timeout. The host may be down, or a
        // firewall may drop our packets.
        Err(_elapsed) => Ok(Probe::NoAnswer),
        Ok(Ok(stream)) => {
            if reaches_itself(&stream) {
                // On this computer the system can give a connection the port
                // it is connecting to as its own source port; nothing listens
                // there, but the connection reaches itself. That is a refused
                // port (see `refuse_own_connection` in the scanner).
                return Ok(Probe::Refused);
            }
            // Like the scanner, close both halves before the stream is dropped.
            let _ = stream
                .into_std()
                .and_then(|std| std.shutdown(Shutdown::Both));
            Ok(Probe::Open)
        }
        Ok(Err(error)) => match error.kind() {
            // The host answered with a reset instead of accepting or refusing.
            io::ErrorKind::ConnectionRefused | io::ErrorKind::ConnectionReset => Ok(Probe::Refused),
            io::ErrorKind::TimedOut | io::ErrorKind::HostUnreachable => Ok(Probe::NoAnswer),
            // Connecting to a broadcast address without permission, which a
            // CIDR block like 10.0.0.0/24 has in it: nothing is listening
            // there, and it says nothing about the other addresses.
            io::ErrorKind::PermissionDenied => Ok(Probe::NoAnswer),
            // On Unix, the kernel answers a connection to the broadcast
            // address of a local network with "network unreachable" (see
            // `is_local_broadcast`). Any other address that says that is an
            // error of ours, which the caller reports.
            io::ErrorKind::NetworkUnreachable if is_local_broadcast(socket.ip()) => {
                Ok(Probe::NoAnswer)
            }
            _ => Err(error),
        },
    }
}

/// Whether `ip` is the broadcast address of a network this computer is on.
///
/// A CIDR block has one in it, and the kernel refuses to connect to it.
#[cfg(unix)]
fn is_local_broadcast(ip: IpAddr) -> bool {
    use std::ptr;

    let mut addrs: *mut libc::ifaddrs = ptr::null_mut();
    // SAFETY: `getifaddrs` fills in a list, which `freeifaddrs` frees below.
    if unsafe { libc::getifaddrs(&mut addrs) } != 0 {
        return false;
    }
    let mut found = false;
    let mut cursor = addrs;
    while !cursor.is_null() {
        // SAFETY: the list is valid until it is freed.
        let interface = unsafe { &*cursor };
        let is_broadcast = interface.ifa_flags & libc::IFF_BROADCAST as libc::c_uint != 0;
        let address = if is_broadcast {
            broadcast_address(interface)
        } else {
            ptr::null()
        };
        if !address.is_null() {
            // SAFETY: not null, and the family says how big it is.
            if sockaddr_ip(unsafe { &*address }) == Some(ip) {
                found = true;
                break;
            }
        }
        cursor = interface.ifa_next;
    }
    // SAFETY: the list came from `getifaddrs`.
    unsafe { libc::freeifaddrs(addrs) };
    found
}

#[cfg(all(unix, any(target_os = "linux", target_os = "android")))]
fn broadcast_address(interface: &libc::ifaddrs) -> *const libc::sockaddr {
    // `ifa_broadaddr` in C, which is the `ifa_ifu` union in libc's struct.
    interface.ifa_ifu.cast_const()
}

#[cfg(all(
    unix,
    any(
        target_os = "macos",
        target_os = "ios",
        target_os = "freebsd",
        target_os = "dragonfly",
        target_os = "netbsd",
        target_os = "openbsd"
    )
))]
fn broadcast_address(interface: &libc::ifaddrs) -> *const libc::sockaddr {
    interface.ifa_dstaddr.cast_const()
}

#[cfg(all(
    unix,
    not(any(
        target_os = "linux",
        target_os = "android",
        target_os = "macos",
        target_os = "ios",
        target_os = "freebsd",
        target_os = "dragonfly",
        target_os = "netbsd",
        target_os = "openbsd"
    ))
))]
fn broadcast_address(_interface: &libc::ifaddrs) -> *const libc::sockaddr {
    std::ptr::null()
}

#[cfg(unix)]
fn sockaddr_ip(address: &libc::sockaddr) -> Option<IpAddr> {
    if address.sa_family as i32 == libc::AF_INET {
        // SAFETY: the family says that this is a sockaddr_in.
        let address = unsafe { *std::ptr::from_ref(address).cast::<libc::sockaddr_in>() };
        Some(IpAddr::from(Ipv4Addr::from(
            address.sin_addr.s_addr.to_ne_bytes(),
        )))
    } else if address.sa_family as i32 == libc::AF_INET6 {
        // SAFETY: the family says that this is a sockaddr_in6.
        let address = unsafe { *std::ptr::from_ref(address).cast::<libc::sockaddr_in6>() };
        Some(IpAddr::from(Ipv6Addr::from(address.sin6_addr.s6_addr)))
    } else {
        None
    }
}

#[cfg(not(unix))]
fn is_local_broadcast(_ip: IpAddr) -> bool {
    false
}

fn reaches_itself(stream: &TcpStream) -> bool {
    matches!((stream.local_addr(), stream.peer_addr()), (Ok(own), Ok(peer)) if own == peer)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn probe_ports_skip_zero_and_duplicates() {
        assert_eq!(
            probe_ports(&[80, 0, 22, 80, 443, 0, 22]),
            vec![80, 22, 443],
            "the order given, once each, without port 0"
        );
        assert!(probe_ports(&[]).is_empty());
        assert_eq!(probe_ports(&DEFAULT_PORTS), DEFAULT_PORTS.to_vec());
    }

    #[test]
    fn open_ports_from_discovery_are_reported_only_when_the_host_scans_them() {
        let normal: IpAddr = "192.0.2.1".parse().unwrap();
        let cdn: IpAddr = "203.0.113.5".parse().unwrap();
        let scan_ports = [22, 80, 443];
        let cdn_ports = [80];
        let cdn_hosts = [cdn];
        let socket = |ip: IpAddr, port: u16| SocketAddr::new(ip, port);

        assert!(open_port_is_scanned(
            socket(normal, 22),
            &scan_ports,
            &cdn_hosts,
            &cdn_ports
        ));
        assert!(!open_port_is_scanned(
            socket(normal, 8080),
            &scan_ports,
            &cdn_hosts,
            &cdn_ports
        ));
        assert!(open_port_is_scanned(
            socket(cdn, 80),
            &scan_ports,
            &cdn_hosts,
            &cdn_ports
        ));
        assert!(!open_port_is_scanned(
            socket(cdn, 443),
            &scan_ports,
            &cdn_hosts,
            &cdn_ports
        ));
        assert!(!open_port_is_scanned(
            socket(cdn, 80),
            &scan_ports,
            &cdn_hosts,
            &[]
        ));
    }

    #[test]
    fn the_default_ports_are_a_small_common_set() {
        assert_eq!(DEFAULT_PORTS, [22, 80, 443]);
    }

    #[cfg(unix)]
    #[test]
    fn a_missing_file_descriptor_is_our_error_and_not_a_dead_host() {
        for code in [libc::EMFILE, libc::ENFILE] {
            let error = io::Error::from_raw_os_error(code);
            assert!(is_descriptor_exhaustion(&error));
        }
        let exhausted = DiscoveryError::TooManyFiles;
        assert!(exhausted.to_string().contains("too many open files"));
        assert!(exhausted.to_string().contains("--batch-size"));
    }

    #[test]
    fn a_missing_route_is_our_error_and_not_a_dead_host() {
        let ip: IpAddr = "2001:db8::1".parse().unwrap();
        let error = DiscoveryError::NetworkUnreachable(ip);
        let message = error.to_string();
        assert!(message.contains("2001:db8::1"), "{}", message);
        assert!(message.contains("host discovery"), "{}", message);

        #[cfg(unix)]
        {
            let raw = io::Error::from_raw_os_error(libc::ENETUNREACH);
            assert_eq!(raw.kind(), io::ErrorKind::NetworkUnreachable);
        }
    }

    #[cfg(unix)]
    #[test]
    fn a_host_that_cannot_be_reached_is_no_answer() {
        // EHOSTUNREACH is what the kernel answers for a dead host on the
        // local network whose ARP request was never answered.
        let error = io::Error::from_raw_os_error(libc::EHOSTUNREACH);
        assert_eq!(error.kind(), io::ErrorKind::HostUnreachable);
    }

    #[tokio::test]
    async fn nothing_to_probe_needs_no_network() {
        let found = discover(&[], &[80], Duration::from_millis(50), 10)
            .await
            .unwrap();
        assert_eq!(
            found,
            Discovery {
                live: Vec::new(),
                skipped: Vec::new(),
                open_ports: Vec::new(),
                icmp: false,
            }
        );
    }
}
