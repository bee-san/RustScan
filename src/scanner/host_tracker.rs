//! Notices when the last port of a host has been scanned.

use super::PortStatus;
use std::collections::HashMap;
use std::io;
use std::net::IpAddr;

/// Everything the scan found out about one host.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct HostScan {
    pub ip: IpAddr,
    /// In ascending order.
    pub open_ports: Vec<u16>,
    /// In ascending order. Always empty unless the scanner reports closed ports.
    pub closed_ports: Vec<u16>,
    /// True when the host reached the open-port limit of
    /// [`Scanner::with_max_open_ports_per_host`](crate::scanner::Scanner::with_max_open_ports_per_host):
    /// the rest of its ports were not scanned.
    pub stopped: bool,
}

/// Collects the results of each host and hands them over once every port of
/// the host has been scanned.
pub(super) struct HostTracker<'c> {
    ports_per_host: usize,
    /// How many ports have been scanned, for hosts that have some left.
    scanned: HashMap<IpAddr, usize>,
    /// Hosts with open or closed ports.
    found: HashMap<IpAddr, HostScan>,
    on_host_done: &'c mut (dyn FnMut(HostScan) + Send),
}

impl<'c> HostTracker<'c> {
    pub(super) fn new(
        ports_per_host: usize,
        on_host_done: &'c mut (dyn FnMut(HostScan) + Send),
    ) -> Self {
        Self {
            ports_per_host,
            scanned: HashMap::new(),
            found: HashMap::new(),
            on_host_done,
        }
    }

    /// For a scan that leaves out duplicate ports. Call it before `record`.
    #[cfg(target_os = "linux")]
    pub(super) fn set_ports_per_host(&mut self, ports: usize) {
        self.ports_per_host = ports;
    }

    /// Takes the outcome of one port of `ip`.
    pub(super) fn record(&mut self, ip: IpAddr, result: &io::Result<PortStatus>) {
        if let Ok(status) = result {
            let host = self.found.entry(ip).or_insert_with(|| HostScan {
                ip,
                open_ports: Vec::new(),
                closed_ports: Vec::new(),
                stopped: false,
            });
            match status {
                PortStatus::Open(socket) => host.open_ports.push(socket.port()),
                PortStatus::Closed(socket) => host.closed_ports.push(socket.port()),
            }
        }

        let scanned = self.scanned.entry(ip).or_default();
        *scanned += 1;
        if *scanned < self.ports_per_host {
            return;
        }
        self.scanned.remove(&ip);
        if let Some(host) = self.found.remove(&ip) {
            self.hand_over(host);
        }
    }

    /// Hands over a host that reached the open-port limit, without waiting
    /// for the ports that will not be scanned any more.
    pub(super) fn stop_host(&mut self, ip: IpAddr) {
        self.scanned.remove(&ip);
        if let Some(mut host) = self.found.remove(&ip) {
            host.stopped = true;
            self.hand_over(host);
        }
    }

    /// Hands over the hosts that have some ports left, for a scan that ended
    /// early.
    pub(super) fn finish(mut self) {
        let mut hosts: Vec<HostScan> = std::mem::take(&mut self.found).into_values().collect();
        hosts.sort_unstable_by_key(|host| host.ip);
        for host in hosts {
            self.hand_over(host);
        }
    }

    fn hand_over(&mut self, mut host: HostScan) {
        for ports in [&mut host.open_ports, &mut host.closed_ports] {
            ports.sort_unstable();
            ports.dedup();
        }
        (self.on_host_done)(host);
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::net::SocketAddr;

    #[test]
    fn hosts_are_reported_once_their_last_port_is_scanned() {
        let hosts: Vec<IpAddr> = (1..=3).map(|i| IpAddr::from([192, 0, 2, i])).collect();
        let open = |ip, port| Ok(PortStatus::Open(SocketAddr::new(ip, port)));
        let closed = |ip, port| Ok(PortStatus::Closed(SocketAddr::new(ip, port)));
        let filtered = || Err(io::ErrorKind::TimedOut.into());

        // The outcome of each port, and the hosts done after it.
        let steps = [
            (hosts[0], open(hosts[0], 443), vec![]),
            (hosts[1], filtered(), vec![]),
            (hosts[2], filtered(), vec![]),
            (hosts[0], filtered(), vec![]),
            (hosts[0], open(hosts[0], 80), vec![hosts[0]]),
            (hosts[1], closed(hosts[1], 80), vec![hosts[0]]),
            // Nothing was found here, so there is nothing to report.
            (hosts[2], filtered(), vec![hosts[0]]),
            (hosts[2], filtered(), vec![hosts[0]]),
            (hosts[1], open(hosts[1], 22), vec![hosts[0], hosts[1]]),
        ];

        let done = std::sync::Mutex::new(Vec::new());
        let mut on_host_done = |host| done.lock().unwrap().push(host);
        let mut tracker = HostTracker::new(3, &mut on_host_done);
        for (ip, result, expected) in steps {
            tracker.record(ip, &result);
            let ips: Vec<IpAddr> = done
                .lock()
                .unwrap()
                .iter()
                .map(|h: &HostScan| h.ip)
                .collect();
            assert_eq!(ips, expected);
        }
        assert!(tracker.scanned.is_empty() && tracker.found.is_empty());

        // The scan ends early, with a port left on this one.
        tracker.record(hosts[2], &open(hosts[2], 80));
        tracker.finish();

        assert_eq!(
            *done.lock().unwrap(),
            [
                HostScan {
                    ip: hosts[0],
                    open_ports: vec![80, 443],
                    closed_ports: vec![],
                    stopped: false,
                },
                HostScan {
                    ip: hosts[1],
                    open_ports: vec![22],
                    closed_ports: vec![80],
                    stopped: false,
                },
                HostScan {
                    ip: hosts[2],
                    open_ports: vec![80],
                    closed_ports: vec![],
                    stopped: false,
                },
            ]
        );
    }

    #[test]
    fn a_stopped_host_is_handed_over_at_once() {
        let hosts: Vec<IpAddr> = (1..=2).map(|i| IpAddr::from([192, 0, 2, i])).collect();
        let open = |ip, port| Ok(PortStatus::Open(SocketAddr::new(ip, port)));
        let done = std::sync::Mutex::new(Vec::new());
        let mut on_host_done = |host| done.lock().unwrap().push(host);
        let mut tracker = HostTracker::new(5, &mut on_host_done);

        tracker.record(hosts[0], &open(hosts[0], 80));
        tracker.record(hosts[0], &open(hosts[0], 443));
        tracker.record(hosts[1], &open(hosts[1], 22));
        assert!(done.lock().unwrap().is_empty());

        // The host reached its limit after two of its five ports.
        tracker.stop_host(hosts[0]);
        assert_eq!(
            *done.lock().unwrap(),
            [HostScan {
                ip: hosts[0],
                open_ports: vec![80, 443],
                closed_ports: vec![],
                stopped: true,
            }]
        );

        // Nothing that arrives for it after that is reported again.
        tracker.record(hosts[0], &open(hosts[0], 8080));
        assert_eq!(done.lock().unwrap().len(), 1);
    }
}
