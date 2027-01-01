//! Compares a SYN scan with a connect scan of localhost.
//!
//! Raw sockets need root, and the other tests never open sockets, so these
//! only run on request:
//!
//! ```text
//! cargo test --config 'target."cfg(target_os = \"linux\")".runner = "sudo"' \
//!     --test syn_scan -- --ignored
//! ```
#![cfg(target_os = "linux")]

use rustscan::input::{PortRanges, ScanOrder};
use rustscan::port_strategy::PortStrategy;
use rustscan::scanner::{check_syn_scan, PortStatus, Scanner};
use std::net::{IpAddr, SocketAddr, TcpListener};
use std::time::{Duration, Instant};

fn scanner(ips: &[IpAddr], first: u16, last: u16) -> Scanner {
    let range = Some(PortRanges(vec![(first, last)]));
    Scanner::new(
        ips,
        500,
        Duration::from_millis(1500),
        1,
        true,
        PortStrategy::pick(&range, None, ScanOrder::Serial),
        true,
        vec![],
        false,
    )
    .with_closed_ports()
}

/// Returns the open and the closed sockets, sorted.
fn run(scanner: &Scanner) -> (Vec<SocketAddr>, Vec<SocketAddr>) {
    let runtime = tokio::runtime::Builder::new_current_thread()
        .enable_all()
        .build()
        .unwrap();
    let (mut open, mut closed) = (vec![], vec![]);
    for status in runtime.block_on(scanner.run_with_status()) {
        match status {
            PortStatus::Open(socket) => open.push(socket),
            PortStatus::Closed(socket) => closed.push(socket),
        }
    }
    open.sort();
    closed.sort();
    (open, closed)
}

fn compare(ip: &str) {
    let ips = [ip.parse().unwrap()];
    check_syn_scan(&ips).expect("run this test as root");

    let listeners: Vec<_> = (0..20)
        .map(|_| TcpListener::bind((ips[0], 0)).unwrap())
        .collect();
    let mut expected: Vec<_> = listeners.iter().map(|l| l.local_addr().unwrap()).collect();
    expected.sort();
    // The kernel picks the ports from the ephemeral range, which other
    // programs on this host use as well. Compare the listeners only.
    let first = expected[0].port();
    let last = expected[19].port();

    let syn_scanner = || scanner(&ips, first, last).with_syn_scan();
    for scanner in [syn_scanner(), syn_scanner().with_adaptive_timing()] {
        let (open, closed) = run(&scanner);
        for socket in &expected {
            assert!(open.contains(socket), "{} is open", socket);
        }
        assert_eq!(
            open.len() + closed.len(),
            usize::from(last - first) + 1,
            "every port of localhost answers"
        );
    }

    drop(listeners);
    let (open, _) = run(&syn_scanner());
    for socket in &expected {
        assert!(!open.contains(socket), "{} is closed", socket);
    }
}

/// Scripts start when a host is done, so it has to be reported right away and
/// not at the end of the scan.
#[test]
#[ignore = "needs root or CAP_NET_RAW"]
fn reports_each_host_once_it_is_scanned() {
    let ips: [IpAddr; 2] = [[127, 0, 0, 1].into(), [127, 0, 0, 2].into()];
    check_syn_scan(&ips).expect("run this test as root");
    let listener = TcpListener::bind(("0.0.0.0", 0)).unwrap();
    let open = listener.local_addr().unwrap().port();
    let closed = {
        let unused = TcpListener::bind(("0.0.0.0", 0)).unwrap();
        unused.local_addr().unwrap().port()
    };

    // There is a pause after each port, so at least one between the hosts. The
    // duplicate port is only scanned once.
    let interval = Duration::from_millis(300);
    let scanner = Scanner::new(
        &ips,
        500,
        Duration::from_millis(1500),
        1,
        true,
        PortStrategy::Manual(vec![open, closed, open]),
        true,
        vec![],
        false,
    )
    .with_syn_scan()
    .with_host_group(1)
    .with_interval(interval);

    let mut hosts = Vec::new();
    let runtime = tokio::runtime::Builder::new_current_thread()
        .enable_all()
        .build()
        .unwrap();
    runtime.block_on(scanner.run_with_hosts(&mut |host| hosts.push((host, Instant::now()))));

    let found: Vec<_> = hosts
        .iter()
        .map(|(host, _)| (host.ip, host.open_ports.clone()))
        .collect();
    assert_eq!(found, [(ips[0], vec![open]), (ips[1], vec![open])]);
    assert!(hosts[1].1 - hosts[0].1 >= interval);
}

#[test]
#[ignore = "needs root or CAP_NET_RAW"]
fn finds_open_and_closed_ports_over_ipv4() {
    compare("127.0.0.1");
}

#[test]
#[ignore = "needs root or CAP_NET_RAW"]
fn finds_open_and_closed_ports_over_ipv6() {
    compare("::1");
}

/// A firewall that answers on every port is stopped at the limit with SYN
/// probes too, and the other hosts go on.
#[test]
#[ignore = "needs root or CAP_NET_RAW"]
fn a_host_that_answers_every_port_is_stopped_at_the_limit() {
    let ips: [IpAddr; 2] = [[127, 0, 0, 1].into(), [127, 0, 0, 2].into()];
    check_syn_scan(&ips).expect("run this test as root");
    // Both hosts answer on the same twelve ports.
    let listeners: Vec<TcpListener> = (0..12)
        .map(|_| TcpListener::bind(("0.0.0.0", 0)).unwrap())
        .collect();
    let ports: Vec<u16> = listeners
        .iter()
        .map(|listener| listener.local_addr().unwrap().port())
        .collect();
    let scanner = |limit: Option<usize>| {
        let scanner = Scanner::new(
            &ips,
            500,
            Duration::from_millis(1500),
            1,
            true,
            PortStrategy::Manual(ports.clone()),
            true,
            vec![],
            false,
        )
        .with_syn_scan()
        .with_host_group(1);
        match limit {
            Some(count) => scanner.with_max_open_ports_per_host(
                std::num::NonZeroUsize::new(count).expect("a limit is at least 1"),
            ),
            None => scanner,
        }
    };

    let run = |scanner: &Scanner| {
        let mut hosts = Vec::new();
        let runtime = tokio::runtime::Builder::new_current_thread()
            .enable_all()
            .build()
            .unwrap();
        runtime.block_on(scanner.run_with_hosts(&mut |host| hosts.push(host)));
        hosts
    };

    // With the limit each host stops at five open ports.
    let hosts = run(&scanner(Some(5)));
    assert_eq!(hosts.len(), 2, "{:?}", hosts);
    for host in &hosts {
        assert!(host.stopped, "{:?}", host);
        assert_eq!(host.open_ports.len(), 5, "{:?}", host);
    }

    // Without it every port is found on both hosts.
    let hosts = run(&scanner(None));
    assert_eq!(hosts.len(), 2, "{:?}", hosts);
    for host in &hosts {
        assert!(!host.stopped, "{:?}", host);
        assert_eq!(host.open_ports.len(), 12, "{:?}", host);
    }
}
