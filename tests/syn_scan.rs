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
use std::time::Duration;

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

    let (open, closed) = run(&scanner(&ips, first, last).with_syn_scan());
    for socket in &expected {
        assert!(open.contains(socket), "{} is open", socket);
    }
    assert_eq!(
        open.len() + closed.len(),
        usize::from(last - first) + 1,
        "every port of localhost answers"
    );

    drop(listeners);
    let (open, _) = run(&scanner(&ips, first, last).with_syn_scan());
    for socket in &expected {
        assert!(!open.contains(socket), "{} is closed", socket);
    }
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
