//! Runs the `rustscan` binary with `--max-open-ports-per-host` on listeners
//! opened on loopback. No other host is scanned.
//!
//! Loopback answers at once, so a host that has a listener on every port the
//! scan is given stands in for the firewall that answers on every port.

use roxmltree::Document;
use serde_json::{json, Value};
use std::collections::BTreeSet;
use std::convert::TryFrom;
use std::fs;
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr, SocketAddr, TcpListener};
use std::path::PathBuf;
use std::process::{Command, Output, Stdio};

fn rustscan(arguments: &[&str]) -> Command {
    let mut command = Command::new(env!("CARGO_BIN_EXE_rustscan"));
    command
        .args(["-b", "10", "--no-banner", "--accessible"])
        .args(arguments)
        .stdin(Stdio::null());
    command
}

/// Runs with `--no-config`, so that the user's own configuration plays no part.
fn run(arguments: &[&str]) -> Output {
    rustscan(&[&["--no-config"], arguments].concat())
        .output()
        .unwrap()
}

fn text(output: &[u8]) -> &str {
    std::str::from_utf8(output).unwrap()
}

/// The rows of `--output-json`.
fn json_rows(output: &[u8]) -> Vec<Value> {
    text(output)
        .lines()
        .filter(|line| !line.trim().is_empty())
        .map(|line| serde_json::from_str(line).unwrap())
        .collect()
}

/// The rows that are about a whole host, not a port.
fn host_rows(rows: &[Value]) -> Vec<&Value> {
    rows.iter()
        .filter(|row| row.get("port").is_none())
        .collect()
}

/// The rows that are about a port.
fn port_rows(rows: &[Value]) -> Vec<&Value> {
    rows.iter()
        .filter(|row| row.get("port").is_some())
        .collect()
}

/// The open ports of `ip` in the rows, sorted.
fn open_ports_of(rows: &[Value], ip: &str) -> Vec<u16> {
    let mut ports: Vec<u16> = port_rows(rows)
        .into_iter()
        .filter(|row| row["ip"] == ip && row["state"] == "open")
        .map(|row| u16::try_from(row["port"].as_u64().unwrap()).unwrap())
        .collect();
    ports.sort_unstable();
    ports
}

/// Opens `count` ports on `ip`, and returns the listeners and the ports in
/// order.
fn listen(ip: Ipv4Addr, count: usize) -> (Vec<TcpListener>, Vec<u16>) {
    let listeners: Vec<TcpListener> = (0..count)
        .map(|_| TcpListener::bind((ip, 0)).unwrap())
        .collect();
    let ports: Vec<u16> = listeners
        .iter()
        .map(|listener| listener.local_addr().unwrap().port())
        .collect();
    (listeners, ports)
}

fn list(ports: &[u16]) -> String {
    ports
        .iter()
        .map(|port| port.to_string())
        .collect::<Vec<_>>()
        .join(",")
}

/// A loopback address other than 127.0.0.1 that this machine answers on:
/// 127.0.0.2 where the whole of 127.0.0.0/8 is loopback (Linux), ::1
/// elsewhere. `None` on a machine that has neither.
fn second_host() -> Option<String> {
    if TcpListener::bind((Ipv4Addr::new(127, 0, 0, 2), 0)).is_ok() {
        return Some("127.0.0.2".to_owned());
    }
    if TcpListener::bind((Ipv6Addr::LOCALHOST, 0)).is_ok() {
        return Some("::1".to_owned());
    }
    None
}

/// Opens a port on `addr`, which must be an address `second_host` returned.
fn bind_on(addr: &str, port: u16) -> TcpListener {
    let ip: IpAddr = addr.parse().unwrap();
    TcpListener::bind(SocketAddr::new(ip, port)).unwrap()
}

/// Five free loopback ports in a row, held open: the listeners and the ports
/// in order.
fn five_free_ports() -> (Vec<TcpListener>, Vec<u16>) {
    for base in (20_000..60_000).step_by(97) {
        let mut listeners = Vec::new();
        for port in base..base + 5 {
            match TcpListener::bind((Ipv4Addr::LOCALHOST, port)) {
                Ok(listener) => listeners.push(listener),
                Err(_) => break,
            }
        }
        if listeners.len() == 5 {
            let ports = listeners
                .iter()
                .map(|listener| listener.local_addr().unwrap().port())
                .collect();
            return (listeners, ports);
        }
    }
    panic!("no five free ports in a row on loopback");
}

/// A configuration file, removed at the end of the test.
struct Config(PathBuf);

impl Config {
    fn new(name: &str, toml: &str) -> Self {
        let path = std::env::temp_dir().join(format!(
            "rustscan-open-port-limit-{}-{name}.toml",
            std::process::id()
        ));
        fs::write(&path, toml).unwrap();
        Self(path)
    }

    fn path(&self) -> &str {
        self.0.to_str().unwrap()
    }
}

impl Drop for Config {
    fn drop(&mut self) {
        let _ = fs::remove_file(&self.0);
    }
}

#[test]
fn a_host_that_answers_every_port_is_stopped_at_the_limit() {
    let (_listeners, ports) = listen(Ipv4Addr::LOCALHOST, 20);
    let ports = list(&ports);
    let base = ["-a", "127.0.0.1", "-p", &ports, "--scripts", "none"];
    let limit = ["--max-open-ports-per-host", "5"];

    // Without the option every port is found, and nothing says otherwise.
    let plain = run(&[&base[..], &["--output-json", "-"]].concat());
    assert_eq!(plain.status.code(), Some(0), "{}", text(&plain.stderr));
    let rows = json_rows(&plain.stdout);
    assert_eq!(
        open_ports_of(&rows, "127.0.0.1").len(),
        20,
        "{}",
        text(&plain.stdout)
    );
    assert_eq!(host_rows(&rows).len(), 0, "{}", text(&plain.stdout));

    // With it the host stops at five, and the record says so.
    let output = run(&[&base[..], &["--output-json", "-"], &limit[..]].concat());
    assert_eq!(output.status.code(), Some(0), "{}", text(&output.stderr));
    let rows = json_rows(&output.stdout);
    let found = open_ports_of(&rows, "127.0.0.1");
    assert_eq!(found.len(), 5, "{}", text(&output.stdout));
    // The five that were found are real ports of the host.
    let all: BTreeSet<u16> = ports.split(',').map(|p| p.parse().unwrap()).collect();
    for port in &found {
        assert!(all.contains(port), "{} is a real port", { port });
    }
    let records = host_rows(&rows);
    assert_eq!(records.len(), 1, "{}", text(&output.stdout));
    assert_eq!(records[0]["ip"], "127.0.0.1");
    assert_eq!(records[0]["state"], "stopped");
    assert_eq!(records[0]["stopped_after"], 5);
    assert_eq!(records[0]["hostnames"], json!([]));
    // The message says why, on stderr, as stdout is JSON here.
    let stderr = text(&output.stderr);
    assert!(
        stderr.contains(
            "1 of 1 host was stopped after 5 open ports, probably a firewall that answers on all ports: 127.0.0.1"
        ),
        "{}", stderr
    );

    // Greppable output keeps stdout to the ports, and warns on stderr.
    let output = run(&[&base[..], &["-g"], &limit[..]].concat());
    assert_eq!(output.status.code(), Some(0), "{}", text(&output.stderr));
    let stdout = text(&output.stdout);
    assert!(stdout.starts_with("127.0.0.1 -> ["), "{}", stdout);
    assert!(!stdout.contains("firewall"), "{}", stdout);
    let listed = stdout
        .trim()
        .trim_start_matches("127.0.0.1 -> [")
        .trim_end_matches(']');
    let grepped: Vec<u16> = listed.split(",").map(|p| p.parse().unwrap()).collect();
    assert_eq!(grepped.len(), 5, "{}", stdout);
    assert!(grepped.iter().all(|port| all.contains(port)), "{}", stdout);
    assert!(
        text(&output.stderr).starts_with("warning: "),
        "{}",
        text(&output.stderr)
    );

    // `--host-port` prints one port per line, and the message goes to stderr.
    let output = run(&[&base[..], &["--host-port"], &limit[..]].concat());
    assert_eq!(output.status.code(), Some(0), "{}", text(&output.stderr));
    let lines: Vec<&str> = text(&output.stdout).lines().collect();
    assert_eq!(lines.len(), 5, "{}", text(&output.stdout));
    assert!(
        lines.iter().all(|line| line.starts_with("127.0.0.1:")),
        "{:?}",
        lines
    );
    assert!(
        text(&output.stderr).contains("was stopped after 5 open ports"),
        "{}",
        text(&output.stderr)
    );
}

#[test]
fn the_stopped_host_is_marked_in_csv_and_xml() {
    let (_listeners, ports) = listen(Ipv4Addr::LOCALHOST, 12);
    let ports = list(&ports);
    let base = ["-a", "127.0.0.1", "-p", &ports, "--scripts", "none"];
    let limit = ["--max-open-ports-per-host", "4"];

    // CSV: five rows for the ports, a stopped row with the count, in the
    // `stopped_after` column the limit adds.
    let output = run(&[&base[..], &["--output-csv", "-"], &limit[..]].concat());
    assert_eq!(output.status.code(), Some(0), "{}", text(&output.stderr));
    let csv = text(&output.stdout);
    let lines: Vec<&str> = csv.lines().collect();
    assert_eq!(
        lines[0],
        "ip,hostnames,port,protocol,state,time,stopped_after"
    );
    let opens: Vec<&&str> = lines
        .iter()
        .skip(1)
        .filter(|l| l.contains(",open,"))
        .collect();
    assert_eq!(opens.len(), 4, "{}", csv);
    let stopped: Vec<&&str> = lines
        .iter()
        .skip(1)
        .filter(|l| l.contains(",stopped,"))
        .collect();
    assert_eq!(stopped.len(), 1, "{}", csv);
    assert!(stopped[0].starts_with("127.0.0.1,,,,stopped,"), "{}", csv);
    assert!(stopped[0].ends_with(",4"), "{}", csv);
    // The header has no CDN column here: there is no CDN in this scan.
    assert!(!csv.contains("cdn"), "{}", csv);

    // XML: the open ports, the host marked with a script element, and the
    // count in the summary.
    let output = run(&[&base[..], &["--output-xml", "-"], &limit[..]].concat());
    assert_eq!(output.status.code(), Some(0), "{}", text(&output.stderr));
    let xml = text(&output.stdout);
    let document = Document::parse(xml).unwrap_or_else(|error| panic!("{}: {}", error, xml));
    let ports_in_xml: Vec<u16> = document
        .descendants()
        .filter(|node| node.is_element() && node.has_tag_name("port"))
        .map(|node| node.attribute("portid").unwrap().parse().unwrap())
        .collect();
    assert_eq!(ports_in_xml.len(), 4, "{}", xml);
    let port_states: Vec<&str> = document
        .descendants()
        .filter(|node| node.is_element() && node.has_tag_name("port"))
        .map(|node| {
            node.children()
                .find(|c| c.has_tag_name("state"))
                .unwrap()
                .attribute("state")
                .unwrap()
        })
        .collect();
    assert!(
        port_states.iter().all(|state| *state == "open"),
        "{:?}",
        port_states
    );
    let stopped = document
        .descendants()
        .find(|node| {
            node.is_element()
                && node.has_tag_name("script")
                && node.attribute("id") == Some("stopped")
        })
        .unwrap_or_else(|| panic!("no stopped script element in {}", xml));
    let message = stopped.attribute("output").unwrap();
    assert!(
        message.contains("stopped after 4 open ports")
            && message.contains("firewall that answers on all ports"),
        "{}",
        message
    );
    let summary = document
        .descendants()
        .find(|node| node.has_tag_name("finished"))
        .and_then(|node| node.attribute("summary"))
        .unwrap();
    assert!(
        summary.contains("1 stopped after 4 open ports"),
        "{}",
        summary
    );
}

#[test]
fn other_hosts_are_scanned_to_the_end() {
    let Some(other) = second_host() else {
        return;
    };
    // 127.0.0.1 answers on all twelve ports; the other host on three of them.
    let (_first, ports) = listen(Ipv4Addr::LOCALHOST, 12);
    let other_ports: BTreeSet<u16> = ports[..3].iter().copied().collect();
    let _other: Vec<TcpListener> = ports[..3]
        .iter()
        .map(|port| bind_on(&other, *port))
        .collect();
    let ports = list(&ports);
    let addresses = format!("127.0.0.1,{other}");
    let base = [
        "-a",
        addresses.as_str(),
        "-p",
        &ports,
        "--scripts",
        "none",
        "--output-json",
        "-",
        "--max-open-ports-per-host",
        "5",
    ];

    // With the hosts scanned together, and one after the other.
    for extra in [&[][..], &["--host-group", "1"][..]] {
        let output = run(&[&base[..], extra].concat());
        assert_eq!(output.status.code(), Some(0), "{}", text(&output.stderr));
        let rows = json_rows(&output.stdout);
        // The firewall-like host stops at five.
        assert_eq!(
            open_ports_of(&rows, "127.0.0.1").len(),
            5,
            "{}",
            text(&output.stdout)
        );
        // The normal host has every one of its three ports.
        let found: BTreeSet<u16> = open_ports_of(&rows, &other).into_iter().collect();
        assert_eq!(found, other_ports, "{}", text(&output.stdout));
        // Only 127.0.0.1 has a record, as only it was stopped.
        let records = host_rows(&rows);
        assert_eq!(records.len(), 1, "{:?}", records);
        assert_eq!(records[0]["ip"], "127.0.0.1");
        assert_eq!(records[0]["stopped_after"], 5);
        let stderr = text(&output.stderr);
        assert!(
            stderr.contains("1 of 2 hosts was stopped after 5 open ports"),
            "{}",
            stderr
        );
    }
}

#[test]
fn closed_ports_do_not_count_towards_the_limit() {
    if cfg!(windows) {
        return;
    }
    // Five ports in a row. The 2nd, 4th and 5th answer; the 1st and 3rd are
    // closed: taken and let go again. Ports are scanned in port order.
    let (listeners, ports) = five_free_ports();
    let mut open_listeners = Vec::new();
    let mut closed = Vec::new();
    for (index, listener) in listeners.into_iter().enumerate() {
        if [1, 3, 4].contains(&index) {
            open_listeners.push(listener);
        } else {
            closed.push(ports[index]);
            drop(listener);
        }
    }
    let open: Vec<u16> = vec![ports[1], ports[3], ports[4]];

    let output = run(&[
        "-a",
        "127.0.0.1",
        "-p",
        &list(&ports),
        "--scripts",
        "none",
        "--closed",
        "--output-json",
        "-",
        "--max-open-ports-per-host",
        "3",
    ]);
    assert_eq!(output.status.code(), Some(0), "{}", text(&output.stderr));
    let rows = json_rows(&output.stdout);

    // The two closed ports are reported, and neither counted towards the
    // limit: the host stops at its third open port, the last one.
    let mut reported_closed: Vec<u16> = port_rows(&rows)
        .into_iter()
        .filter(|row| row["state"] == "closed")
        .map(|row| u16::try_from(row["port"].as_u64().unwrap()).unwrap())
        .collect();
    reported_closed.sort_unstable();
    assert_eq!(reported_closed, closed, "{}", text(&output.stdout));
    assert_eq!(
        open_ports_of(&rows, "127.0.0.1"),
        open,
        "{}",
        text(&output.stdout)
    );
    let records = host_rows(&rows);
    assert_eq!(records.len(), 1, "{:?}", records);
    assert_eq!(records[0]["state"], "stopped");
    assert_eq!(records[0]["stopped_after"], 3);
    drop(open_listeners);
}

#[test]
fn stop_after_ends_the_whole_scan_first() {
    let (_listeners, ports) = listen(Ipv4Addr::LOCALHOST, 20);
    let ports = list(&ports);

    let output = run(&[
        "-a",
        "127.0.0.1",
        "-p",
        &ports,
        "--scripts",
        "none",
        "--output-json",
        "-",
        "--max-open-ports-per-host",
        "8",
        "--stop-after",
        "3",
    ]);
    assert_eq!(output.status.code(), Some(0), "{}", text(&output.stderr));
    let rows = json_rows(&output.stdout);
    // The scan ends at three open ports, which the host limit never reaches.
    assert_eq!(
        open_ports_of(&rows, "127.0.0.1").len(),
        3,
        "{}",
        text(&output.stdout)
    );
    assert!(host_rows(&rows).is_empty(), "{:?}", host_rows(&rows));
    assert!(
        !text(&output.stderr).contains("firewall"),
        "{}",
        text(&output.stderr)
    );

    // The other way round: a second host answers on the same ports. Each host
    // stops at its own limit and the scan goes on to the other one.
    let Some(other) = second_host() else {
        return;
    };
    let _other: Vec<TcpListener> = ports
        .split(',')
        .map(|port| bind_on(&other, port.parse::<u16>().unwrap()))
        .collect();
    let addresses = format!("127.0.0.1,{other}");
    let output = run(&[
        "-a",
        addresses.as_str(),
        "-p",
        &ports,
        "--scripts",
        "none",
        "--output-json",
        "-",
        "--max-open-ports-per-host",
        "3",
        "--stop-after",
        "10",
    ]);
    assert_eq!(output.status.code(), Some(0), "{}", text(&output.stderr));
    let rows = json_rows(&output.stdout);
    assert_eq!(
        open_ports_of(&rows, "127.0.0.1").len(),
        3,
        "{}",
        text(&output.stdout)
    );
    assert_eq!(
        open_ports_of(&rows, &other).len(),
        3,
        "{}",
        text(&output.stdout)
    );
    let records = host_rows(&rows);
    assert_eq!(records.len(), 2, "{:?}", records);
    assert!(
        records.iter().all(|record| record["stopped_after"] == 3),
        "{:?}",
        records
    );

    // With the stop-after count below what both limits give together, the
    // scan ends at that count and neither host reaches its limit.
    let output = run(&[
        "-a",
        addresses.as_str(),
        "-p",
        &ports,
        "--scripts",
        "none",
        "--output-json",
        "-",
        "--max-open-ports-per-host",
        "8",
        "--stop-after",
        "3",
    ]);
    assert_eq!(output.status.code(), Some(0), "{}", text(&output.stderr));
    let rows = json_rows(&output.stdout);
    let found = open_ports_of(&rows, "127.0.0.1").len() + open_ports_of(&rows, &other).len();
    assert_eq!(found, 3, "{}", text(&output.stdout));
    assert!(host_rows(&rows).is_empty(), "{:?}", host_rows(&rows));
}

#[test]
fn a_limit_that_no_host_reaches_changes_nothing() {
    let (_listeners, ports) = listen(Ipv4Addr::LOCALHOST, 10);
    let ports = list(&ports);
    let base = ["-a", "127.0.0.1", "-p", &ports, "--scripts", "none"];

    let plain = run(&[&base[..], &["--output-json", "-"]].concat());
    let limited = run(&[
        &base[..],
        &["--output-json", "-", "--max-open-ports-per-host", "11"],
    ]
    .concat());
    assert_eq!(limited.status.code(), Some(0), "{}", text(&limited.stderr));
    assert_eq!(
        open_ports_of(&json_rows(&plain.stdout), "127.0.0.1").len(),
        10
    );
    let rows = json_rows(&limited.stdout);
    assert_eq!(
        open_ports_of(&rows, "127.0.0.1").len(),
        10,
        "{}",
        text(&limited.stdout)
    );
    assert!(host_rows(&rows).is_empty(), "{}", text(&limited.stdout));

    // In the text output it says the limit was there and nobody reached it.
    let output = run(&[&base[..], &["--max-open-ports-per-host", "50"]].concat());
    assert_eq!(output.status.code(), Some(0), "{}", text(&output.stderr));
    let stdout = text(&output.stdout);
    assert!(
        stdout.contains("Open-port limit: no host reached 50 open ports."),
        "{}",
        stdout
    );
    // Greppable output stays quiet about it.
    let output = run(&[&base[..], &["-g", "--max-open-ports-per-host", "50"]].concat());
    assert!(
        !text(&output.stdout).contains("Open-port limit"),
        "{}",
        text(&output.stdout)
    );
    assert_eq!(text(&output.stderr), "");
}

#[test]
fn the_limit_can_be_set_in_the_config_file_and_the_command_line_wins() {
    let (_listeners, ports) = listen(Ipv4Addr::LOCALHOST, 12);
    let ports = list(&ports);
    let config = Config::new("over-ride", "max_open_ports_per_host = 3\n");
    let base = [
        "-a",
        "127.0.0.1",
        "-p",
        &ports,
        "--scripts",
        "none",
        "--output-json",
        "-",
    ];

    let output = rustscan(&[&base[..], &["--config-path", config.path()]].concat())
        .output()
        .unwrap();
    assert_eq!(output.status.code(), Some(0), "{}", text(&output.stderr));
    let rows = json_rows(&output.stdout);
    assert_eq!(
        open_ports_of(&rows, "127.0.0.1").len(),
        3,
        "{}",
        text(&output.stdout)
    );
    assert_eq!(host_rows(&rows)[0]["stopped_after"], 3);

    // The command line wins over the file.
    let output = rustscan(
        &[
            &base[..],
            &[
                "--config-path",
                config.path(),
                "--max-open-ports-per-host",
                "9",
            ],
        ]
        .concat(),
    )
    .output()
    .unwrap();
    assert_eq!(output.status.code(), Some(0), "{}", text(&output.stderr));
    let rows = json_rows(&output.stdout);
    assert_eq!(
        open_ports_of(&rows, "127.0.0.1").len(),
        9,
        "{}",
        text(&output.stdout)
    );
    assert_eq!(host_rows(&rows)[0]["stopped_after"], 9);
}

#[test]
fn a_bad_limit_is_refused() {
    let (_listeners, ports) = listen(Ipv4Addr::LOCALHOST, 1);
    let ports = list(&ports);
    let base = ["-a", "127.0.0.1", "-p", &ports, "--scripts", "none"];
    for bad in ["0", "abc", "99999999999999999999"] {
        let output = run(&[&base[..], &["--max-open-ports-per-host", bad]].concat());
        assert_ne!(output.status.code(), Some(0), "{} is not a count", { bad });
        assert!(
            text(&output.stderr).contains("max-open-ports-per-host"),
            "{}",
            text(&output.stderr)
        );
    }
}

#[test]
fn the_limit_works_with_adaptive_timing() {
    let (_listeners, ports) = listen(Ipv4Addr::LOCALHOST, 15);
    let ports = list(&ports);
    let output = run(&[
        "-a",
        "127.0.0.1",
        "-p",
        &ports,
        "--scripts",
        "none",
        "--output-json",
        "-",
        "--adaptive",
        "--max-open-ports-per-host",
        "4",
    ]);
    assert_eq!(output.status.code(), Some(0), "{}", text(&output.stderr));
    let rows = json_rows(&output.stdout);
    assert_eq!(
        open_ports_of(&rows, "127.0.0.1").len(),
        4,
        "{}",
        text(&output.stdout)
    );
    let records = host_rows(&rows);
    assert_eq!(records.len(), 1, "{:?}", records);
    assert_eq!(records[0]["stopped_after"], 4);
}
