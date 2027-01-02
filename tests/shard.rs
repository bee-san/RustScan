//! Runs the `rustscan` binary with `--shard` on listeners opened on loopback.
//! No other host is scanned.
//!
//! The addresses and ports of the shards are checked to be disjoint, and
//! together to be what one scan without `--shard` finds.

use serde_json::{json, Value};
use std::collections::{BTreeMap, BTreeSet};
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

/// The open (address, port) pairs of `--output-json -`, grouped by address and
/// sorted.
fn open_pairs(output: &[u8]) -> BTreeMap<String, BTreeSet<u16>> {
    let mut found: BTreeMap<String, BTreeSet<u16>> = BTreeMap::new();
    for line in text(output).lines().filter(|line| !line.trim().is_empty()) {
        let row: Value = serde_json::from_str(line).unwrap();
        if row["state"] == "open" {
            let ip = row["ip"].as_str().unwrap().to_owned();
            let port = u16::try_from(row["port"].as_u64().unwrap()).unwrap();
            found.entry(ip).or_default().insert(port);
        }
    }
    found
}

/// The rows of `--output-json -`.
fn json_rows(output: &[u8]) -> Vec<Value> {
    text(output)
        .lines()
        .filter(|line| !line.trim().is_empty())
        .map(|line| serde_json::from_str(line).unwrap())
        .collect()
}

/// Opens `count` ports on `127.0.0.1` and returns the listeners and their
/// ports in ascending order.
fn listen(count: usize) -> (Vec<TcpListener>, Vec<u16>) {
    let listeners: Vec<TcpListener> = (0..count)
        .map(|_| TcpListener::bind((Ipv4Addr::LOCALHOST, 0)).unwrap())
        .collect();
    let mut ports: Vec<u16> = listeners
        .iter()
        .map(|listener| listener.local_addr().unwrap().port())
        .collect();
    ports.sort_unstable();
    (listeners, ports)
}

fn list(ports: &[u16]) -> String {
    ports
        .iter()
        .map(ToString::to_string)
        .collect::<Vec<_>>()
        .join(",")
}

/// The ports that shard `index` of `total` scans, out of the sorted ports,
/// when the ports are split: the 1st, (total+1)th, ... for shard 1.
fn port_share(ports: &[u16], index: usize, total: usize) -> BTreeSet<u16> {
    let mut sorted = ports.to_vec();
    sorted.sort_unstable();
    sorted
        .iter()
        .enumerate()
        .filter(|(position, _)| position % total == index - 1)
        .map(|(_, port)| *port)
        .collect()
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

/// Listens on `ports` on `addr`, which must be an address `second_host`
/// returned, and returns the listeners. `None` when one of the ports could
/// not be bound there.
fn bind_on(addr: &str, ports: &[u16]) -> Option<Vec<TcpListener>> {
    let ip: IpAddr = addr.parse().unwrap();
    ports
        .iter()
        .map(|port| TcpListener::bind(SocketAddr::new(ip, *port)).ok())
        .collect()
}

/// A configuration file, removed at the end of the test.
struct Config(PathBuf);

impl Config {
    fn new(name: &str, toml: &str) -> Self {
        let path =
            std::env::temp_dir().join(format!("rustscan-shard-{}-{name}.toml", std::process::id()));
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
fn one_host_over_four_shards_gives_the_same_ports_as_one_scan() {
    // Sixteen ports in use, twelve of them left listening and four closed
    // again, so a shard could also invent a port or miss one.
    let (mut listeners, ports) = listen(16);
    let mut closed = Vec::new();
    for _ in 0..4 {
        let listener = listeners.remove(listeners.len() - 1);
        closed.push(listener.local_addr().unwrap().port());
        drop(listener);
    }
    let open: BTreeSet<u16> = ports
        .iter()
        .copied()
        .filter(|p| !closed.contains(p))
        .collect();
    let all = list(&ports);

    // One scan: the twelve open ports, and only those.
    let plain = run(&[
        "-a",
        "127.0.0.1",
        "-p",
        &all,
        "--scripts",
        "none",
        "--output-json",
        "-",
    ]);
    assert_eq!(plain.status.code(), Some(0), "{}", text(&plain.stderr));
    let full = open_pairs(&plain.stdout);
    assert_eq!(full.len(), 1, "{}", text(&plain.stdout));
    assert_eq!(full["127.0.0.1"], open, "{}", text(&plain.stdout));

    // One host and four shards: the ports are split. Every shard scans the
    // host, on its share of the ports; together they are the full scan.
    let mut together: BTreeSet<u16> = BTreeSet::new();
    for index in 1..=4 {
        let shard = format!("{index}/4");
        let output = run(&[
            "-a",
            "127.0.0.1",
            "-p",
            &all,
            "--scripts",
            "none",
            "--output-json",
            "-",
            "--shard",
            &shard,
        ]);
        assert_eq!(output.status.code(), Some(0), "{}", text(&output.stderr));
        let found = open_pairs(&output.stdout);

        // This shard had every address, and the ports at its positions in
        // the sorted port list. Of those, the open ones are exactly the open
        // ports it reports: none lost, none invented, the closed ones not
        // reported.
        let share = port_share(&ports, index, 4);
        let expected: BTreeSet<u16> = open.intersection(&share).copied().collect();
        assert_eq!(found["127.0.0.1"], expected, "shard {shard}: {:?}", found);
        assert!(
            together.is_disjoint(&expected),
            "shard {} repeated a port",
            shard
        );
        together.extend(expected);
    }
    assert_eq!(together, open);
}

#[test]
fn two_hosts_over_two_shards_each_scan_whole_hosts() {
    let Some(second) = second_host() else {
        return;
    };
    let (listeners, ports) = listen(6);
    let Some(more_listeners) = bind_on(&second, &ports) else {
        return;
    };
    let all = list(&ports);

    // One scan of both hosts: every port open on both.
    let hosts = format!("127.0.0.1,{second}");
    let plain = run(&[
        "-a",
        &hosts,
        "-p",
        &all,
        "--scripts",
        "none",
        "--output-json",
        "-",
    ]);
    assert_eq!(plain.status.code(), Some(0), "{}", text(&plain.stderr));
    let full = open_pairs(&plain.stdout);
    let open: BTreeSet<u16> = ports.iter().copied().collect();
    assert_eq!(full["127.0.0.1"], open, "{}", text(&plain.stdout));
    assert_eq!(full[&second], open, "{}", text(&plain.stdout));

    // Two hosts and two shards: each shard scans one whole host, on every
    // port. 127.0.0.1 is the first address in address order (IPv4 before
    // IPv6), so shard 1 has it.
    for (index, ip) in [(1, "127.0.0.1"), (2, second.as_str())] {
        let shard = format!("{index}/2");
        let output = run(&[
            "-a",
            &hosts,
            "-p",
            &all,
            "--scripts",
            "none",
            "--output-json",
            "-",
            "--shard",
            &shard,
        ]);
        assert_eq!(output.status.code(), Some(0), "{}", text(&output.stderr));
        let found = open_pairs(&output.stdout);
        assert_eq!(found.len(), 1, "shard {shard}: {:?}", found);
        assert_eq!(found[ip], open, "shard {shard}: {:?}", found);
    }

    // The text output says which shard ran, on stdout.
    let output = run(&[
        "-a",
        &hosts,
        "-p",
        &all,
        "--scripts",
        "none",
        "--shard",
        "1/2",
    ]);
    assert_eq!(output.status.code(), Some(0), "{}", text(&output.stderr));
    let stdout = text(&output.stdout);
    assert!(
        stdout.contains("Shard 1 of 2: 1 of 2 addresses, 6 ports each."),
        "{}",
        stdout
    );

    // With host discovery, each shard probes only its own address. The probe
    // port is one that answers on the host: a refused connection takes longer
    // than the default timeout to be seen on Windows.
    let probe = ports[0].to_string();
    let output = run(&[
        "-a",
        &hosts,
        "-p",
        &all,
        "--scripts",
        "none",
        "--host-discovery",
        "--discovery-ports",
        &probe,
        "--shard",
        "2/2",
        "--output-json",
        "-",
    ]);
    assert_eq!(output.status.code(), Some(0), "{}", text(&output.stderr));
    let found = open_pairs(&output.stdout);
    assert_eq!(found.len(), 1, "{:?}", found);
    assert_eq!(found[&second], open, "{:?}", found);

    drop((listeners, more_listeners));
}

#[test]
fn bad_shard_values_are_refused() {
    for bad in ["0/4", "5/4", "1/0", "1", "1/2/3", "a/b", ""] {
        let output = run(&["-a", "127.0.0.1", "--shard", bad]);
        assert_eq!(output.status.code(), Some(2), "{:?}", bad);
        let stderr = text(&output.stderr);
        assert!(
            stderr.contains("error:") && stderr.contains("shard"),
            "{:?}: {}",
            bad,
            stderr
        );
        assert!(text(&output.stdout).is_empty(), "{:?}", bad);
    }
    // A negative number is taken for an option when it is a separate
    // argument; written with `=` it reaches the parser, which refuses it.
    let output = run(&["-a", "127.0.0.1", "--shard=-1/4"]);
    assert_eq!(output.status.code(), Some(2));
    assert!(
        text(&output.stderr).contains("INDEX/TOTAL"),
        "{}",
        text(&output.stderr)
    );
}

#[test]
fn the_shard_can_be_set_in_the_config_file_and_the_command_line_wins() {
    let (_listeners, ports) = listen(8);
    let all = list(&ports);
    let config = Config::new("config", "shard = \"2/2\"\n");

    let base = [
        "-a",
        "127.0.0.1",
        "-p",
        &all,
        "--scripts",
        "none",
        "--output-json",
        "-",
    ];
    let from_cli = run(&[&base[..], &["--shard", "2/2"]].concat());
    assert_eq!(
        from_cli.status.code(),
        Some(0),
        "{}",
        text(&from_cli.stderr)
    );

    // The config file alone gives the same scan as the command line.
    let from_config = rustscan(&[&["--config-path", config.path()][..], &base[..]].concat())
        .output()
        .unwrap();
    assert_eq!(
        from_config.status.code(),
        Some(0),
        "{}",
        text(&from_config.stderr)
    );
    assert_eq!(
        open_pairs(&from_config.stdout),
        open_pairs(&from_cli.stdout)
    );

    // One host and two shards: the ports are split, the odd positions in
    // shard 2. The command line wins over the config file.
    let expected = port_share(&ports, 2, 2);
    assert_eq!(open_pairs(&from_cli.stdout)["127.0.0.1"], expected);

    let cli_wins = rustscan(
        &[
            &["--config-path", config.path()][..],
            &base[..],
            &["--shard", "1/2"],
        ]
        .concat(),
    )
    .output()
    .unwrap();
    assert_eq!(
        cli_wins.status.code(),
        Some(0),
        "{}",
        text(&cli_wins.stderr)
    );
    assert_eq!(
        open_pairs(&cli_wins.stdout)["127.0.0.1"],
        port_share(&ports, 1, 2)
    );

    // A bad value in the config file is refused.
    let bad = Config::new("bad", "shard = \"0/4\"\n");
    let output = rustscan(&["--config-path", bad.path(), "-a", "127.0.0.1"])
        .output()
        .unwrap();
    assert_ne!(output.status.code(), Some(0));
    let printed = format!("{}{}", text(&output.stdout), text(&output.stderr));
    assert!(printed.contains("counted from 1"), "{}", printed);
}

#[test]
fn greppable_and_host_port_keep_stdout_for_the_ports() {
    let (_listeners, ports) = listen(4);
    let all = list(&ports);

    // `-g` prints one line per address and nothing about the shard.
    let output = run(&[
        "-a",
        "127.0.0.1",
        "-p",
        &all,
        "--scripts",
        "none",
        "-g",
        "--shard",
        "1/2",
    ]);
    assert_eq!(output.status.code(), Some(0), "{}", text(&output.stderr));
    let stdout = text(&output.stdout);
    assert_eq!(stdout.lines().count(), 1, "{}", stdout);
    assert!(stdout.starts_with("127.0.0.1 -> ["), "{}", stdout);
    assert!(!stdout.contains("Shard"), "{}", stdout);

    // `--host-port` prints only `host:port` lines.
    let output = run(&[
        "-a",
        "127.0.0.1",
        "-p",
        &all,
        "--scripts",
        "none",
        "--host-port",
        "--shard",
        "1/2",
    ]);
    assert_eq!(output.status.code(), Some(0), "{}", text(&output.stderr));
    let stdout = text(&output.stdout);
    let lines: Vec<&str> = stdout.lines().collect();
    assert_eq!(lines.len(), 2, "{}", stdout);
    assert!(
        lines.iter().all(|line| line.starts_with("127.0.0.1:")),
        "{}",
        stdout
    );

    // In the text output the message is there.
    let output = run(&[
        "-a",
        "127.0.0.1",
        "-p",
        &all,
        "--scripts",
        "none",
        "--shard",
        "1/2",
    ]);
    assert_eq!(output.status.code(), Some(0), "{}", text(&output.stderr));
    let stdout = text(&output.stdout);
    assert!(
        stdout.contains("Shard 1 of 2: the address, on 2 of 4 ports."),
        "{}",
        stdout
    );
}

#[test]
fn excluded_addresses_and_ports_are_taken_out_before_the_split() {
    let Some(second) = second_host() else {
        return;
    };
    let (listeners, ports) = listen(8);
    let Some(more_listeners) = bind_on(&second, &ports) else {
        return;
    };
    let hosts = format!("127.0.0.1,{second}");
    let all = list(&ports);

    // An excluded port is not in the port list the shards are cut from: the
    // remaining seven are split 4 and 3, not 4 and 4 with one lost.
    let excluded = ports[2];
    let output = run(&[
        "-a",
        "127.0.0.1",
        "-p",
        &all,
        "-e",
        &excluded.to_string(),
        "--scripts",
        "none",
        "--output-json",
        "-",
        "--shard",
        "1/2",
    ]);
    assert_eq!(output.status.code(), Some(0), "{}", text(&output.stderr));
    let kept: Vec<u16> = ports.iter().copied().filter(|p| *p != excluded).collect();
    let found = open_pairs(&output.stdout);
    assert_eq!(found["127.0.0.1"], port_share(&kept, 1, 2), "{:?}", found);
    assert_eq!(found["127.0.0.1"].len(), 4, "{:?}", found);
    assert!(!found["127.0.0.1"].contains(&excluded));

    // An excluded address is not in the address list the shards are cut
    // from: one address is left for two shards, so they split the ports.
    for index in 1..=2 {
        let shard = format!("{index}/2");
        let output = run(&[
            "-a",
            &hosts,
            "-x",
            &second,
            "-p",
            &all,
            "--scripts",
            "none",
            "--output-json",
            "-",
            "--shard",
            &shard,
        ]);
        assert_eq!(output.status.code(), Some(0), "{}", text(&output.stderr));
        let found = open_pairs(&output.stdout);
        assert_eq!(found.len(), 1, "shard {shard}: {:?}", found);
        assert_eq!(
            found["127.0.0.1"],
            port_share(&ports, index, 2),
            "shard {shard}: {:?}",
            found
        );
    }

    drop((listeners, more_listeners));
}

#[test]
fn the_xml_and_csv_results_of_the_shards_describe_their_own_share() {
    let (_listeners, ports) = listen(6);
    let all = list(&ports);

    // Each shard's XML says how many addresses it scanned: one address in the
    // port-split case, with the ports of the shard.
    let output = run(&[
        "-a",
        "127.0.0.1",
        "-p",
        &all,
        "--scripts",
        "none",
        "--output-xml",
        "-",
        "--shard",
        "1/2",
    ]);
    assert_eq!(output.status.code(), Some(0), "{}", text(&output.stderr));
    let xml = text(&output.stdout);
    assert!(xml.contains("--shard 1/2"), "{}", xml);
    assert!(xml.contains("1 addresses scanned"), "{}", xml);

    // The CSV of a shard has only the open ports of that shard.
    let output = run(&[
        "-a",
        "127.0.0.1",
        "-p",
        &all,
        "--scripts",
        "none",
        "--output-csv",
        "-",
        "--shard",
        "2/2",
    ]);
    assert_eq!(output.status.code(), Some(0), "{}", text(&output.stderr));
    let csv = text(&output.stdout);
    let ports_found: BTreeSet<u16> = csv
        .lines()
        .skip(1)
        .filter(|line| !line.trim().is_empty())
        .map(|line| line.split(',').nth(2).unwrap().parse().unwrap())
        .collect();
    assert_eq!(ports_found, port_share(&ports, 2, 2), "{csv}");

    // And the JSON of both shards together is the whole scan, with nothing
    // twice.
    let mut seen = Vec::new();
    for index in 1..=2 {
        let shard = format!("{index}/2");
        let output = run(&[
            "-a",
            "127.0.0.1",
            "-p",
            &all,
            "--scripts",
            "none",
            "--output-json",
            "-",
            "--shard",
            &shard,
        ]);
        assert_eq!(output.status.code(), Some(0), "{}", text(&output.stderr));
        seen.extend(json_rows(&output.stdout));
    }
    assert_eq!(seen.len(), 6, "{:?}", seen);
    let pairs: BTreeSet<(String, u64)> = seen
        .iter()
        .map(|row| {
            (
                row["ip"].as_str().unwrap().to_owned(),
                row["port"].as_u64().unwrap(),
            )
        })
        .collect();
    assert_eq!(pairs.len(), 6, "a pair was in two shards");
    assert!(
        seen.iter().all(|row| row["state"] == json!("open")),
        "{:?}",
        seen
    );
}
