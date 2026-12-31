//! Runs the `rustscan` binary with `--host-discovery` and `--list-hosts` on
//! this machine. Loopback answers every connection at once (refused when
//! nothing listens, open when a listener does), so every loopback address is
//! an up host.

use roxmltree::Document;
use serde_json::Value;
use std::fs;
use std::net::{Ipv4Addr, Ipv6Addr, TcpListener};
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

/// Opens `count` ports on 127.0.0.1, and returns them in ascending order.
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

/// Opens a port that answers on 127.0.0.1 and, where there is IPv6, on ::1
/// too: whichever address `localhost` resolves to reaches a listener.
fn listen_on_localhost() -> (Vec<TcpListener>, u16) {
    let v4 = TcpListener::bind((Ipv4Addr::LOCALHOST, 0)).unwrap();
    let port = v4.local_addr().unwrap().port();
    let mut listeners = vec![v4];
    if let Ok(v6) = TcpListener::bind((Ipv6Addr::LOCALHOST, port)) {
        listeners.push(v6);
    }
    (listeners, port)
}

fn list(ports: &[u16]) -> String {
    let ports: Vec<String> = ports.iter().map(ToString::to_string).collect();
    ports.join(",")
}

/// A folder that is deleted at the end of the test.
struct Folder(PathBuf);

impl Folder {
    fn new(name: &str) -> Self {
        let name = format!("rustscan-discovery-{}-{name}", std::process::id());
        let path = std::env::temp_dir().join(name);
        let _ = fs::remove_dir_all(&path);
        fs::create_dir(&path).unwrap();
        Self(path)
    }

    fn file(&self, name: &str) -> String {
        self.0.join(name).to_str().unwrap().to_owned()
    }
}

impl Drop for Folder {
    fn drop(&mut self) {
        let _ = fs::remove_dir_all(&self.0);
    }
}

#[test]
fn the_same_ports_are_found_with_host_discovery() {
    let (_listeners, open) = listen(3);
    // Nothing listens here any more: the connection is refused, which also
    // proves that the host is up.
    let (_, closed) = listen(1);
    let ports = list(&[&open[..], &closed].concat());
    // A port with a listener proves the host is up on every system; a refused
    // connection can take longer than the timeout on Windows.
    let probe = open[0].to_string();
    let arguments = ["-a", "127.0.0.1", "-p", &ports, "-g", "--scripts", "none"];

    let plain = run(&arguments);
    let discovered = run(&[
        &arguments[..],
        &["--host-discovery", "--discovery-ports", &probe],
    ]
    .concat());

    assert_eq!(plain.status.code(), Some(0), "{}", text(&plain.stderr));
    assert_eq!(
        discovered.status.code(),
        Some(0),
        "{}",
        text(&discovered.stderr)
    );
    assert_eq!(text(&discovered.stdout), text(&plain.stdout));
    // Every host answered, so there is nothing to warn about.
    assert_eq!(text(&discovered.stderr), "");
    let expected = format!("127.0.0.1 -> [{}]", list(&open));
    assert_eq!(text(&discovered.stdout).trim_end(), expected);
}

#[test]
fn a_probe_port_that_is_open_is_reported_once() {
    let (_listeners, open) = listen(1);
    let port = open[0].to_string();
    let discovery = ["--host-discovery", "--discovery-ports", &port];

    // The probe finds the port open and proves the host is up; the scan finds
    // the same port again. It is one result, not two.
    let output = run(&[
        &[
            "-a",
            "127.0.0.1",
            "-p",
            &port,
            "--scripts",
            "none",
            "--output-json",
            "-",
        ][..],
        &discovery,
    ]
    .concat());
    assert_eq!(output.status.code(), Some(0), "{}", text(&output.stderr));
    let lines: Vec<&str> = text(&output.stdout).lines().collect();
    assert_eq!(lines.len(), 1, "{:?}", lines);
    let line: Value = serde_json::from_str(lines[0]).unwrap();
    assert_eq!(line["ip"], "127.0.0.1");
    assert_eq!(line["port"], open[0]);
    assert_eq!(line["state"], "open");

    // The same for `--host-port`, which prints as soon as a port is found.
    let output = run(&[
        &[
            "-a",
            "127.0.0.1",
            "-p",
            &port,
            "--scripts",
            "none",
            "--host-port",
        ][..],
        &discovery,
    ]
    .concat());
    assert_eq!(text(&output.stdout), format!("127.0.0.1:{port}\n"));
}

#[test]
fn a_host_without_open_ports_has_a_line_of_its_own() {
    // The probe port has a listener, so the host is proved up on every
    // system. The port that is scanned has nothing listening: the host is up
    // and has no open port to report.
    let (_listeners, probe) = listen(1);
    let (_, closed) = listen(1);
    let probe = probe[0].to_string();
    let port = closed[0].to_string();
    let base = [
        "-a",
        "127.0.0.1",
        "-p",
        &port,
        "--host-discovery",
        "--discovery-ports",
        &probe,
        "--scripts",
        "none",
    ];

    let json = run(&[&base[..], &["--output-json", "-"]].concat());
    assert_eq!(json.status.code(), Some(0), "{}", text(&json.stderr));
    let line: Value = serde_json::from_str(text(&json.stdout).trim_end()).unwrap();
    assert_eq!(line["ip"], "127.0.0.1");
    assert_eq!(line["state"], "up");
    assert_eq!(line["hostnames"], serde_json::json!([]));
    // A host record has no port.
    assert_eq!(line.get("port"), None);
    let time = line["time"].as_str().unwrap();
    assert!(time.starts_with("20") && time.ends_with('Z') && time.len() == 24);

    let csv = run(&[&base[..], &["--output-csv", "-"]].concat());
    assert_eq!(csv.status.code(), Some(0), "{}", text(&csv.stderr));
    let lines: Vec<&str> = text(&csv.stdout).lines().collect();
    assert_eq!(lines[0], "ip,hostnames,port,protocol,state,time");
    let cells: Vec<&str> = lines[1].split(',').collect();
    assert_eq!(
        (cells[0], cells[2], cells[3], cells[4]),
        ("127.0.0.1", "", "", "up")
    );

    let xml = run(&[&base[..], &["--output-xml", "-"]].concat());
    assert_eq!(xml.status.code(), Some(0), "{}", text(&xml.stderr));
    let xml = Document::parse(text(&xml.stdout)).unwrap();
    let statuses: Vec<roxmltree::Node> = xml
        .descendants()
        .filter(|node| node.has_tag_name("status"))
        .collect();
    assert_eq!(statuses.len(), 1);
    assert_eq!(statuses[0].attribute("state"), Some("up"));
    let counts = xml
        .descendants()
        .find(|node| node.has_tag_name("hosts"))
        .unwrap();
    assert_eq!(counts.attribute("up"), Some("1"));
    assert_eq!(counts.attribute("down"), Some("0"));
    assert_eq!(counts.attribute("total"), Some("1"));
    assert!(!xml.descendants().any(|node| node.has_tag_name("port")));
}

#[test]
fn the_formats_and_the_text_say_the_same_about_ports() {
    let folder = Folder::new("formats");
    let (_listeners, open) = listen(2);
    let ports = list(&open);
    let probe = open[0].to_string();
    let [json, csv, xml] = ["a.jsonl", "a.csv", "a.xml"].map(|name| folder.file(name));
    let output = run(&[
        "-a",
        "127.0.0.1",
        "-p",
        &ports,
        "--host-discovery",
        "--discovery-ports",
        &probe,
        "--scripts",
        "none",
        "--output-json",
        &json,
        "--output-csv",
        &csv,
        "--output-xml",
        &xml,
    ]);
    assert_eq!(output.status.code(), Some(0), "{}", text(&output.stderr));

    let json_text = fs::read_to_string(&json).unwrap();
    let mut json_ports: Vec<u16> = json_text
        .lines()
        .map(|line| {
            let line: Value = serde_json::from_str(line).unwrap();
            line["port"].as_u64().unwrap() as u16
        })
        .collect();
    json_ports.sort_unstable();
    assert_eq!(json_ports, open);

    let csv_text = fs::read_to_string(&csv).unwrap();
    let mut csv_ports: Vec<u16> = csv_text
        .lines()
        .skip(1)
        .map(|line| line.split(',').nth(2).unwrap().parse().unwrap())
        .collect();
    csv_ports.sort_unstable();
    assert_eq!(csv_ports, open);

    let xml_text = fs::read_to_string(&xml).unwrap();
    let xml = Document::parse(&xml_text).unwrap();
    let mut xml_ports: Vec<u16> = xml
        .descendants()
        .filter(|node| node.has_tag_name("port"))
        .map(|port| port.attribute("portid").unwrap().parse().unwrap())
        .collect();
    xml_ports.sort_unstable();
    assert_eq!(xml_ports, open);
}

#[test]
fn list_hosts_prints_only_the_hosts() {
    let (_listeners, open) = listen_on_localhost();
    let port = open.to_string();
    let discovery = ["--discovery-ports", &port];

    let output = run(&[&["--list-hosts", "-a", "127.0.0.1"][..], &discovery].concat());
    assert_eq!(output.status.code(), Some(0), "{}", text(&output.stderr));
    assert_eq!(text(&output.stdout), "127.0.0.1\n");
    assert_eq!(text(&output.stderr), "");

    // A target given by name is printed with that name.
    let output = run(&[&["--list-hosts", "-a", "localhost"][..], &discovery].concat());
    assert_eq!(output.status.code(), Some(0), "{}", text(&output.stderr));
    assert_eq!(text(&output.stdout), "localhost\n");

    // Nothing is scanned, even though a port is named.
    let output = run(&[
        &["--list-hosts", "-a", "127.0.0.1", "-p", &port][..],
        &discovery,
    ]
    .concat());
    assert_eq!(output.status.code(), Some(0), "{}", text(&output.stderr));
    assert_eq!(text(&output.stdout), "127.0.0.1\n");

    // --host-discovery is not needed with it.
    let output = run(&[
        &["--list-hosts", "--host-discovery", "-a", "127.0.0.1"][..],
        &discovery,
    ]
    .concat());
    assert_eq!(output.status.code(), Some(0), "{}", text(&output.stderr));
    assert_eq!(text(&output.stdout), "127.0.0.1\n");
}

#[test]
fn host_discovery_options_come_from_the_config_file_too() {
    let folder = Folder::new("config");
    let (_listeners, open) = listen(1);
    let port = open[0].to_string();
    let config = folder.file("config.toml");
    fs::write(
        &config,
        format!("host_discovery = true\ndiscovery_ports = [{port}]\nscripts = 'none'\n"),
    )
    .unwrap();

    let output = rustscan(&["-c", &config, "-a", "127.0.0.1", "-p", &port])
        .output()
        .unwrap();
    assert_eq!(output.status.code(), Some(0), "{}", text(&output.stderr));
    let stdout = text(&output.stdout);
    assert!(
        stdout.contains(&format!("127.0.0.1 -> [{port}]")),
        "{}",
        stdout
    );

    // Without the config file there is no host discovery at all.
    let plain = run(&["-a", "127.0.0.1", "-p", &port, "--scripts", "none"]);
    assert_eq!(plain.status.code(), Some(0), "{}", text(&plain.stderr));
    assert!(!text(&plain.stdout).contains("Host discovery"));
}

#[test]
fn options_that_do_not_fit_are_refused_plainly() {
    for (arguments, expected) in [
        (
            &[
                "-a",
                "127.0.0.1",
                "--host-discovery",
                "--proxy",
                "socks5://127.0.0.1",
            ][..],
            "--proxy",
        ),
        (
            &["-a", "127.0.0.1", "--discovery-ports", "8080"],
            "--host-discovery",
        ),
        (
            &["-a", "127.0.0.1", "--list-hosts", "--closed"][..],
            "--closed",
        ),
        (
            &["-a", "127.0.0.1", "--list-hosts", "--output-json", "-"],
            "--list-hosts",
        ),
    ] {
        let output = run(arguments);
        assert_eq!(output.status.code(), Some(2), "{:?}", arguments);
        assert!(
            text(&output.stderr).contains(expected),
            "{:?}: {}",
            arguments,
            text(&output.stderr)
        );
    }
}
