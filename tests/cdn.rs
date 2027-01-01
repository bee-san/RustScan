//! Runs the `rustscan` binary with `--cdn-http-only`, `--list-cdn` and
//! `--cdn-ranges` on this machine. The ranges point at loopback, so no real
//! CDN address is ever scanned.
//!
//! Ports 80 and 443 may be open on the machine the tests run on (they are on
//! a development box with web servers); the tests allow for that and only
//! insist that the port they opened themselves is never among the results.

use roxmltree::Document;
use serde_json::{json, Value};
use std::fs;
use std::net::{Ipv4Addr, TcpListener};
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

/// Opens one port on 127.0.0.1, and returns it.
fn listen() -> (TcpListener, u16) {
    let listener = TcpListener::bind((Ipv4Addr::LOCALHOST, 0)).unwrap();
    let port = listener.local_addr().unwrap().port();
    (listener, port)
}

/// A folder that is deleted at the end of the test.
struct Folder(PathBuf);

impl Folder {
    fn new(name: &str) -> Self {
        let name = format!("rustscan-cdn-{}-{name}", std::process::id());
        let path = std::env::temp_dir().join(name);
        let _ = fs::remove_dir_all(&path);
        fs::create_dir(&path).unwrap();
        Self(path)
    }

    fn file(&self, name: &str) -> String {
        self.0.join(name).to_str().unwrap().to_owned()
    }

    /// Writes a file of ranges for `--cdn-ranges`.
    fn ranges(&self, name: &str, text: &str) -> String {
        let path = self.file(name);
        fs::write(&path, text).unwrap();
        path
    }
}

impl Drop for Folder {
    fn drop(&mut self) {
        let _ = fs::remove_dir_all(&self.0);
    }
}

#[test]
fn a_host_behind_a_cdn_is_scanned_only_on_80_and_443() {
    let folder = Folder::new("only-http");
    let ranges = folder.ranges("ranges.txt", "127.0.0.1/32 testcdn\n");
    let (_listener, open) = listen();
    let ports = format!("80,443,{open}");
    let base = ["-a", "127.0.0.1", "-p", &ports, "--scripts", "none"];
    let cdn = ["--cdn-http-only", "--cdn-ranges", &ranges];

    // Without the option the open port is found, though it is not 80 or 443.
    let plain = run(&[&base[..], &["--output-json", "-"]].concat());
    assert_eq!(plain.status.code(), Some(0), "{}", text(&plain.stderr));
    let rows = json_rows(&plain.stdout);
    assert!(
        rows.iter()
            .any(|row| row["port"] == open && row["state"] == "open"),
        "{:?}",
        rows
    );

    // With it, only 80 and 443 are scanned on the host in the range: the
    // open port is not found, and a record says why.
    let output = run(&[&base[..], &cdn[..], &["--output-json", "-"]].concat());
    assert_eq!(output.status.code(), Some(0), "{}", text(&output.stderr));
    let rows = json_rows(&output.stdout);
    let records = host_rows(&rows);
    assert_eq!(records.len(), 1, "{:?}", rows);
    let record = records[0];
    assert_eq!(record["ip"], "127.0.0.1");
    assert_eq!(record["state"], "limited");
    assert_eq!(record["cdn"], "testcdn");
    assert_eq!(record["hostnames"], json!([]));
    for row in port_rows(&rows) {
        assert!(
            row["port"] == 80 || row["port"] == 443,
            "a port other than 80 and 443 was scanned: {}",
            row
        );
        assert_ne!(row["port"], open);
    }
    // The message about it goes to stderr when stdout is a format.
    let warning = text(&output.stderr);
    assert!(
        warning.contains(
            "1 of 1 host is behind a CDN or WAF, so only ports 80 and 443 were scanned on \
             it: 127.0.0.1 (testcdn)"
        ),
        "{}",
        warning
    );

    // With --greppable the ports are all of stdout; the message is a warning
    // on stderr, and the open port is not among the ports.
    let greppable = run(&[&base[..], &cdn[..], &["-g"]].concat());
    assert_eq!(greppable.status.code(), Some(0));
    assert!(
        !text(&greppable.stdout).contains(&open.to_string()),
        "{}",
        text(&greppable.stdout)
    );
    assert!(
        text(&greppable.stderr).contains("127.0.0.1 (testcdn)"),
        "{}",
        text(&greppable.stderr)
    );
}

#[test]
fn no_port_is_scanned_when_none_of_the_named_ports_is_80_or_443() {
    let folder = Folder::new("named");
    let ranges = folder.ranges("ranges.txt", "127.0.0.1/32 testcdn\n");
    let (_listener, open) = listen();
    let ports = open.to_string();

    let output = run(&[
        "-a",
        "127.0.0.1",
        "-p",
        &ports,
        "--scripts",
        "none",
        "--cdn-http-only",
        "--cdn-ranges",
        &ranges,
        "--output-json",
        "-",
    ]);
    assert_eq!(output.status.code(), Some(0), "{}", text(&output.stderr));
    let rows = json_rows(&output.stdout);
    // Nothing was scanned, not even the open port.
    assert!(port_rows(&rows).is_empty(), "{:?}", rows);
    let records = host_rows(&rows);
    assert_eq!(records.len(), 1, "{:?}", rows);
    assert_eq!(records[0]["state"], "limited");
    assert_eq!(records[0]["cdn"], "testcdn");
    let warning = text(&output.stderr);
    assert!(
        warning.contains("none of the ports you named is 80 or 443"),
        "{}",
        warning
    );
    assert!(warning.contains("so it was not scanned"), "{}", warning);
}

#[test]
fn the_formats_record_a_host_cut_down_by_a_cdn() {
    let folder = Folder::new("formats");
    let ranges = folder.ranges("ranges.txt", "127.0.0.1/32 testcdn\n");
    let (_listener, open) = listen();
    let ports = format!("80,443,{open}");
    let [json_file, csv, xml] = ["a.jsonl", "a.csv", "a.xml"].map(|name| folder.file(name));

    let output = run(&[
        "-a",
        "127.0.0.1",
        "-p",
        &ports,
        "--scripts",
        "none",
        "--cdn-http-only",
        "--cdn-ranges",
        &ranges,
        "--output-json",
        &json_file,
        "--output-csv",
        &csv,
        "--output-xml",
        &xml,
    ]);
    assert_eq!(output.status.code(), Some(0), "{}", text(&output.stderr));
    // The text output says it too, on stdout.
    assert!(
        text(&output.stdout).contains("127.0.0.1 (testcdn)"),
        "{}",
        text(&output.stdout)
    );

    let json_text = fs::read_to_string(&json_file).unwrap();
    let rows = json_rows(json_text.as_bytes());
    let records = host_rows(&rows);
    assert_eq!(records.len(), 1, "{:?}", rows);
    assert_eq!(records[0]["state"], "limited");
    assert_eq!(records[0]["cdn"], "testcdn");
    for row in port_rows(&rows) {
        assert!(row["port"] == 80 || row["port"] == 443, "{}", row);
        assert_ne!(row["port"], open);
    }

    let csv_text = fs::read_to_string(&csv).unwrap();
    let csv_lines: Vec<&str> = csv_text.lines().collect();
    assert_eq!(csv_lines[0], "ip,hostnames,port,protocol,state,time,cdn");
    let mut limited_rows = 0;
    for line in &csv_lines[1..] {
        let cells: Vec<&str> = line.split(',').collect();
        assert_eq!(cells.len(), 7, "{}", line);
        if cells[4] == "limited" {
            limited_rows += 1;
            assert_eq!(
                (cells[0], cells[1], cells[2], cells[3], cells[6]),
                ("127.0.0.1", "", "", "", "testcdn")
            );
        } else {
            assert!(cells[2] == "80" || cells[2] == "443", "{}", line);
            assert_ne!(cells[2], open.to_string(), "{}", line);
            assert_eq!(cells[6], "", "{}", line);
        }
    }
    assert_eq!(limited_rows, 1, "{}", csv_text);

    let xml_text = fs::read_to_string(&xml).unwrap();
    let document = Document::parse(&xml_text).unwrap();
    let host = document
        .descendants()
        .find(|node| node.has_tag_name("host"))
        .unwrap();
    let status = host
        .children()
        .find(|node| node.has_tag_name("status"))
        .unwrap();
    assert_eq!(status.attribute("state"), Some("up"));
    // A host with an open port has the usual status; the hostscript says it
    // is behind a CDN. One with nothing open on its two ports says so in the
    // status.
    let port_elements: Vec<_> = host
        .descendants()
        .filter(|node| node.has_tag_name("port"))
        .collect();
    if port_elements.is_empty() {
        assert_eq!(status.attribute("reason"), Some("cdn-limited"));
    } else {
        assert_eq!(status.attribute("reason"), Some("syn-ack"));
    }
    let script = host
        .descendants()
        .find(|node| node.has_tag_name("script"))
        .unwrap();
    assert_eq!(script.attribute("id"), Some("cdn"));
    assert_eq!(script.attribute("output"), Some("testcdn"));
    for port in port_elements {
        let portid = port.attribute("portid").unwrap();
        assert!(portid == "80" || portid == "443", "{}", xml_text);
        assert_ne!(portid, open.to_string());
    }
    let finished = document
        .descendants()
        .find(|node| node.has_tag_name("finished"))
        .unwrap();
    assert!(
        finished
            .attribute("summary")
            .unwrap()
            .contains("1 cut down by a CDN"),
        "{:?}",
        finished.attribute("summary")
    );

    // Without the option, CSV keeps its six columns.
    let plain = run(&[
        "-a",
        "127.0.0.1",
        "-p",
        &ports,
        "--scripts",
        "none",
        "--output-csv",
        "-",
    ]);
    assert_eq!(plain.status.code(), Some(0), "{}", text(&plain.stderr));
    assert_eq!(
        text(&plain.stdout).lines().next(),
        Some("ip,hostnames,port,protocol,state,time")
    );
}

#[test]
fn list_cdn_prints_each_address_and_its_cdn() {
    let folder = Folder::new("list");
    let ranges = folder.ranges("ranges.txt", "127.0.0.1/32 testcdn\n2001:db8::/32 testv6\n");

    let output = run(&[
        "--list-cdn",
        "-a",
        "127.0.0.1,2001:db8::1",
        "--cdn-ranges",
        &ranges,
    ]);
    assert_eq!(output.status.code(), Some(0), "{}", text(&output.stderr));
    assert_eq!(
        text(&output.stdout),
        "127.0.0.1 testcdn\n2001:db8::1 testv6\n"
    );
    assert_eq!(text(&output.stderr), "");

    // An address in no range is printed with "none", including with only the
    // shipped ranges.
    let output = run(&["--list-cdn", "-a", "127.0.0.1"]);
    assert_eq!(output.status.code(), Some(0), "{}", text(&output.stderr));
    assert_eq!(text(&output.stdout), "127.0.0.1 none\n");

    // A target given by name is printed with that name. The ranges cover
    // whatever localhost resolves to.
    let both = folder.ranges("both.txt", "127.0.0.0/8 testcdn\n::1/128 testcdn\n");
    let output = run(&["--list-cdn", "-a", "localhost", "--cdn-ranges", &both]);
    assert_eq!(output.status.code(), Some(0), "{}", text(&output.stderr));
    assert_eq!(text(&output.stdout), "localhost testcdn\n");

    // Ports are allowed and ignored: nothing is scanned.
    let output = run(&["--list-cdn", "-a", "127.0.0.1", "-p", "80,443"]);
    assert_eq!(output.status.code(), Some(0), "{}", text(&output.stderr));
    assert_eq!(text(&output.stdout), "127.0.0.1 none\n");
}

#[test]
fn a_bad_ranges_file_stops_before_the_scan() {
    let folder = Folder::new("bad");
    let bad = folder.ranges("bad.txt", "127.0.0.1/32 fine\nnot a range\n");
    let output = run(&[
        "-a",
        "127.0.0.1",
        "-p",
        "80",
        "--scripts",
        "none",
        "--cdn-http-only",
        "--cdn-ranges",
        &bad,
    ]);
    assert_eq!(output.status.code(), Some(1));
    assert_eq!(text(&output.stdout), "");
    let error = text(&output.stderr);
    assert!(error.contains("bad.txt"), "{}", error);
    assert!(error.contains("line 2"), "{}", error);

    let missing = folder.file("missing.txt");
    let output = run(&[
        "-a",
        "127.0.0.1",
        "-p",
        "80",
        "--list-cdn",
        "--cdn-ranges",
        &missing,
    ]);
    assert_eq!(output.status.code(), Some(1));
    assert!(
        text(&output.stderr).contains("could not read"),
        "{}",
        text(&output.stderr)
    );
    assert_eq!(text(&output.stdout), "");
}

#[test]
fn cdn_options_come_from_the_config_file_too() {
    let folder = Folder::new("config");
    let config_ranges = folder.ranges("config-ranges.txt", "127.0.0.1/32 from-config\n");
    let cli_ranges = folder.ranges("cli-ranges.txt", "127.0.0.1/32 from-cli\n");
    let config = folder.file("config.toml");
    fs::write(
        &config,
        format!("cdn_http_only = true\ncdn_ranges = '{config_ranges}'\nscripts = 'none'\n"),
    )
    .unwrap();
    let (_listener, open) = listen();
    let ports = format!("80,443,{open}");

    let output = rustscan(&[
        "-c",
        &config,
        "-a",
        "127.0.0.1",
        "-p",
        &ports,
        "--output-json",
        "-",
    ])
    .output()
    .unwrap();
    assert_eq!(output.status.code(), Some(0), "{}", text(&output.stderr));
    let rows = json_rows(&output.stdout);
    let records = host_rows(&rows);
    assert_eq!(records.len(), 1, "{:?}", rows);
    assert_eq!(records[0]["state"], "limited");
    assert_eq!(records[0]["cdn"], "from-config");
    assert!(port_rows(&rows).iter().all(|row| row["port"] != open));

    // The command line wins over the config file.
    let output = rustscan(&[
        "-c",
        &config,
        "-a",
        "127.0.0.1",
        "-p",
        &ports,
        "--cdn-ranges",
        &cli_ranges,
        "--output-json",
        "-",
    ])
    .output()
    .unwrap();
    assert_eq!(output.status.code(), Some(0), "{}", text(&output.stderr));
    let rows = json_rows(&output.stdout);
    let records = host_rows(&rows);
    assert_eq!(records.len(), 1, "{:?}", rows);
    assert_eq!(records[0]["cdn"], "from-cli");

    // Without the config file there is no CDN option at all: the open port is
    // found as usual.
    let plain = run(&[
        "-a",
        "127.0.0.1",
        "-p",
        &ports,
        "--scripts",
        "none",
        "--output-json",
        "-",
    ]);
    assert_eq!(plain.status.code(), Some(0), "{}", text(&plain.stderr));
    let rows = json_rows(&plain.stdout);
    assert!(
        rows.iter()
            .any(|row| row["port"] == open && row["state"] == "open"),
        "{:?}",
        rows
    );
}

#[test]
fn options_that_do_not_fit_are_refused_plainly() {
    let folder = Folder::new("refuse");
    let ranges = folder.ranges("ranges.txt", "127.0.0.1/32 testcdn\n");

    for (arguments, expected) in [
        (
            &["-a", "127.0.0.1", "--cdn-http-only", "--udp"][..],
            "--udp",
        ),
        (
            &["-a", "127.0.0.1", "--cdn-http-only", "--list-hosts"][..],
            "--list-hosts",
        ),
        (
            &["-a", "127.0.0.1", "--cdn-ranges", ranges.as_str()][..],
            "--cdn-http-only",
        ),
        (
            &["-a", "127.0.0.1", "--list-cdn", "--output-json", "-"][..],
            "--output-json",
        ),
        (
            &["-a", "127.0.0.1", "--list-cdn", "--host-discovery"][..],
            "--host-discovery",
        ),
        (
            &["-a", "127.0.0.1", "--list-cdn", "--cdn-http-only"][..],
            "--cdn-http-only",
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
        assert_eq!(text(&output.stdout), "", "{:?}", arguments);
    }
}
