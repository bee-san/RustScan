//! Runs the `rustscan` binary with `--output-json`, `--output-csv` and
//! `--output-xml`. Only scans ports on this machine.

use roxmltree::Document;
use serde_json::Value;
use std::fs;
use std::io::{BufRead, BufReader};
use std::net::{Ipv4Addr, TcpListener};
use std::path::{Path, PathBuf};
use std::process::{Command, Output, Stdio};

fn rustscan(arguments: &[&str]) -> Command {
    let mut command = Command::new(env!("CARGO_BIN_EXE_rustscan"));
    command
        .args(["-b", "10", "--no-banner", "--accessible"])
        .args(arguments)
        .stdin(Stdio::null());
    command
}

fn run(arguments: &[&str]) -> Output {
    let arguments = [&["--no-config"], arguments].concat();
    rustscan(&arguments).output().unwrap()
}

fn text(output: &[u8]) -> &str {
    std::str::from_utf8(output).unwrap()
}

/// Opens `count` ports, and returns them in ascending order.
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
    let ports: Vec<String> = ports.iter().map(ToString::to_string).collect();
    ports.join(",")
}

/// A folder that is deleted at the end of the test.
struct Folder(PathBuf);

impl Folder {
    fn new(name: &str) -> Self {
        let name = format!("rustscan-results-{}-{name}", std::process::id());
        let path = std::env::temp_dir().join(name);
        fs::create_dir(&path).unwrap();
        Self(path)
    }

    fn file(&self, name: &str) -> String {
        self.0.join(name).to_str().unwrap().to_owned()
    }

    fn files(&self) -> Vec<String> {
        let mut names: Vec<String> = fs::read_dir(&self.0)
            .unwrap()
            .map(|entry| entry.unwrap().file_name().into_string().unwrap())
            .collect();
        names.sort();
        names
    }
}

impl Drop for Folder {
    fn drop(&mut self) {
        let _ = fs::remove_dir_all(&self.0);
    }
}

/// Address, port and state.
type Found = (String, u16, String);

fn from_json(json: &str) -> Vec<Found> {
    let field = |line: &Value, name: &str| line[name].as_str().unwrap().to_owned();
    json.lines()
        .map(|line| serde_json::from_str(line).unwrap())
        .map(|line: Value| {
            let port = line["port"].as_u64().unwrap().to_string().parse().unwrap();
            (field(&line, "ip"), port, field(&line, "state"))
        })
        .collect()
}

fn from_csv(csv: &str) -> Vec<Found> {
    let mut lines = csv.lines();
    assert_eq!(lines.next(), Some("ip,hostnames,port,protocol,state,time"));
    lines
        .map(|line| {
            let cells: Vec<&str> = line.split(',').collect();
            (
                cells[0].to_owned(),
                cells[2].parse().unwrap(),
                cells[4].to_owned(),
            )
        })
        .collect()
}

fn from_xml(xml: &str) -> Vec<Found> {
    let xml = Document::parse(xml).unwrap();
    let ports = xml.descendants().filter(|node| node.has_tag_name("port"));
    ports
        .map(|port| {
            let host = port.ancestors().find(|node| node.has_tag_name("host"));
            let get = |parent: roxmltree::Node, tag: &str, attribute: &str| {
                let node = parent.children().find(|node| node.has_tag_name(tag));
                node.unwrap().attribute(attribute).unwrap().to_owned()
            };
            (
                get(host.unwrap(), "address", "addr"),
                port.attribute("portid").unwrap().parse().unwrap(),
                get(port, "state", "state"),
            )
        })
        .collect()
}

#[test]
fn two_formats_cannot_create_the_same_file() {
    let folder = Folder::new("new-paths");
    fs::create_dir(folder.file("sub")).unwrap();
    let opts = rustscan::input::Opts {
        output_json: Some(folder.0.join("report")),
        output_xml: Some(folder.0.join("sub/../report")),
        ..Default::default()
    };
    let error = opts.validate_outputs().unwrap_err();
    assert!(error.contains("--output-json") && error.contains("--output-xml"));
    assert_eq!(folder.files(), ["sub"]);
}

#[cfg(unix)]
#[test]
fn two_formats_cannot_replace_the_same_file_through_a_link() {
    use std::os::unix::fs::symlink;

    let folder = Folder::new("linked-paths");
    fs::write(folder.file("report"), "old").unwrap();
    symlink("report", folder.file("latest")).unwrap();
    let mut opts = rustscan::input::Opts {
        output_json: Some(folder.0.join("report")),
        output_csv: Some(folder.0.join("latest")),
        overwrite: true,
        ..Default::default()
    };
    let error = opts.validate_outputs().unwrap_err();
    assert!(error.contains("--output-json") && error.contains("--output-csv"));
    assert_eq!(fs::read_to_string(folder.file("latest")).unwrap(), "old");

    fs::hard_link(folder.file("report"), folder.file("copy")).unwrap();
    opts.output_csv = Some(folder.0.join("copy"));
    assert_eq!(opts.validate_outputs(), Ok(()));

    symlink(".", folder.file("alias")).unwrap();
    opts.output_json = Some(folder.0.join("new"));
    opts.output_csv = Some(folder.0.join("alias/new"));
    assert!(opts.validate_outputs().is_err());
}

#[test]
fn every_format_has_the_same_ports() {
    let folder = Folder::new("same");
    let (_listeners, open) = listen(4);
    // Nothing listens here any more, so the system refuses connections.
    let (_, closed) = listen(1);
    let ports = list(&[&open[..], &closed].concat());
    let [json, csv, xml] = ["a.jsonl", "a.csv", "a.xml"].map(|name| folder.file(name));

    let mut arguments = vec!["-a", "127.0.0.1", "-p", &ports, "--scripts", "none"];
    if !cfg!(windows) {
        // Windows takes long to report closed ports.
        arguments.push("--closed");
    }
    let plain = run(&arguments);
    arguments.extend(["--output-json", &json, "--output-csv", &csv]);
    arguments.extend(["--output-xml", &xml]);
    let output = run(&arguments);

    assert_eq!(output.status.code(), Some(0));
    assert_eq!(text(&output.stderr), "");
    assert_eq!(folder.files(), ["a.csv", "a.jsonl", "a.xml"]);

    let mut expected: Vec<Found> = open
        .iter()
        .map(|port| ("127.0.0.1".to_owned(), *port, "open".to_owned()))
        .collect();
    if !cfg!(windows) {
        expected.push(("127.0.0.1".to_owned(), closed[0], "closed".to_owned()));
    }
    expected.sort();
    assert_eq!(from_json(&fs::read_to_string(json).unwrap()), expected);
    assert_eq!(from_csv(&fs::read_to_string(csv).unwrap()), expected);
    assert_eq!(from_xml(&fs::read_to_string(xml).unwrap()), expected);

    // The text is as without files, and says where they are.
    let without_saved: Vec<&str> = text(&output.stdout)
        .lines()
        .filter(|line| !line.starts_with("Results saved in "))
        .collect();
    let sorted = |mut lines: Vec<&str>| {
        lines.sort_unstable();
        lines.join("\n")
    };
    // The ports are listed in the order in which they answered.
    let without_list = |lines: Vec<&str>| {
        let lines = lines.into_iter().filter(|line| !line.contains("->"));
        sorted(lines.collect())
    };
    assert_eq!(
        without_list(without_saved),
        without_list(text(&plain.stdout).lines().collect())
    );
    for port in open {
        assert!(text(&output.stdout).contains(&format!("Open 127.0.0.1:{port}")));
    }
}

#[test]
fn stdout_has_the_results_and_nothing_else() {
    let (_listeners, open) = listen(3);
    let ports = list(&open);
    let expected: Vec<Found> = open
        .iter()
        .map(|port| ("127.0.0.1".to_owned(), *port, "open".to_owned()))
        .collect();

    for (option, read) in [
        ("--output-json", from_json as fn(&str) -> Vec<Found>),
        ("--output-csv", from_csv),
        ("--output-xml", from_xml),
    ] {
        let output = run(&["-a", "localhost,127.0.0.1", "-p", &ports, option, "-"]);

        assert_eq!(output.status.code(), Some(0), "{}", text(&output.stderr));
        assert_eq!(text(&output.stderr), "", "{}", option);
        let stdout = text(&output.stdout);
        let mut found = read(stdout);
        // On some systems, localhost is ::1, where nothing listens.
        found.sort();
        assert_eq!(found, expected, "{}", option);
        assert!(stdout.ends_with('\n') && !stdout.ends_with("\n\n"));
    }

    // Nothing found: the warning is on stderr.
    let (_, closed) = listen(1);
    let output = run(&[
        "-a",
        "127.0.0.1",
        "-p",
        &list(&closed),
        "--output-json",
        "-",
    ]);
    assert_eq!(text(&output.stdout), "");
    assert!(text(&output.stderr).contains("open ports"));
}

#[test]
fn results_have_the_name_that_was_given() {
    let (_listeners, open) = listen(1);
    let output = run(&[
        "-a",
        "127.0.0.1,localhost",
        "-p",
        &list(&open),
        "--output-json",
        "-",
    ]);
    let line: Value = serde_json::from_str(text(&output.stdout)).unwrap();
    assert_eq!(line["ip"], "127.0.0.1");
    // Where localhost is ::1, this address has no name.
    let names = line["hostnames"].as_array().unwrap();
    assert!(names.iter().all(|name| name == "localhost") && names.len() < 2);
    assert_eq!(line["protocol"], "tcp");
    let time = line["time"].as_str().unwrap();
    assert!(time.starts_with("20") && time.ends_with('Z') && time.len() == 24);
}

#[test]
fn files_go_with_other_output() {
    let folder = Folder::new("other");
    let (_listeners, open) = listen(2);
    let ports = list(&open);
    let expected = open.len();

    for (i, other) in [
        &["--host-port"][..],
        &["--greppable"],
        &["--scripts-output", "json", "--scripts", "none"],
        &["--output-csv", "-"],
    ]
    .iter()
    .enumerate()
    {
        let scan = [&["-a", "127.0.0.1", "-p", &ports], *other].concat();
        let file = folder.file(&format!("{i}.jsonl"));
        let output = run(&[&scan[..], &["--output-json", &file]].concat());

        assert_eq!(output.status.code(), Some(0), "{}", text(&output.stderr));
        assert_eq!(text(&output.stderr), "", "{:?}", other);
        let found = from_json(&fs::read_to_string(&file).unwrap());
        assert_eq!(found.len(), expected, "{:?}", other);
        // Stdout is for a program, so there is no word about the file.
        let lines = text(&output.stdout).lines().count();
        assert_eq!(lines, text(&run(&scan).stdout).lines().count());
        assert!(!text(&output.stdout).contains("saved"));
    }
}

#[test]
fn an_old_file_is_only_replaced_if_asked_for() {
    let folder = Folder::new("overwrite");
    let (_listeners, open) = listen(1);
    let file = folder.file("a.csv");
    fs::write(&file, "old").unwrap();
    let ports = list(&open);
    let scan = ["-a", "127.0.0.1", "-p", &ports, "-g", "--output-csv", &file];

    let output = run(&scan);
    assert_eq!(output.status.code(), Some(1));
    // It ends before the scan.
    assert_eq!(text(&output.stdout), "");
    assert!(text(&output.stderr).contains("--overwrite"));
    assert_eq!(fs::read_to_string(&file).unwrap(), "old");

    let output = run(&[&scan[..], &["--overwrite"]].concat());
    assert_eq!(output.status.code(), Some(0), "{}", text(&output.stderr));
    assert_eq!(from_csv(&fs::read_to_string(&file).unwrap()).len(), 1);
    assert_eq!(folder.files(), ["a.csv"]);

    let missing = folder.file("missing/a.csv");
    let output = run(&["-a", "127.0.0.1", "-p", &ports, "--output-csv", &missing]);
    assert_eq!(output.status.code(), Some(1));
    assert!(text(&output.stderr).contains("can't create"));
}

#[test]
fn an_interrupted_scan_leaves_the_files_alone() {
    let folder = Folder::new("interrupted");
    let (_listeners, open) = listen(5);
    let [old, new] = ["old.xml", "new.csv"].map(|name| folder.file(name));
    fs::write(&old, "old").unwrap();

    let mut child = rustscan(&["--no-config", "-a", "127.0.0.1", "-p", &list(&open)])
        .args(["--interval", "1000", "--output-json", "-", "--overwrite"])
        .args(["--output-xml", &old, "--output-csv", &new])
        .stdout(Stdio::piped())
        .spawn()
        .unwrap();
    let mut line = String::new();
    let mut stdout = BufReader::new(child.stdout.take().unwrap());
    stdout.read_line(&mut line).unwrap();
    child.kill().unwrap();
    child.wait().unwrap();

    // Stdout has whole lines for what was found until then.
    assert_eq!(from_json(&line).len(), 1);
    assert_eq!(folder.files(), ["old.xml"]);
    assert_eq!(fs::read_to_string(&old).unwrap(), "old");
}

#[test]
fn options_come_from_the_config_file_too() {
    let folder = Folder::new("config");
    let (_listeners, open) = listen(1);
    let ports = list(&open);
    let config = folder.file("config.toml");
    fs::write(
        &config,
        format!(
            "scripts = 'none'\noverwrite = true\noutput_csv = '-'\noutput_json = '{}'",
            folder.file("a.jsonl")
        ),
    )
    .unwrap();
    let scan = ["-c", &config, "-a", "127.0.0.1", "-p", &ports];

    for _ in 0..2 {
        let output = rustscan(&scan).output().unwrap();
        assert_eq!(output.status.code(), Some(0), "{}", text(&output.stderr));
        assert_eq!(from_csv(text(&output.stdout)).len(), 1);
        assert!(Path::new(&folder.file("a.jsonl")).exists());
    }

    let output = rustscan(&scan).arg("-g").output().unwrap();
    assert_eq!(
        text(&output.stdout).trim_end(),
        format!("127.0.0.1 -> [{ports}]")
    );

    let output = rustscan(&scan)
        .args(["-g", "--output-xml", "-"])
        .output()
        .unwrap();
    assert_eq!(output.status.code(), Some(2));
    assert!(text(&output.stderr).contains("--output-xml - only prints results"));
}
