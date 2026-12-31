//! Runs the `rustscan` binary between other programs: targets from stdin, and
//! `host:port` lines on stdout. Only scans ports on this machine.

use std::io::{BufRead, BufReader, Write};
use std::net::{Ipv4Addr, Ipv6Addr, TcpListener};
use std::process::{Child, Command, Output, Stdio};
use std::thread::sleep;
use std::time::{Duration, Instant};

fn rustscan(arguments: &[&str]) -> Command {
    let mut command = Command::new(env!("CARGO_BIN_EXE_rustscan"));
    command
        .args(["--no-config", "-b", "10"])
        .args(arguments)
        .stdin(Stdio::null())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped());
    command
}

/// Runs RustScan with `input` piped into it.
fn pipe(input: &str, arguments: &[&str]) -> Output {
    let mut child = rustscan(arguments).stdin(Stdio::piped()).spawn().unwrap();
    let mut stdin = child.stdin.take().unwrap();
    stdin.write_all(input.as_bytes()).unwrap();
    drop(stdin);
    child.wait_with_output().unwrap()
}

/// Waits for the end of a program that must not hang.
fn end(mut child: Child) -> Output {
    let start = Instant::now();
    while child.try_wait().unwrap().is_none() {
        if start.elapsed() > Duration::from_secs(30) {
            child.kill().unwrap();
            panic!("RustScan hangs");
        }
        sleep(Duration::from_millis(20));
    }
    child.wait_with_output().unwrap()
}

fn sorted_lines(output: &[u8]) -> Vec<String> {
    let text = String::from_utf8(output.to_vec()).unwrap();
    let mut lines: Vec<String> = text.lines().map(ToOwned::to_owned).collect();
    lines.sort();
    lines
}

fn stderr(output: &Output) -> String {
    String::from_utf8_lossy(&output.stderr).into_owned()
}

fn listen() -> (TcpListener, String) {
    let listener = TcpListener::bind((Ipv4Addr::LOCALHOST, 0)).unwrap();
    let port = listener.local_addr().unwrap().port().to_string();
    (listener, port)
}

/// Opens the same port on 127.0.0.1 and on ::1, if this system has IPv6.
fn listen_on_both() -> (Vec<TcpListener>, String) {
    let has_ipv6 = TcpListener::bind((Ipv6Addr::LOCALHOST, 0)).is_ok();
    for _ in 0..100 {
        let (listener, port) = listen();
        if !has_ipv6 {
            return (vec![listener], port);
        }
        let number = listener.local_addr().unwrap().port();
        if let Ok(other) = TcpListener::bind((Ipv6Addr::LOCALHOST, number)) {
            return (vec![listener, other], port);
        }
    }
    panic!("no port is free on both addresses");
}

#[test]
fn piped_targets_become_host_port_lines() {
    let (listeners, port) = listen_on_both();
    // Windows line breaks, and no line break at the end.
    let targets = "# my hosts\r\n\r\n127.0.0.1/32\r\n  localhost # by name\r\n::1";
    let mut expected = vec![format!("127.0.0.1:{port}"), format!("localhost:{port}")];
    if listeners.len() == 2 {
        expected.insert(1, format!("[::1]:{port}"));
    }
    expected.sort();

    // With and without asking for stdin.
    for arguments in [&["-a", "-"][..], &[]] {
        let arguments = [arguments, &["--host-port", "-p", &port]].concat();
        let output = pipe(targets, &arguments);

        assert_eq!(output.status.code(), Some(0), "{}", stderr(&output));
        assert_eq!(sorted_lines(&output.stdout), expected, "{arguments:?}");
        assert_eq!(stderr(&output), "", "{arguments:?}");
    }
}

#[test]
fn bad_lines_are_reported_and_skipped() {
    let (_listener, port) = listen();
    let targets = "not..a host\n10.0.0.0/0\n127.0.0.1\n";

    for (option, expected) in [
        ("--host-port", format!("127.0.0.1:{port}\n")),
        ("--greppable", format!("127.0.0.1 -> [{port}]\n")),
    ] {
        let output = pipe(targets, &["-a", "-", option, "-p", &port]);

        assert_eq!(output.status.code(), Some(0));
        assert_eq!(String::from_utf8_lossy(&output.stdout), expected);
        let warnings = stderr(&output);
        assert_eq!(warnings.lines().count(), 2, "{warnings}");
        assert!(warnings.contains("not..a host"), "{}", warnings);
        assert!(warnings.contains("10.0.0.0/0"), "{}", warnings);
    }
}

#[test]
fn bad_exclusions_are_reported_on_stderr() {
    let (_listener, port) = listen();

    for (option, expected) in [
        ("--host-port", format!("127.0.0.1:{port}\n")),
        ("--greppable", format!("127.0.0.1 -> [{port}]\n")),
    ] {
        let targets = ["-a", "127.0.0.1,127.0.0.2", "-p", &port];
        let excluded = ["-x", "not..a host, 127.0.0.2"];
        let output = end(rustscan(&[option])
            .args(targets)
            .args(excluded)
            .spawn()
            .unwrap());

        assert_eq!(output.status.code(), Some(0));
        assert_eq!(String::from_utf8_lossy(&output.stdout), expected);
        let warnings = stderr(&output);
        assert_eq!(warnings.lines().count(), 1, "{warnings}");
        assert!(warnings.contains("not..a host"), "{}", warnings);
    }
}

#[test]
fn an_empty_list_is_an_error() {
    for (targets, arguments) in [
        ("", &["--host-port", "-a", "-"][..]),
        ("", &["--host-port"]),
        ("\n# nobody\n", &["--host-port", "-a", "-"]),
    ] {
        let output = pipe(targets, arguments);

        assert_eq!(output.status.code(), Some(1));
        assert!(output.stdout.is_empty());
        assert!(stderr(&output).contains("no targets on stdin"));
    }
}

#[test]
fn nothing_waits_for_a_pipe_that_nobody_uses() {
    // No targets and no pipe, as in a cron job.
    let output = end(rustscan(&["--host-port"]).spawn().unwrap());
    assert_eq!(output.status.code(), Some(1));
    assert!(stderr(&output).contains("No IPs could be resolved"));

    // The null device is an empty list.
    let output = end(rustscan(&["--host-port", "-a", "-"]).spawn().unwrap());
    assert_eq!(output.status.code(), Some(1));

    // With targets, stdin is not even looked at.
    let (_listener, port) = listen();
    let mut child = rustscan(&["--host-port", "-a", "127.0.0.1", "-p", &port])
        .stdin(Stdio::piped())
        .spawn()
        .unwrap();
    let _open = child.stdin.take();
    let output = end(child);
    assert_eq!(output.status.code(), Some(0));
    assert_eq!(output.stdout, format!("127.0.0.1:{port}\n").into_bytes());
}

#[test]
fn a_closed_pipe_ends_the_scan_quietly() {
    let listeners: Vec<_> = (0..5).map(|_| listen()).collect();
    let ports: Vec<&str> = listeners.iter().map(|(_, port)| port.as_str()).collect();
    let mut child = rustscan(&["--host-port", "-a", "127.0.0.1", "--interval", "500"])
        .args(["-p", &ports.join(",")])
        .spawn()
        .unwrap();

    let mut line = String::new();
    let mut stdout = BufReader::new(child.stdout.take().unwrap());
    stdout.read_line(&mut line).unwrap();
    assert_eq!(line, format!("127.0.0.1:{}\n", ports[0]));
    // Lines come as soon as a port is found, not at the end.
    assert!(child.try_wait().unwrap().is_none());
    drop(stdout);

    let output = end(child);
    assert_eq!(output.status.code(), Some(0));
    assert_eq!(stderr(&output), "");
}

#[test]
fn problems_with_the_config_file_go_to_stderr() {
    let path = std::env::temp_dir().join(format!("rustscan-pipes-{}.toml", std::process::id()));
    for (config, code, message) in [
        ("greppable = 1", 1, "configuration file"),
        ("host_port = true\nclosed = true", 2, "--closed"),
    ] {
        std::fs::write(&path, config).unwrap();
        let mut command = Command::new(env!("CARGO_BIN_EXE_rustscan"));
        command
            .args(["-a", "127.0.0.1", "-p", "1", "-c"])
            .arg(&path);
        if code == 1 {
            command.arg("--host-port");
        }
        let output = command.output().unwrap();

        assert_eq!(output.status.code(), Some(code), "{config}");
        assert!(output.stdout.is_empty(), "{}", config);
        assert!(stderr(&output).contains(message), "{}", config);
    }
    std::fs::remove_file(path).unwrap();
}

/// The same with a real shell and other programs on both sides.
#[test]
#[cfg(target_os = "linux")]
fn works_in_a_shell_pipeline() {
    let shell = |script: &str| {
        Command::new("sh")
            .args(["-c", script])
            .env("RUSTSCAN", env!("CARGO_BIN_EXE_rustscan"))
            .stdin(Stdio::null())
            .output()
            .unwrap()
    };
    // All addresses of the machine itself, such as 127.0.0.2.
    let listener = TcpListener::bind((Ipv4Addr::UNSPECIFIED, 0)).unwrap();
    let port = listener.local_addr().unwrap().port();
    let scan = format!("\"$RUSTSCAN\" --no-config -b 10 --host-port -p {port}");

    let output = shell(&format!("printf '127.0.0.0/30\\n' | {scan} | sort"));
    let expected: String = (1..4).map(|i| format!("127.0.0.{i}:{port}\n")).collect();
    let found = String::from_utf8_lossy(&output.stdout);
    // The kernel also takes connections to the first address of the block.
    assert!(found.ends_with(&expected), "{}{}", found, stderr(&output));

    let output = shell(&format!("printf '127.0.0.0/30\\n' | {scan} | head -1"));
    assert_eq!(sorted_lines(&output.stdout).len(), 1);
    assert_eq!(stderr(&output), "");

    // What comes out can go in again.
    let output = shell(&format!("echo 127.0.0.1 | {scan} | {scan} -a -"));
    let found = String::from_utf8_lossy(&output.stdout);
    assert_eq!(found, format!("127.0.0.1:{port}\n"), "{}", stderr(&output));

    let output = shell(&format!("{scan} </dev/null | wc -l"));
    assert_eq!(String::from_utf8_lossy(&output.stdout).trim(), "0");
}
