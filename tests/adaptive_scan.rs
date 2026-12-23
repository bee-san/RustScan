//! Runs the `rustscan` binary with `--adaptive` against ports on this machine.

use std::net::{Ipv4Addr, TcpListener};
use std::process::Command;

fn rustscan() -> Command {
    let mut command = Command::new(env!("CARGO_BIN_EXE_rustscan"));
    command.args(["--no-config", "--greppable", "--adaptive"]);
    command
}

/// Runs a scan and returns the lines it printed, sorted.
fn run(command: &mut Command) -> Vec<String> {
    let output = command.output().unwrap();
    let stderr = String::from_utf8_lossy(&output.stderr);
    assert!(output.status.success(), "{}", stderr);

    let stdout = String::from_utf8(output.stdout).unwrap();
    let mut lines: Vec<String> = stdout.lines().map(str::to_owned).collect();
    lines.sort();
    lines
}

fn listen() -> (TcpListener, u16) {
    let listener = TcpListener::bind((Ipv4Addr::UNSPECIFIED, 0)).unwrap();
    let port = listener.local_addr().unwrap().port();
    (listener, port)
}

#[test]
fn finds_open_ports_only() {
    let (_listener, open) = listen();
    let (listener, closed) = listen();
    drop(listener);

    let ports = format!("{open},{closed}");
    let found = run(rustscan().args(["-a", "127.0.0.1", "-p", &ports]));
    assert_eq!(found, [format!("127.0.0.1 -> [{open}]")]);
}

/// A port that never answers on any local address, like one behind a firewall:
/// Linux drops connections to a listener that has too many waiting already.
#[cfg(target_os = "linux")]
fn silent_port() -> ((TcpListener, std::net::TcpStream), u16) {
    use socket2::{Domain, Socket, Type};
    use std::net::{SocketAddr, TcpStream};

    let listener = Socket::new(Domain::IPV4, Type::STREAM, None).unwrap();
    let any = SocketAddr::from((Ipv4Addr::UNSPECIFIED, 0));
    listener.bind(&any.into()).unwrap();
    listener.listen(0).unwrap();
    let listener = TcpListener::from(listener);
    let port = listener.local_addr().unwrap().port();
    let waiting = TcpStream::connect((Ipv4Addr::LOCALHOST, port)).unwrap();
    ((listener, waiting), port)
}

#[cfg(target_os = "linux")]
#[test]
fn silent_ports_do_not_take_the_whole_timeout() {
    use std::time::{Duration, Instant};

    let (_listener, open) = listen();
    let (_silent, silent) = silent_port();
    let ports = format!("{open},{silent}");

    let started = Instant::now();
    let found = run(rustscan().args(["-a", "127.0.0.1", "-t", "20000", "-p", &ports]));
    assert_eq!(found, [format!("127.0.0.1 -> [{open}]")]);
    assert!(started.elapsed() < Duration::from_secs(10));
}

/// There is no file left for the last connections of the batch, because
/// RustScan has some other files open.
#[cfg(target_os = "linux")]
#[test]
fn goes_on_with_too_many_open_files() {
    let (_listener, open) = listen();
    let (_silent, silent) = silent_port();
    let ports = format!("{silent},{open}");

    let mut command = Command::new("sh");
    command
        .args(["-c", "ulimit -n 64 && exec \"$0\" \"$@\""])
        .arg(rustscan().get_program())
        .args(rustscan().get_args())
        .args(["-a", "127.0.0.0/26", "-b", "64", "-t", "300", "-p", &ports]);
    let found = run(&mut command);
    assert_eq!(found.len(), 64, "{:?}", found);
    assert!(found
        .iter()
        .all(|line| line.ends_with(&format!(" -> [{open}]"))));
}
