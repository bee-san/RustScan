//! Runs the `rustscan` binary with custom scripts and NSE scripts against ports
//! on this machine.
//!
//! The folder the scripts are in has a space and an `&` in its name, so every
//! test also checks that paths are quoted.

use serde_json::Value;
use std::convert::TryInto;
use std::fs;
use std::io::{BufRead, BufReader, Read, Write};
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr, SocketAddr, TcpListener, ToSocketAddrs};
use std::panic::{catch_unwind, AssertUnwindSafe};
use std::path::PathBuf;
use std::process::{Command, Output, Stdio};
use std::thread;
use std::time::{Duration, Instant};

/// A script config and folder, removed when the test is over.
struct Scripts {
    root: PathBuf,
}

impl Scripts {
    fn new(test: &str) -> Self {
        let name = format!("rustscan {test} & co {}", std::process::id());
        let root = std::env::temp_dir().join(name);
        fs::create_dir_all(root.join("scripts")).unwrap();

        let scripts = Self { root };
        let config = format!(
            "tags = [\"test\"]\ndirectory = '{}'\n",
            scripts.folder().display()
        );
        fs::write(scripts.config(), config).unwrap();
        scripts
    }

    fn config(&self) -> PathBuf {
        self.root.join("config.toml")
    }

    fn folder(&self) -> PathBuf {
        self.root.join("scripts")
    }

    /// Adds a file to the folder as it is.
    fn add_file(self, name: &str, content: &str) -> Self {
        fs::write(self.folder().join(name), content).unwrap();
        self
    }

    /// Adds a script for the shell of this system. `header` holds settings to
    /// add, and `arguments` is what the script is called with.
    #[cfg(not(windows))]
    fn add(self, name: &str, header: &str, arguments: &str, body: &str) -> Self {
        let content = format!(
            "#!/bin/sh\n#tags = [\"test\"]\n#{header}\n#call_format = \"sh {{{{script}}}} {arguments}\"\n\n{body}\n"
        );
        self.add_file(&format!("{name}.sh"), &content)
    }

    #[cfg(windows)]
    fn add(self, name: &str, header: &str, arguments: &str, body: &str) -> Self {
        let content = format!(
            "@echo off\r\n:: tags = [\"test\"]\r\n:: {header}\r\n:: call_format = \"{{{{script}}}} {arguments}\"\r\n\r\n{body}\r\n"
        );
        self.add_file(&format!("{name}.bat"), &content)
    }

    fn command(&self, arguments: &[&str]) -> Command {
        let mut command = Command::new(env!("CARGO_BIN_EXE_rustscan"));
        command
            .args(["--no-config", "--no-banner", "--accessible", "-b", "10"])
            .arg("--scripts-config")
            .arg(self.config())
            .stdin(Stdio::null());
        if !arguments.contains(&"--scripts") {
            command.args(["--scripts", "custom"]);
        }
        command.args(arguments);
        command
    }

    /// Runs RustScan and returns what it printed.
    fn run(&self, arguments: &[&str]) -> String {
        let output = self.command(arguments).output().unwrap();
        let stdout = String::from_utf8(output.stdout).unwrap();
        let stderr = String::from_utf8_lossy(&output.stderr);
        assert!(output.status.success(), "{}{}", stdout, stderr);
        stdout
    }

    /// Runs RustScan with JSON output and returns the hosts.
    fn run_json(&self, arguments: &[&str]) -> Vec<Value> {
        let output = self.run(&[&["--scripts-output", "json"], arguments].concat());
        output
            .lines()
            .map(|line| serde_json::from_str(line).unwrap())
            .collect()
    }
}

impl Drop for Scripts {
    fn drop(&mut self) {
        let _ = fs::remove_dir_all(&self.root);
    }
}

/// Opens a port on 127.0.0.1.
fn listen() -> (TcpListener, String) {
    let listener = TcpListener::bind((Ipv4Addr::LOCALHOST, 0)).unwrap();
    let port = listener.local_addr().unwrap().port().to_string();
    (listener, port)
}

/// What the only script that ran on the only host printed.
fn only_stdout(hosts: &[Value]) -> &str {
    assert_eq!(hosts.len(), 1, "{:?}", hosts);
    assert_eq!(
        hosts[0]["scripts"].as_array().unwrap().len(),
        1,
        "{:?}",
        hosts
    );
    let script = &hosts[0]["scripts"][0];
    assert_eq!(script["error"], Value::Null, "{:?}", hosts);
    script["stdout"].as_str().unwrap().trim_end()
}

const PRINT_ARGUMENTS: &str = if cfg!(windows) {
    "echo ran with %*"
} else {
    "echo \"ran with $*\""
};
const FAIL: &str = if cfg!(windows) {
    "echo half done\r\necho it broke 1>&2\r\nexit /b 3"
} else {
    "echo half done\necho 'it broke' >&2\nexit 3"
};
/// Prints something, and then hangs in another program than the shell.
const HANG: &str = if cfg!(windows) {
    "echo started\r\nping -n 60 127.0.0.1 >nul"
} else {
    "echo started\nsleep 60\necho done"
};

#[test]
fn json_has_the_result_of_a_script_on_an_open_port() {
    let (_listener, port) = listen();
    let scripts = Scripts::new("json").add(
        "a",
        &format!("port = \"{port}\""),
        "{{ip}} {{port}} {{open_port_count}} {{hostname}}",
        PRINT_ARGUMENTS,
    );

    let hosts = scripts.run_json(&["-a", "127.0.0.1", "-p", &port]);

    let port_number: u16 = port.parse().unwrap();
    assert_eq!(
        only_stdout(&hosts),
        format!("ran with 127.0.0.1 {port} 1 127.0.0.1")
    );
    assert_eq!(hosts[0]["ip"], "127.0.0.1");
    assert_eq!(hosts[0]["hostname"], Value::Null);
    assert_eq!(hosts[0]["open_ports"], serde_json::json!([port_number]));
    let script = &hosts[0]["scripts"][0];
    assert_eq!(script["ports"], serde_json::json!([port_number]));
    assert_eq!(script["exit_code"], 0);
    assert_eq!(script["timed_out"], false);
}

#[test]
fn text_output_shows_what_scripts_print_and_why_they_fail() {
    let (_listener, port) = listen();
    let scripts = Scripts::new("text")
        .add("a", "", "{{ip}} {{port}}", PRINT_ARGUMENTS)
        .add("b", "", "", FAIL);

    let output = scripts.run(&["-a", "127.0.0.1", "-p", &port]);

    assert!(
        output.contains(&format!("Open 127.0.0.1:{port}")),
        "{}",
        output
    );
    assert!(
        output.contains(&format!("ran with 127.0.0.1 {port}")),
        "{}",
        output
    );
    assert!(output.contains("half done"), "{}", output);
    let error = " on 127.0.0.1: Exit code = 3: it broke";
    assert!(output.contains(error), "{}", output);
}

#[test]
fn arguments_after_two_dashes_go_to_the_script() {
    let (_listener, port) = listen();
    let scripts = Scripts::new("extra").add("a", "", "{{ip}}", PRINT_ARGUMENTS);

    let hosts = scripts.run_json(&["-a", "127.0.0.1", "-p", &port, "--", "-x", "log-{{ip}}"]);

    assert_eq!(only_stdout(&hosts), "ran with 127.0.0.1 -x log-127.0.0.1");
}

#[test]
fn scripts_only_run_if_their_port_is_open() {
    let (_listener, port) = listen();
    let scripts = Scripts::new("trigger").add("a", "port = 1", "{{ip}}", PRINT_ARGUMENTS);

    let hosts = scripts.run_json(&["-a", "127.0.0.1", "-p", &port]);

    assert_eq!(hosts[0]["scripts"], serde_json::json!([]));
}

/// A host stopped at the open-port limit gets no scripts: its ports are
/// probably made up by a firewall.
#[test]
fn no_script_runs_on_a_host_stopped_at_the_open_port_limit() {
    // 127.0.0.1 answers on three ports, a second loopback address on the
    // first of them.
    let Some(other) = second_host() else {
        return;
    };
    let local: Vec<TcpListener> = (0..3)
        .map(|_| TcpListener::bind((Ipv4Addr::LOCALHOST, 0)).unwrap())
        .collect();
    let ports: Vec<u16> = local
        .iter()
        .map(|listener| listener.local_addr().unwrap().port())
        .collect();
    let other_ip: IpAddr = other.parse().unwrap();
    let _other = TcpListener::bind(SocketAddr::new(other_ip, ports[0])).unwrap();
    let port_list: Vec<String> = ports.iter().map(u16::to_string).collect();
    let addresses = format!("127.0.0.1,{other}");
    let scripts = Scripts::new("limit").add("a", "", "{{ip}} {{open_port_count}}", PRINT_ARGUMENTS);

    let hosts = scripts.run_json(&[
        "-a",
        addresses.as_str(),
        "-p",
        &port_list.join(","),
        "--max-open-ports-per-host",
        "2",
    ]);

    let host = |ip: &str| {
        hosts
            .iter()
            .find(|host| host["ip"] == ip)
            .unwrap_or_else(|| panic!("no host {} in {:?}", ip, hosts))
    };
    // 127.0.0.1 reached the limit: it is marked as stopped, and no script ran
    // on it.
    let stopped = host("127.0.0.1");
    assert_eq!(stopped["stopped"], true);
    assert_eq!(stopped["open_ports"].as_array().unwrap().len(), 2);
    assert_eq!(stopped["scripts"], serde_json::json!([]));
    // The other host has one open port, below the limit: its script ran.
    let normal = host(&other);
    assert_eq!(normal.get("stopped"), None);
    assert_eq!(normal["open_ports"], serde_json::json!([ports[0]]));
    assert_eq!(
        only_stdout(std::slice::from_ref(normal)),
        format!("ran with {} 1", other)
    );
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

#[test]
fn each_port_runs_the_script_once_per_port() {
    let (_listener, first) = listen();
    let (_other_listener, second) = listen();
    let scripts = Scripts::new("each").add("a", "", "{{each_port}} {{ports}}", PRINT_ARGUMENTS);

    let hosts = scripts.run_json(&["-a", "127.0.0.1", "-p", &format!("{first},{second}")]);

    let mut ports: [u16; 2] = [first.parse().unwrap(), second.parse().unwrap()];
    ports.sort_unstable();
    let [first, second] = ports;
    for (i, port) in ports.iter().enumerate() {
        let script = &hosts[0]["scripts"][i];
        assert_eq!(script["ports"], serde_json::json!([port]));
        assert_eq!(
            script["stdout"].as_str().unwrap().trim_end(),
            format!("ran with {port} {first},{second}")
        );
    }
}

/// The scan ends before the last port of the host.
#[test]
fn scripts_run_if_the_scan_stops_early() {
    let (_listener, first) = listen();
    let (_other_listener, second) = listen();
    let scripts = Scripts::new("stop").add("a", "", "{{open_port_count}}", PRINT_ARGUMENTS);

    let ports = format!("{first},{second}");
    let hosts = scripts.run_json(&["-a", "127.0.0.1", "-p", &ports, "--stop-after", "1"]);

    assert_eq!(only_stdout(&hosts), "ran with 1");
}

#[test]
fn hostname_is_the_name_the_user_gave() {
    // This can be the IPv4 or the IPv6 address.
    let address = ("localhost", 0).to_socket_addrs().unwrap().next().unwrap();
    let listener = TcpListener::bind(address).unwrap();
    let port = listener.local_addr().unwrap().port().to_string();
    let scripts = Scripts::new("hostname").add("a", "", "{{hostname}}", PRINT_ARGUMENTS);

    let hosts = scripts.run_json(&["-a", "localhost", "-p", &port]);

    assert_eq!(only_stdout(&hosts), "ran with localhost");
    assert_eq!(hosts[0]["hostname"], "localhost");
}

#[test]
fn a_script_that_takes_too_long_is_stopped() {
    let (_listener, port) = listen();
    let scripts = Scripts::new("timeout")
        .add("a", "timeout = 2", "", HANG)
        .add("b", "", "", HANG);
    let start = Instant::now();

    let hosts = scripts.run_json(&["-a", "127.0.0.1", "-p", &port, "--scripts-timeout", "1"]);

    assert!(start.elapsed() < Duration::from_secs(30));
    for (i, seconds) in [2, 1].iter().enumerate() {
        let script = &hosts[0]["scripts"][i];
        assert_eq!(script["timed_out"], true);
        assert_eq!(script["exit_code"], Value::Null);
        assert_eq!(script["stdout"].as_str().unwrap().trim_end(), "started");
        assert_eq!(script["error"], format!("Stopped after {seconds} seconds"));
    }
}

/// #670: scripts used to wait for the scan of every host.
#[test]
fn scripts_run_while_other_hosts_are_still_being_scanned() {
    let (_listener, port) = listen();
    let scripts = Scripts::new("early").add("a", "", "{{ip}}", PRINT_ARGUMENTS);

    // The interval puts 5 seconds between the scans of the two hosts.
    let mut rustscan = scripts
        .command(&["-a", "127.0.0.1,192.0.2.1", "-p", &port, "-t", "100"])
        .args(["--host-group", "1", "--interval", "5000"])
        .args(["--scripts-output", "json"])
        .stdout(Stdio::piped())
        .spawn()
        .unwrap();
    let mut output = BufReader::new(rustscan.stdout.take().unwrap());
    let mut line = String::new();
    output.read_line(&mut line).unwrap();
    let first_result = Instant::now();
    let mut rest = String::new();
    output.read_to_string(&mut rest).unwrap();

    assert!(rustscan.wait().unwrap().success());
    assert!(line.contains("ran with 127.0.0.1"), "{}", line);
    assert_eq!(rest, "");
    assert!(first_result.elapsed() > Duration::from_secs(1));
}

/// Only Linux has all of 127.0.0.0/8 without setting it up.
#[test]
#[cfg(target_os = "linux")]
fn no_more_scripts_run_at_once_than_allowed() {
    let listener = TcpListener::bind((Ipv4Addr::UNSPECIFIED, 0)).unwrap();
    let port = listener.local_addr().unwrap().port().to_string();
    let scripts = Scripts::new("parallel").add(
        "a",
        "",
        "{{ip}}",
        "cd \"$(dirname \"$0\")/..\"\n\
         touch \"running $1\"\n\
         sleep 0.5\n\
         ls | grep -c running\n\
         sleep 0.2\n\
         rm \"running $1\"",
    );

    let addresses = "127.0.0.1,127.0.0.2,127.0.0.3,127.0.0.4,127.0.0.5,127.0.0.6";
    for limit in [1, 3] {
        let parallel = format!("--scripts-parallel={limit}");
        let hosts = scripts.run_json(&["-a", addresses, "-p", &port, &parallel]);

        assert_eq!(hosts.len(), 6);
        let most = hosts
            .iter()
            .map(|host| host["scripts"][0]["stdout"].as_str().unwrap().trim_end())
            .map(|running| running.parse::<u16>().unwrap())
            .max();
        assert_eq!(most, Some(limit));
    }
}

#[test]
fn list_explains_the_selection_without_scanning() {
    let scripts = Scripts::new("list")
        .add("a", "services = \"https\"", "{{ip}}", PRINT_ARGUMENTS)
        .add_file(
            "b.sh",
            "#!/bin/sh\n#tags = [\"other\"]\n#call_format = \"b\"\n",
        )
        .add_file(
            "c.sh",
            "#!/bin/sh\n#tags = [\"test\"]\n#call_fromat = \"c\"\n",
        )
        .add_file(
            "d.sh",
            "#tags = [\"test\"]\n#call_format = \"not-a-program\"\n",
        )
        .add_file("notes.txt", "Some notes.\n");

    let output = scripts.run(&["--scripts", "list"]);

    for expected in [
        "when: open: https (port 443,8443)",
        "b.sh: it does not have the tag test",
        "c.sh: its header is invalid: ",
        "notes.txt: it has no script header",
        "problem: The script `d.sh` runs `not-a-program`, which is not installed",
    ] {
        assert!(output.contains(expected), "{}\n{}", expected, output);
    }
}

/// Windows does not take the home folder from the environment.
#[test]
#[cfg(unix)]
fn scripts_are_found_in_the_home_folder() {
    let home = Scripts::new("home").add("a", "", "{{ip}}", PRINT_ARGUMENTS);
    let list = |config: &str| {
        fs::write(home.root.join(".rustscan_scripts.toml"), config).unwrap();
        let output = Command::new(env!("CARGO_BIN_EXE_rustscan"))
            .args(["--no-config", "--scripts", "list"])
            .env("HOME", &home.root)
            .output()
            .unwrap();
        String::from_utf8_lossy(&[output.stdout, output.stderr].concat()).into_owned()
    };
    let is_found = |output: &str| output.contains("a.sh\n    when: any port is open");
    let config = "tags = [\"test\"]\n";

    let output = list(config);
    assert!(output.contains("Can't find scripts folder"), "{}", output);

    let output = list(&format!("{config}directory = \"~/scripts\"\n"));
    assert!(is_found(&output), "{}", output);

    // Where older versions looked.
    fs::copy(home.folder().join("a.sh"), home.root.join("a.sh")).unwrap();
    let output = list(config);
    assert!(is_found(&output), "{}", output);
    assert!(!output.contains("config.toml"), "{}", output);

    fs::rename(home.folder(), home.root.join(".rustscan_scripts")).unwrap();
    let output = list(config);
    assert!(is_found(&output), "{}", output);
    let folder = format!("Folder: {}/.rustscan_scripts\n", home.root.display());
    assert!(output.contains(&folder), "{}", output);
}

#[test]
fn a_broken_script_is_reported_and_the_others_run() {
    let (_listener, port) = listen();
    let scripts = Scripts::new("broken")
        .add("a", "", "{{ip}}", PRINT_ARGUMENTS)
        .add_file(
            "b.sh",
            "#!/bin/sh\n#tags = \"test\"\n#call_format = \"b\"\n",
        );

    let output = scripts.run(&["-a", "127.0.0.1", "-p", &port]);

    assert!(output.contains("ran with 127.0.0.1"), "{}", output);
    assert!(output.contains("Skipping the script"), "{}", output);
    assert!(output.contains("b.sh: line 2: "), "{}", output);
}

#[test]
fn json_lists_hosts_without_running_scripts() {
    let (_listener, port) = listen();
    let scripts = Scripts::new("none").add("a", "", "{{ip}}", PRINT_ARGUMENTS);

    let hosts = scripts.run_json(&["-a", "127.0.0.1", "-p", &port, "--scripts", "none"]);

    assert_eq!(hosts.len(), 1);
    assert_eq!(hosts[0]["scripts"], serde_json::json!([]));
}

/// Greppable mode never runs scripts, so it has to work without Nmap, which the
/// default script needs.
#[test]
fn greppable_mode_works_without_nmap() {
    let (_listener, port) = listen();
    let output = Command::new(env!("CARGO_BIN_EXE_rustscan"))
        .args(["--no-config", "--greppable", "-b", "10"])
        .args(["-a", "127.0.0.1", "-p", &port])
        .env("PATH", "")
        .output()
        .unwrap();

    assert!(output.status.success(), "{:?}", output);
    assert_eq!(
        String::from_utf8_lossy(&output.stdout).trim_end(),
        format!("127.0.0.1 -> [{port}]")
    );
}

/// The open ports are what a scan is for, so the default Nmap call must not
/// cost the user those.
#[test]
fn the_default_scan_lists_the_open_ports_without_nmap() {
    let (_listener, port) = listen();
    let run = |arguments: &[&str]| {
        let output = Command::new(env!("CARGO_BIN_EXE_rustscan"))
            .args(["--no-config", "--accessible", "-b", "10"])
            .args(["-a", "127.0.0.1", "-p", &port])
            .args(arguments)
            .env("PATH", "")
            .output()
            .unwrap();
        let stdout = String::from_utf8_lossy(&output.stdout).into_owned();
        let stderr = String::from_utf8_lossy(&output.stderr).into_owned();
        assert_eq!(output.status.code(), Some(0), "{}{}", stdout, stderr);
        (stdout, stderr)
    };
    let warning = "Nmap is not installed or not in PATH";

    for arguments in [&[][..], &["--scripts", "default", "--", "-sC"]] {
        let (stdout, _) = run(arguments);
        assert!(stdout.contains(warning), "{}", stdout);
        assert!(stdout.contains("Install"), "{}", stdout);
        let ports = format!("127.0.0.1 -> [{port}]");
        assert!(stdout.contains(&ports), "{}", stdout);
    }

    let (stdout, stderr) = run(&["--scripts-output", "json"]);
    assert!(stderr.contains(warning), "{}", stderr);
    let host: Value = serde_json::from_str(&stdout).unwrap();
    let port: u16 = port.parse().unwrap();
    assert_eq!(host["open_ports"], serde_json::json!([port]));
    assert_eq!(host["scripts"], serde_json::json!([]));
}

#[test]
fn warnings_stay_out_of_json_output() {
    // Nothing answers here, so RustScan stops after it has read its options.
    let (listener, proxy) = listen();
    drop(listener);
    let output = Command::new(env!("CARGO_BIN_EXE_rustscan"))
        .args(["--no-config", "-a", "127.0.0.1", "-p", "1"])
        .args(["--proxy", &format!("socks5://127.0.0.1:{proxy}")])
        .args(["--scripts-output", "json"])
        .output()
        .unwrap();

    let stderr = String::from_utf8_lossy(&output.stderr);
    assert!(stderr.contains("warning: Skipping scripts"), "{}", stderr);
    assert_eq!(String::from_utf8_lossy(&output.stdout), "");
}

fn can_run(program: &str) -> bool {
    let output = Command::new(program).arg("--version").output();
    output.is_ok_and(|output| output.status.success())
}

/// Whether the program is there. It has to be in CI.
fn is_installed(programs: &[&str]) -> bool {
    let is_installed = programs.iter().any(|program| can_run(program));
    assert!(
        is_installed || std::env::var_os("GITHUB_ACTIONS").is_none(),
        "{:?} is not installed",
        programs
    );
    is_installed
}

/// #513: the example from the wiki, which starts with an empty line and has
/// no `python3` to run it on most Windows machines.
#[test]
fn the_python_example_from_the_wiki_runs() {
    if !is_installed(&["python3", "python", "py"]) {
        return;
    }
    let (_listener, port) = listen();
    let example = "
#!/usr/bin/python3
#tags = [\"core_approved\", \"example\", \"test\",]
#developer = [ \"example\", \"https://example.org\" ]
#trigger_port = \"80\"
#call_format = \"python3 {{script}} {{ip}} {{port}}\"

# Scriptfile parser stops at the first blank line with parsing.
import sys

print('Python script ran with arguments', str(sys.argv))
";
    let scripts = Scripts::new("wiki").add_file("example.py", &example.replace("80", &port));

    let hosts = scripts.run_json(&["-a", "127.0.0.1", "-p", &port]);

    let stdout = only_stdout(&hosts);
    assert!(
        stdout.starts_with("Python script ran with arguments ['"),
        "{}",
        stdout
    );
    assert!(
        stdout.ends_with(&format!("example.py', '127.0.0.1', '{port}']")),
        "{}",
        stdout
    );
}

/// Answers each connection with `answer`, after reading what it was sent
/// unless the server speaks first.
fn serve(listener: TcpListener, speaks_first: bool, answer: &'static str) {
    thread::spawn(move || {
        loop {
            // On macOS, a connection that is closed before it is accepted, like
            // those of the scan, has no address, and `accept` panics.
            let accepted = catch_unwind(AssertUnwindSafe(|| listener.accept()));
            let Ok(Ok((mut connection, _))) = accepted else {
                continue;
            };
            if !speaks_first {
                // The scan itself connects and sends nothing.
                if !matches!(connection.read(&mut [0; 1024]), Ok(1..)) {
                    continue;
                }
            }
            let _ = connection.write_all(answer.as_bytes());
        }
    });
}

/// Runs one of the scripts in `examples/scripts` on a port that is not the one
/// it is for.
fn run_example(name: &str, listener: TcpListener, port: &str) -> String {
    let example = fs::read_to_string(format!("examples/scripts/{name}")).unwrap();
    let services = example
        .lines()
        .find(|line| line.starts_with("#services = "))
        .unwrap();
    let example = example
        .replace(services, &format!("#port = {port}"))
        .replace("\"example\"]", "\"test\"]");
    let scripts = Scripts::new(name).add_file(name, &example);

    let hosts = scripts.run_json(&["-a", "127.0.0.1", "-p", port]);

    drop(listener);
    only_stdout(&hosts).to_owned()
}

#[test]
fn python_example_prints_the_title_of_a_page() {
    if !is_installed(&["python3", "python", "py"]) {
        return;
    }
    let (listener, port) = listen();
    let page = "HTTP/1.0 404 Not Found\r\n\r\n<html><title>\nR&amp;D</title></html>";
    serve(listener.try_clone().unwrap(), false, page);

    let output = run_example("http_title.py", listener, &port);

    assert_eq!(output, format!("127.0.0.1 port {port}: 404 'R&D'"));
}

#[test]
#[cfg(unix)]
fn shell_example_prints_a_banner() {
    if !is_installed(&["bash"]) {
        return;
    }
    let (listener, port) = listen();
    serve(listener.try_clone().unwrap(), true, "SSH-2.0-Test\r\n");

    let output = run_example("banner.sh", listener, &port);

    assert_eq!(output, format!("127.0.0.1 port {port}: SSH-2.0-Test"));
}

#[test]
fn perl_example_finds_an_open_redis() {
    if !is_installed(&["perl"]) {
        return;
    }
    let (listener, port) = listen();
    serve(listener.try_clone().unwrap(), false, "+PONG\r\n");

    let output = run_example("redis_open.pl", listener, &port);

    assert_eq!(output, format!("127.0.0.1 port {port}: open to everyone"));
}

/// An NSE script that returns what it was run on.
const NSE_SCRIPT: &str = r#"
local nmap = require "nmap"
description = [[Returns what it was run on.]]
categories = {"safe"}
portrule = function() return true end
action = function(host, port)
  return {
    name = host.targetname or "",
    port = port.number,
    word = nmap.registry.args["my-check.word"] or "",
  }
end
"#;

impl Scripts {
    /// Adds an NSE script for each of `categories`, named after them.
    fn add_nse(self, categories: &[&str]) -> Self {
        categories.iter().fold(self, |scripts, category| {
            let script = NSE_SCRIPT.replace("safe", category);
            scripts.add_file(&format!("my-{category}.nse"), &script)
        })
    }

    /// Runs RustScan with only NSE scripts, from the folder of this test and
    /// from Nmap.
    fn run_nse(&self, arguments: &[&str]) -> Output {
        self.command(&["--scripts", "none", "--nse-path"])
            .arg(self.folder())
            .args(arguments)
            .output()
            .unwrap()
    }
}

/// Nmap is only installed on the Linux runners in CI.
fn has_nmap() -> bool {
    if cfg!(target_os = "linux") {
        is_installed(&["nmap"])
    } else {
        can_run("nmap")
    }
}

#[test]
fn nse_results_are_in_the_json_output() {
    if !has_nmap() {
        return;
    }
    let (_listener, first) = listen();
    let (_other_listener, second) = listen();
    let mut ports: [u16; 2] = [first.parse().unwrap(), second.parse().unwrap()];
    ports.sort_unstable();
    let scripts = Scripts::new("nse").add_nse(&["safe", "intrusive"]);

    let output = scripts.run_nse(&[
        "--nse",
        "my-*",
        "--nse-args",
        "my-check.word=\"it's {{two}} & words\"",
        "--scripts-output",
        "json",
        "-a",
        "127.0.0.1",
        "-p",
        &format!("{first},{second}"),
    ]);

    let stderr = String::from_utf8_lossy(&output.stderr);
    assert!(output.status.success(), "{}", stderr);
    let warning = "warning: 1 of the 2 NSE scripts to run are in these categories: intrusive";
    assert!(stderr.contains(warning), "{}", stderr);

    let host: Value = serde_json::from_slice(&output.stdout).unwrap();
    let result = &host["scripts"][0];
    assert_eq!(result["script"], "nmap");
    assert_eq!(result["error"], Value::Null, "{}", result);
    let mut expected = Vec::new();
    for port in ports {
        for id in ["my-intrusive", "my-safe"] {
            expected.push((id, port));
        }
    }
    let found: Vec<(&str, u16)> = result["nse"]
        .as_array()
        .unwrap()
        .iter()
        .map(|script| {
            let port = script["port"].as_u64().unwrap();
            assert_eq!(
                script["elements"],
                serde_json::json!({
                    "name": "", "port": port.to_string(), "word": "it's {{two}} & words"
                })
            );
            (script["id"].as_str().unwrap(), port.try_into().unwrap())
        })
        .collect();
    assert_eq!(found, expected);
}

#[test]
fn nse_results_are_in_the_text_output() {
    if !has_nmap() {
        return;
    }
    let address = ("localhost", 0).to_socket_addrs().unwrap().next().unwrap();
    let listener = TcpListener::bind(address).unwrap();
    let port = listener.local_addr().unwrap().port().to_string();
    let scripts = Scripts::new("nse text").add_nse(&["safe"]);

    // `http-title` comes with Nmap, and would skip a port like this one
    // without the plus sign.
    let page = "HTTP/1.0 200 OK\r\n\r\n<title>Welcome</title>";
    serve(listener, false, page);
    let output = scripts.run_nse(&[
        "--nse",
        "my-safe,+http-title",
        "-a",
        "localhost",
        "-p",
        &port,
    ]);

    let stdout = String::from_utf8_lossy(&output.stdout);
    assert!(output.status.success(), "{}", stdout);
    for expected in [
        &format!("{port}/tcp open"),
        "my-safe:",
        "name: localhost",
        "http-title: Welcome",
    ] {
        assert!(stdout.contains(expected), "{}\n{}", expected, stdout);
    }
    assert!(!stdout.contains("permission to attack"), "{}", stdout);
}

#[test]
fn nse_scripts_that_do_not_exist_are_reported_before_the_scan() {
    if !has_nmap() {
        return;
    }
    let scripts = Scripts::new("nse error").add_nse(&["safe"]);

    let output = scripts.run_nse(&["--nse", "my-safe,no-such-script", "-a", "127.0.0.1"]);

    let stdout = String::from_utf8_lossy(&output.stdout);
    assert_eq!(output.status.code(), Some(1), "{}", stdout);
    let error = "Nmap does not accept `--nse no-such-script`: 'no-such-script' did not match";
    assert!(stdout.contains(error), "{}", stdout);
}

#[test]
fn the_time_limit_is_for_each_script_of_nmap() {
    let (_listener, port) = listen();
    let scripts = add_fake_nmap(Scripts::new("fake limit"));

    for nse in [&[][..], &["--nse", "safe"]] {
        // The user's own limit has to be last to replace this one.
        let limit = ["--scripts-timeout", "7", "--", "--script-timeout", "9s"];
        let (_, arguments) = scripts.run_fake_nmap(&port, &[nse, &limit].concat());
        let expected = " 127.0.0.1 --script-timeout 7s --script-timeout 9s";
        assert!(arguments.ends_with(expected), "{}", arguments);
    }
}

#[test]
fn a_slow_nse_script_is_stopped_and_the_others_still_report() {
    if !has_nmap() {
        return;
    }
    let (_listener, port) = listen();
    let slow = NSE_SCRIPT.replace("  return {", "  require(\"stdnse\").sleep(60)\n  return {");
    let scripts = Scripts::new("nse limit")
        .add_nse(&["safe"])
        .add_file("my-slow.nse", &slow);
    let start = Instant::now();

    let output = scripts.run_nse(&[
        "--nse",
        "my-*",
        "--scripts-timeout",
        "1",
        "--scripts-output",
        "json",
        "-a",
        "127.0.0.1",
        "-p",
        &port,
    ]);

    assert!(start.elapsed() < Duration::from_secs(30));
    let result = only_result(&output);
    assert_eq!(result["timed_out"], false);
    let results = result["nse"].as_array().unwrap();
    let names: Vec<&Value> = results.iter().map(|script| &script["id"]).collect();
    assert_eq!(names, ["my-safe"]);
}

#[test]
fn nse_list_shows_the_selected_scripts() {
    if !has_nmap() {
        return;
    }
    let scripts = Scripts::new("nse list").add_nse(&["safe", "dos"]);

    let output = scripts.run_nse(&["--nse-list", "--nse", "safe and (my-* or http-title)"]);
    let list = String::from_utf8_lossy(&output.stdout);
    assert!(list.contains("selects 2 scripts:\n"), "{}", list);
    assert!(list.contains("\n  http-title  default, "), "{}", list);
    assert!(list.contains("\n  my-safe     safe  ("), "{}", list);

    let output = scripts.run_nse(&["--nse-list"]);
    let list = String::from_utf8_lossy(&output.stdout);
    assert!(list.contains("\n  my-dos "), "{}", list);
    assert!(list.contains("\n  ssl-cert "), "{}", list);
}

/// A program that takes the place of Nmap: it saves its arguments, and writes
/// the files from `fixtures/nse` to where `-oX` or `-oA` say.
fn add_fake_nmap(scripts: Scripts) -> Scripts {
    let (name, program) = if cfg!(windows) {
        (
            "nmap.bat",
            "@echo off\r\n\
             if \"%~1\"==\"--script-help\" goto help\r\n\
             >\"%~dp0arguments\" echo %*\r\n\
             set \"xml=\"\r\n\
             :next\r\n\
             if \"%~1\"==\"\" goto write\r\n\
             if \"%~1\"==\"-oX\" set \"xml=%~2\"\r\n\
             if \"%~1\"==\"-oA\" set \"xml=%~2.xml\"\r\n\
             shift /1\r\n\
             goto next\r\n\
             :write\r\n\
             if \"%xml%\"==\"-\" goto print\r\n\
             if not \"%xml%\"==\"\" copy /y \"%~dp0scan.xml\" \"%xml%\" >nul\r\n\
             echo Nmap done\r\n\
             exit /b\r\n\
             :print\r\n\
             type \"%~dp0scan.xml\"\r\n\
             exit /b\r\n\
             :help\r\n\
             type \"%~dp0script-help.xml\"\r\n",
        )
    } else {
        (
            "nmap",
            "#!/bin/sh\n\
             folder=$(dirname \"$0\")\n\
             if [ \"$1\" = --script-help ]; then exec cat \"$folder/script-help.xml\"; fi\n\
             echo \"$*\" >\"$folder/arguments\"\n\
             xml=\n\
             while [ $# -gt 0 ]; do\n\
             case $1 in -oX) xml=$2 ;; -oA) xml=$2.xml ;; esac\n\
             shift\n\
             done\n\
             if [ \"$xml\" = - ]; then exec cat \"$folder/scan.xml\"; fi\n\
             if [ -n \"$xml\" ]; then cp \"$folder/scan.xml\" \"$xml\"; fi\n\
             echo Nmap done\n",
        )
    };
    let scripts = scripts
        .add_file(name, program)
        .add_file("scan.xml", include_str!("../fixtures/nse/scan.xml"))
        .add_file(
            "script-help.xml",
            include_str!("../fixtures/nse/script-help.xml"),
        );
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        let program = scripts.folder().join(name);
        fs::set_permissions(program, fs::Permissions::from_mode(0o755)).unwrap();
    }
    scripts
}

impl Scripts {
    /// Runs RustScan on `port` with the program from [`add_fake_nmap`]. Returns
    /// what that did and which arguments it got.
    fn run_fake_nmap(&self, port: &str, arguments: &[&str]) -> (Output, String) {
        let path = std::env::var_os("PATH").unwrap();
        let folders = std::iter::once(self.folder()).chain(std::env::split_paths(&path));
        let output = self
            .command(&["-a", "127.0.0.1", "-p", port, "--scripts", "default"])
            .args(arguments)
            .env("PATH", std::env::join_paths(folders).unwrap())
            .output()
            .unwrap();
        let stderr = String::from_utf8_lossy(&output.stderr);
        assert!(output.status.success(), "{}", stderr);

        let arguments = fs::read_to_string(self.folder().join("arguments")).unwrap();
        (output, arguments.replace('"', "").trim_end().to_owned())
    }
}

/// The result of the only script in RustScan's JSON output.
fn only_result(output: &Output) -> Value {
    let mut host: Value = serde_json::from_slice(&output.stdout).unwrap();
    assert_eq!(host["scripts"].as_array().unwrap().len(), 1, "{}", host);
    let result = host["scripts"][0].take();
    assert_eq!(result["error"], Value::Null, "{}", result);
    result
}

/// Unlike the tests above, those with the fake Nmap run on every system.
#[test]
fn nmap_is_found_in_path_and_gets_the_nse_options() {
    let (_listener, port) = listen();
    let scripts = add_fake_nmap(Scripts::new("fake"));

    let nse = ["--nse", "(safe or vuln) and http-*", "--nse-args", "a=b"];
    let json = ["--scripts-output", "json", "--", "-sV"];
    let (output, arguments) = scripts.run_fake_nmap(&port, &[&nse[..], &json].concat());

    assert_eq!(only_result(&output)["nse"][3]["id"], "test-text");
    assert_eq!(
        arguments,
        format!(
            "-Pn -p {port} -4 --script (safe or vuln) and http-* --script-args a=b \
             127.0.0.1 -oX - -sV"
        )
    );
}

#[test]
fn the_default_nmap_call_has_nse_results_in_the_json_output_too() {
    let (_listener, port) = listen();
    let scripts = add_fake_nmap(Scripts::new("fake default"));

    let (output, arguments) =
        scripts.run_fake_nmap(&port, &["--scripts-output", "json", "--", "-sC"]);
    assert_eq!(only_result(&output)["nse"][3]["id"], "test-text");
    let call = format!("-vvv -p {port} -4 127.0.0.1");
    assert_eq!(arguments, format!("{call} -oX - -sC"));

    // Text output is what Nmap prints.
    let (output, arguments) = scripts.run_fake_nmap(&port, &["--", "-sC"]);
    let stdout = String::from_utf8_lossy(&output.stdout);
    assert!(stdout.contains("Nmap done"), "{}", stdout);
    assert_eq!(arguments, format!("{call} -sC"));
}

#[test]
fn json_output_leaves_the_xml_file_of_the_user_alone() {
    let (_listener, port) = listen();
    let scripts = add_fake_nmap(Scripts::new("fake file"));
    let report = |name: &str| format!("\"{}\"", scripts.root.join(name).display());

    for (nse, option, name) in [
        (&[][..], "-oX", "default {{ip}}.xml"),
        (&[], "-oA", "default all {{ip}}"),
        (&["--nse", "safe"], "-oX", "nse {{ip}}.xml"),
        (&["--nse", "safe"], "-oA", "nse all {{ip}}"),
    ] {
        let report = report(name);
        let json = ["--scripts-output", "json", "--", option, &report];
        let (output, arguments) = scripts.run_fake_nmap(&port, &[nse, &json].concat());

        let result = only_result(&output);
        assert_eq!(result["nse"][3]["id"], "test-text", "{}", result);
        let stdout = result["stdout"].as_str().unwrap();
        assert_eq!(stdout.trim_end(), "Nmap done");
        assert!(!arguments.contains("-oX -"), "{}", arguments);
        let name = name.replace("{{ip}}", "127.0.0.1");
        let file = scripts
            .root
            .join(name.trim_end_matches(".xml").to_owned() + ".xml");
        assert_eq!(
            fs::read_to_string(&file).unwrap(),
            include_str!("../fixtures/nse/scan.xml")
        );
    }

    let report = report("all.xml");
    let json = ["--scripts-output", "json", "--", "--append-output", "-oX"];
    let (output, _) = scripts.run_fake_nmap(&port, &[&json[..], &[&report]].concat());
    let stderr = String::from_utf8_lossy(&output.stderr);
    let warning = "warning: The JSON output has no `nse`";
    assert!(stderr.contains(warning), "{}", stderr);
    assert_eq!(only_result(&output).get("nse"), None);
}

/// The same with the real Nmap.
#[test]
fn nmap_writes_the_reports_that_are_also_in_the_json_output() {
    if !has_nmap() {
        return;
    }
    let (_listener, port) = listen();
    let scripts = Scripts::new("reports").add_nse(&["safe"]);
    let script = format!("\"{}\"", scripts.folder().join("my-safe.nse").display());
    let report = format!("\"{}\"", scripts.root.join("report {{ip}}").display());
    let target = ["-a", "127.0.0.1", "-p", &port, "--scripts", "default"];

    let to_stdout = ["--", "--script", &script];
    let to_files = ["--", "--script", &script, "-oA", &report];
    let results: Vec<Value> = [&to_stdout[..], &to_files]
        .iter()
        .map(|arguments| {
            let mut hosts = scripts.run_json(&[&target[..], arguments].concat());
            let result = hosts[0]["scripts"][0].take();
            assert_eq!(result["error"], Value::Null, "{}", result);
            assert_eq!(result["nse"][0]["id"], "my-safe", "{}", result);
            assert_eq!(result["nse"][0]["elements"]["port"], port.as_str());
            result
        })
        .collect();

    // The order in `output` is random.
    let elements = |result: &Value| result["nse"][0]["elements"].clone();
    assert_eq!(elements(&results[0]), elements(&results[1]));
    let text = results[1]["stdout"].as_str().unwrap();
    assert!(text.contains(&format!("{port}/tcp open")), "{}", text);
    for extension in ["nmap", "gnmap", "xml"] {
        let file = scripts.root.join(format!("report 127.0.0.1.{extension}"));
        let report = fs::read_to_string(file).unwrap();
        assert!(report.contains(&port), "{}", report);
    }
}

#[test]
fn nse_without_nmap_says_how_to_install_it() {
    // It is also looked for outside of `PATH`.
    if can_run("nmap") {
        return;
    }
    let scripts = Scripts::new("no nmap");
    for arguments in [
        &["--nse-list"][..],
        &[
            "--nse",
            "default",
            "--scripts",
            "default",
            "-a",
            "127.0.0.1",
        ],
    ] {
        let output = scripts.command(arguments).env("PATH", "").output().unwrap();

        let printed = String::from_utf8([output.stdout, output.stderr].concat()).unwrap();
        assert_eq!(output.status.code(), Some(1), "{}", printed);
        assert!(
            printed.contains("Nmap, which is not installed"),
            "{}",
            printed
        );
        assert!(printed.contains("Install"), "{}", printed);
    }
}
