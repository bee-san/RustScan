//! Drives the `rustscan-mcp` binary over stdio with raw JSON-RPC, the way an MCP client does:
//! initialize → tools/list → tools/call. Only built with `--features mcp`.

#![cfg(feature = "mcp")]

use std::io::{BufRead, BufReader, Write};
use std::net::TcpListener;
use std::panic::{catch_unwind, AssertUnwindSafe};
use std::process::{Child, ChildStdin, Command, ExitStatus, Stdio};
use std::sync::mpsc::{self, Receiver};
use std::thread;
use std::time::{Duration, Instant};

use serde_json::{json, Value};

/// Generous, because debug builds and shared CI machines are slow.
const RESPONSE_TIMEOUT: Duration = Duration::from_secs(90);

/// A minimal MCP client speaking newline-delimited JSON-RPC to a `rustscan-mcp` child process.
struct McpClient {
    child: Child,
    stdin: Option<ChildStdin>,
    lines: Receiver<String>,
    next_id: u64,
}

impl McpClient {
    fn start() -> Self {
        let mut child = Command::new(env!("CARGO_BIN_EXE_rustscan-mcp"))
            .stdin(Stdio::piped())
            .stdout(Stdio::piped())
            .stderr(Stdio::inherit())
            .spawn()
            .expect("failed to start rustscan-mcp");
        let stdout = child.stdout.take().expect("stdout is piped");
        let (sender, lines) = mpsc::channel();
        // Read on a thread so a hung server fails the test instead of blocking it forever.
        thread::spawn(move || {
            for line in BufReader::new(stdout).lines() {
                let Ok(line) = line else { break };
                if sender.send(line).is_err() {
                    break;
                }
            }
        });
        let stdin = child.stdin.take();
        Self {
            child,
            stdin,
            lines,
            next_id: 1,
        }
    }

    fn send(&mut self, message: &Value) {
        let stdin = self.stdin.as_mut().expect("stdin is open");
        writeln!(stdin, "{message}").expect("failed to write to rustscan-mcp");
        stdin.flush().expect("failed to flush rustscan-mcp's stdin");
    }

    fn notify(&mut self, method: &str) {
        self.send(&json!({ "jsonrpc": "2.0", "method": method }));
    }

    /// Sends a request and waits for the response with the same id.
    fn request(&mut self, method: &str, params: Value) -> Value {
        let id = self.next_id;
        self.next_id += 1;
        self.send(&json!({ "jsonrpc": "2.0", "id": id, "method": method, "params": params }));
        loop {
            let line = self
                .lines
                .recv_timeout(RESPONSE_TIMEOUT)
                .unwrap_or_else(|error| panic!("no response to {}: {}", method, error));
            // stdout is the protocol channel: every line on it must be a JSON-RPC message.
            let message: Value = serde_json::from_str(&line)
                .unwrap_or_else(|error| panic!("stdout line is not JSON ({}): {}", error, line));
            assert_eq!(message["jsonrpc"], "2.0", "{}", message);
            if message["id"] == json!(id) {
                return message;
            }
        }
    }

    /// Calls a tool and returns the `CallToolResult`.
    fn call_tool(&mut self, name: &str, arguments: Value) -> Value {
        let response = self.request(
            "tools/call",
            json!({ "name": name, "arguments": arguments }),
        );
        assert!(
            response.get("error").is_none(),
            "tools/call {} failed: {}",
            name,
            response
        );
        response["result"].clone()
    }

    /// Closes stdin, which ends the session, and waits for the server to exit.
    fn shut_down(mut self) -> ExitStatus {
        drop(self.stdin.take());
        let deadline = Instant::now() + RESPONSE_TIMEOUT;
        loop {
            if let Some(status) = self.child.try_wait().expect("failed to poll rustscan-mcp") {
                return status;
            }
            assert!(
                Instant::now() < deadline,
                "rustscan-mcp did not exit after stdin closed"
            );
            thread::sleep(Duration::from_millis(50));
        }
    }
}

impl Drop for McpClient {
    fn drop(&mut self) {
        // Don't leave a server behind if an assertion failed.
        let _ = self.child.kill();
        let _ = self.child.wait();
    }
}

/// Starts a server and completes the `initialize` handshake.
fn initialized_client() -> McpClient {
    let mut client = McpClient::start();
    let response = client.request(
        "initialize",
        json!({
            "protocolVersion": "2025-11-25",
            "capabilities": {},
            "clientInfo": { "name": "rustscan-mcp-tests", "version": "0.0.0" },
        }),
    );
    let result = &response["result"];
    assert_eq!(result["protocolVersion"], "2025-11-25", "{}", response);
    assert_eq!(result["serverInfo"]["name"], "rustscan", "{}", response);
    assert_eq!(
        result["serverInfo"]["version"],
        env!("CARGO_PKG_VERSION"),
        "{}",
        response
    );
    assert!(result["capabilities"]["tools"].is_object(), "{}", response);
    assert!(result["instructions"].is_string(), "{}", response);
    client.notify("notifications/initialized");
    client
}

/// Checks that clients without structured output support can read the same JSON from the text
/// block.
fn assert_text_matches(result: &Value) {
    let output = result["structuredContent"].clone();
    let text: Value = serde_json::from_str(result["content"][0]["text"].as_str().unwrap()).unwrap();
    assert_eq!(text, output);
}

/// A listener on a free loopback port that accepts connections until the test ends.
fn open_listener() -> u16 {
    let listener = TcpListener::bind("127.0.0.1:0").expect("failed to bind a listener");
    let port = listener.local_addr().unwrap().port();
    thread::spawn(move || loop {
        // On macOS, a connection that is closed before it is accepted, like
        // those of the scan, has no address, and `accept` panics.
        let accepted = catch_unwind(AssertUnwindSafe(|| listener.accept()));
        if let Ok(Ok((connection, _))) = accepted {
            // The scan connects and closes; nothing needs to be sent.
            drop(connection);
        }
    });
    port
}

#[test]
fn initialize_lists_the_tools_and_answers_version() {
    let mut client = initialized_client();

    let response = client.request("tools/list", json!({}));
    let tools = response["result"]["tools"]
        .as_array()
        .unwrap_or_else(|| panic!("no tools in {}", response));
    let mut names: Vec<&str> = tools
        .iter()
        .map(|tool| tool["name"].as_str().unwrap())
        .collect();
    names.sort_unstable();
    assert_eq!(names, ["list_scripts", "scan", "version"]);
    for tool in tools {
        assert!(tool["title"].is_string(), "{}", tool);
        assert_eq!(tool["annotations"]["readOnlyHint"], true, "{}", tool);
        assert!(tool["outputSchema"].is_object(), "{}", tool);
        assert!(tool["description"].is_string(), "{}", tool);
    }
    let scan = tools.iter().find(|tool| tool["name"] == "scan").unwrap();
    assert_eq!(scan["inputSchema"]["required"], json!(["hosts"]));
    assert_eq!(scan["annotations"]["openWorldHint"], true, "{}", scan);
    let list = tools
        .iter()
        .find(|tool| tool["name"] == "list_scripts")
        .unwrap();
    assert_eq!(list["annotations"]["openWorldHint"], false, "{}", list);

    let result = client.call_tool("version", json!({}));
    assert_eq!(result["isError"], false, "{}", result);
    assert_eq!(
        result["structuredContent"]["name"], "rustscan",
        "{}",
        result
    );
    assert_eq!(
        result["structuredContent"]["version"],
        env!("CARGO_PKG_VERSION"),
        "{}",
        result
    );
    assert_text_matches(&result);

    assert_eq!(client.shut_down().code(), Some(0));
}

#[test]
fn list_scripts_lists_the_default_and_the_custom_folder() {
    let mut client = initialized_client();

    let result = client.call_tool("list_scripts", json!({}));
    assert_eq!(result["isError"], false, "{}", result);
    let listing = &result["structuredContent"];
    assert_eq!(listing["default"]["name"], "nmap", "{}", result);
    assert_eq!(listing["default"]["selected"], true, "{}", result);
    assert!(listing["default"]["command"].is_string(), "{}", result);
    assert!(listing["custom"]["scripts"].is_array(), "{}", result);
    assert!(listing["custom"]["warnings"].is_array(), "{}", result);
    assert_text_matches(&result);

    assert_eq!(client.shut_down().code(), Some(0));
}

#[test]
fn scan_finds_an_open_port_on_localhost() {
    let port = open_listener();
    let mut client = initialized_client();

    let result = client.call_tool(
        "scan",
        json!({
            "hosts": "127.0.0.1",
            "ports": port.to_string(),
            "timeout_ms": 1000,
            "scan_timeout_secs": 30,
        }),
    );
    assert_eq!(result["isError"], false, "{}", result);
    let report = &result["structuredContent"];
    assert_eq!(report["addresses"], json!(["127.0.0.1"]), "{}", result);
    assert_eq!(report["ports_per_host"], 1, "{}", result);
    assert_eq!(report["timed_out"], false, "{}", result);
    assert_eq!(report["options"]["ports"], port.to_string(), "{}", result);
    assert_eq!(report["options"]["timeout_ms"], 1000, "{}", result);
    assert_eq!(report["options"]["tries"], 1, "{}", result);
    assert_eq!(report["options"]["scan_order"], "serial", "{}", result);
    assert_eq!(report["options"]["scripts"], "none", "{}", result);
    assert_eq!(report["options"]["udp"], false, "{}", result);
    let batch_size = report["options"]["batch_size"].as_u64().unwrap();
    assert!((1..=4500).contains(&batch_size), "{}", batch_size);
    let hosts = report["hosts"]
        .as_array()
        .unwrap_or_else(|| panic!("no hosts in {}", result));
    assert_eq!(hosts.len(), 1, "{}", result);
    assert_eq!(hosts[0]["ip"], "127.0.0.1", "{}", result);
    assert_eq!(hosts[0]["open_ports"], json!([port]), "{}", result);
    assert_text_matches(&result);

    assert_eq!(client.shut_down().code(), Some(0));
}

#[test]
fn scan_with_host_discovery_scans_the_host_that_answers() {
    let port = open_listener();
    let mut client = initialized_client();

    // On loopback every connection is answered at once: the probe finds the
    // host up and the port open, and the scan finds the same port again.
    let result = client.call_tool(
        "scan",
        json!({
            "hosts": "127.0.0.1",
            "ports": port.to_string(),
            "host_discovery": true,
            "discovery_ports": port.to_string(),
            "timeout_ms": 1000,
            "scan_timeout_secs": 30,
        }),
    );
    assert_eq!(result["isError"], false, "{}", result);
    let report = &result["structuredContent"];
    assert_eq!(report["addresses"], json!(["127.0.0.1"]), "{}", result);
    assert_eq!(report["skipped_hosts"], json!([]), "{}", result);
    assert_eq!(report["options"]["host_discovery"], true, "{}", result);
    assert_eq!(
        report["options"]["discovery_ports"],
        json!([port]),
        "{}",
        result
    );
    let hosts = report["hosts"]
        .as_array()
        .unwrap_or_else(|| panic!("no hosts in {}", result));
    assert_eq!(hosts.len(), 1, "{}", result);
    assert_eq!(hosts[0]["open_ports"], json!([port]), "{}", result);
    assert_text_matches(&result);

    // Without host discovery, the answer says it did not run.
    let result = client.call_tool(
        "scan",
        json!({ "hosts": "127.0.0.1", "ports": port.to_string() }),
    );
    assert_eq!(result["isError"], false, "{}", result);
    let report = &result["structuredContent"];
    assert_eq!(report["options"]["host_discovery"], false, "{}", result);
    assert_eq!(report["skipped_hosts"], json!([]), "{}", result);
    assert_eq!(
        report["options"]["discovery_ports"],
        json!([22, 80, 443]),
        "{}",
        result
    );

    assert_eq!(client.shut_down().code(), Some(0));
}

#[test]
fn scan_with_cdn_http_only_cuts_down_the_hosts_in_the_ranges() {
    let port = open_listener();
    let mut client = initialized_client();

    // 127.0.0.1 is put behind a CDN of the caller's own, and the only port
    // asked for is not 80 or 443: nothing is scanned on it, and the answer
    // says which CDN it is behind.
    let result = client.call_tool(
        "scan",
        json!({
            "hosts": "127.0.0.1",
            "ports": port.to_string(),
            "cdn_http_only": true,
            "cdn_ranges": "127.0.0.1/32 testcdn",
            "scan_timeout_secs": 30,
        }),
    );
    assert_eq!(result["isError"], false, "{}", result);
    let report = &result["structuredContent"];
    assert_eq!(report["options"]["cdn_http_only"], true, "{}", result);
    assert_eq!(
        report["options"]["cdn_ranges"], "127.0.0.1/32 testcdn",
        "{}",
        result
    );
    assert_eq!(
        report["cdn_limited_hosts"],
        json!([{ "ip": "127.0.0.1", "cdn": "testcdn" }]),
        "{}",
        result
    );
    let hosts = report["hosts"].as_array().expect("hosts is a list");
    assert_eq!(hosts.len(), 0, "{}", result);
    assert_text_matches(&result);

    // Without cdn_http_only the same host is scanned as usual.
    let result = client.call_tool(
        "scan",
        json!({ "hosts": "127.0.0.1", "ports": port.to_string() }),
    );
    assert_eq!(result["isError"], false, "{}", result);
    let report = &result["structuredContent"];
    assert_eq!(report["options"]["cdn_http_only"], false, "{}", result);
    assert_eq!(report["cdn_limited_hosts"], json!([]), "{}", result);
    let hosts = report["hosts"].as_array().expect("hosts is a list");
    assert_eq!(hosts.len(), 1, "{}", result);
    assert_eq!(hosts[0]["open_ports"], json!([port]), "{}", result);

    // Ranges without the option are an error, like on the command line.
    let result = client.call_tool(
        "scan",
        json!({
            "hosts": "127.0.0.1",
            "ports": port.to_string(),
            "cdn_ranges": "127.0.0.1/32 testcdn",
        }),
    );
    assert_eq!(result["isError"], true, "{}", result);
    let message = result["content"][0]["text"].as_str().unwrap();
    assert!(
        message.contains("`cdn_ranges` needs `cdn_http_only`"),
        "{}",
        message
    );

    // A range line that is not one is a tool error too.
    let result = client.call_tool(
        "scan",
        json!({
            "hosts": "127.0.0.1",
            "ports": port.to_string(),
            "cdn_http_only": true,
            "cdn_ranges": "not a range",
        }),
    );
    assert_eq!(result["isError"], true, "{}", result);
    let message = result["content"][0]["text"].as_str().unwrap();
    assert!(message.contains("`cdn_ranges`"), "{}", message);

    assert_eq!(client.shut_down().code(), Some(0));
}

#[test]
fn scan_with_max_open_ports_per_host_stops_the_host() {
    // Twelve listeners on loopback, more than the limit.
    let ports: Vec<u16> = (0..12).map(|_| open_listener()).collect();
    let ports = ports
        .iter()
        .map(u16::to_string)
        .collect::<Vec<_>>()
        .join(",");
    let mut client = initialized_client();

    let result = client.call_tool(
        "scan",
        json!({
            "hosts": "127.0.0.1",
            "ports": ports,
            "timeout_ms": 1000,
            "scan_timeout_secs": 30,
            "max_open_ports_per_host": 5,
        }),
    );
    assert_eq!(result["isError"], false, "{}", result);
    let report = &result["structuredContent"];
    assert_eq!(
        report["options"]["max_open_ports_per_host"], 5,
        "{}",
        result
    );
    assert_eq!(
        report["stopped_hosts"],
        json!([{ "ip": "127.0.0.1", "open_ports": 5 }]),
        "{}",
        result
    );
    let hosts = report["hosts"].as_array().expect("hosts is a list");
    assert_eq!(hosts.len(), 1, "{}", result);
    let found = hosts[0]["open_ports"].as_array().unwrap();
    assert_eq!(found.len(), 5, "{}", result);
    assert!(hosts[0].get("scripts").is_none(), "{}", result);
    assert_text_matches(&result);

    // Without the option all twelve ports are found, and nothing stopped.
    let result = client.call_tool(
        "scan",
        json!({
            "hosts": "127.0.0.1",
            "ports": ports,
            "timeout_ms": 1000,
            "scan_timeout_secs": 30,
        }),
    );
    assert_eq!(result["isError"], false, "{}", result);
    let report = &result["structuredContent"];
    assert_eq!(
        report["options"]["max_open_ports_per_host"],
        Value::Null,
        "{}",
        result
    );
    assert_eq!(report["stopped_hosts"], json!([]), "{}", result);
    let hosts = report["hosts"].as_array().expect("hosts is a list");
    assert_eq!(
        hosts[0]["open_ports"].as_array().unwrap().len(),
        12,
        "{}",
        result
    );

    // A count below one is a tool error.
    let result = client.call_tool(
        "scan",
        json!({
            "hosts": "127.0.0.1",
            "ports": ports,
            "timeout_ms": 1000,
            "scan_timeout_secs": 30,
            "max_open_ports_per_host": 0,
        }),
    );
    assert_eq!(result["isError"], true, "{}", result);
    let message = result["content"][0]["text"].as_str().unwrap();
    assert!(message.contains("max_open_ports_per_host"), "{}", message);

    assert_eq!(client.shut_down().code(), Some(0));
}

#[test]
fn scan_with_a_shard_scans_only_its_share_of_the_ports() {
    // Twelve listeners on loopback; one address and four shards means the
    // ports are split, three to each shard.
    let mut ports: Vec<u16> = (0..12).map(|_| open_listener()).collect();
    ports.sort_unstable();
    let list = ports
        .iter()
        .map(u16::to_string)
        .collect::<Vec<_>>()
        .join(",");
    let mut client = initialized_client();

    for index in 1..=4 {
        let shard = format!("{index}/4");
        let result = client.call_tool(
            "scan",
            json!({
                "hosts": "127.0.0.1",
                "ports": list,
                "timeout_ms": 1000,
                "scan_timeout_secs": 30,
                "shard": shard,
            }),
        );
        assert_eq!(result["isError"], false, "{}", result);
        let report = &result["structuredContent"];
        assert_eq!(report["options"]["shard"], shard.as_str(), "{}", result);
        assert_eq!(report["ports_per_host"], 3, "{}", result);
        assert_eq!(report["addresses"], json!(["127.0.0.1"]), "{}", result);
        let expected: Vec<Value> = ports
            .iter()
            .enumerate()
            .filter(|(position, _)| position % 4 == index - 1)
            .map(|(_, port)| json!(port))
            .collect();
        assert_eq!(
            report["hosts"][0]["open_ports"],
            json!(expected),
            "{}",
            result
        );
        assert_text_matches(&result);
    }

    // A bad shard value is a tool error.
    for bad in ["0/4", "5/4", "1/0", "1", "a/b"] {
        let result = client.call_tool(
            "scan",
            json!({
                "hosts": "127.0.0.1",
                "ports": list,
                "shard": bad,
            }),
        );
        assert_eq!(result["isError"], true, "{}: {}", bad, result);
        let message = result["content"][0]["text"].as_str().unwrap();
        assert!(message.contains("`shard`"), "{}: {}", bad, message);
    }

    assert_eq!(client.shut_down().code(), Some(0));
}

#[test]
fn scan_reports_bad_arguments_as_tool_errors() {
    let mut client = initialized_client();

    let result = client.call_tool("scan", json!({ "hosts": "127.0.0.1", "ports": "80,http" }));
    assert_eq!(result["isError"], true, "{}", result);
    let message = result["content"][0]["text"].as_str().unwrap();
    assert!(message.contains("`ports`"), "{}", message);
    assert!(message.contains("http"), "{}", message);

    let result = client.call_tool("scan", json!({ "hosts": "127.0.0.1", "batch_size": 0 }));
    assert_eq!(result["isError"], true, "{}", result);
    let message = result["content"][0]["text"].as_str().unwrap();
    assert!(message.contains("`batch_size`"), "{}", message);

    let result = client.call_tool("scan", json!({ "hosts": "" }));
    assert_eq!(result["isError"], true, "{}", result);
    let message = result["content"][0]["text"].as_str().unwrap();
    assert!(message.contains("`hosts` is empty"), "{}", message);

    assert_eq!(client.shut_down().code(), Some(0));
}
