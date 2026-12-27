//! Runs the `rustscan` binary with `--nuclei` against servers on this machine.

use serde_json::Value;
use std::convert::TryFrom;
use std::fs;
use std::io::{BufRead, BufReader, Read, Write};
use std::net::TcpListener;
use std::panic::{catch_unwind, AssertUnwindSafe};
use std::path::PathBuf;
use std::process::{Command, Output, Stdio};
use std::sync::Arc;
use std::thread;
use tokio_rustls::rustls::crypto::ring;
use tokio_rustls::rustls::pki_types::PrivateKeyDer;
use tokio_rustls::rustls::{ServerConfig, ServerConnection, StreamOwned};

/// Answers every request with 200, a header in lower case, and a body with what
/// was asked for and the name of a program that a built-in template looks for.
fn serve(address: &str, tls: bool) -> String {
    let listener = TcpListener::bind((address, 0)).unwrap();
    let port = listener.local_addr().unwrap().port().to_string();
    #[allow(deprecated)] // See `tls_connector` in src/scripts/nuclei.rs.
    let provider = Arc::new(ring::default_provider());
    let config = ServerConfig::builder_with_provider(provider)
        .with_safe_default_protocol_versions()
        .unwrap()
        .with_no_client_auth()
        .with_single_cert(
            // Self-signed, for another name, and expired.
            vec![include_bytes!("../fixtures/nuclei/cert.der")[..].into()],
            PrivateKeyDer::try_from(&include_bytes!("../fixtures/nuclei/key.der")[..]).unwrap(),
        )
        .unwrap();
    let config = Arc::new(config);
    thread::spawn(move || loop {
        // `accept` can panic on macOS, see `serve` in scripts.rs.
        let Ok(Ok((stream, _))) = catch_unwind(AssertUnwindSafe(|| listener.accept())) else {
            continue;
        };
        if tls {
            let connection = ServerConnection::new(Arc::clone(&config)).unwrap();
            thread::spawn(|| answer(StreamOwned::new(connection, stream)));
        } else {
            thread::spawn(|| answer(stream));
        }
    });
    port
}

fn answer(stream: impl Read + Write) {
    let mut reader = BufReader::new(stream);
    let mut request = String::new();
    while !request.ends_with("\r\n\r\n") {
        if !matches!(reader.read_line(&mut request), Ok(1..)) {
            return;
        }
    }
    // Windows resets the connection if it is closed with a part not read.
    let length = request.lines().find_map(|line| {
        let (name, value) = line.split_once(": ")?;
        name.eq_ignore_ascii_case("content-length")
            .then(|| value.parse().unwrap())
    });
    let mut body = vec![0; length.unwrap_or(0)];
    if reader.read_exact(&mut body).is_err() {
        return;
    }
    let chunk = format!("Version 1.25 of Web-FTP, asked for {request}");
    let answer = format!(
        "HTTP/1.1 200 OK\r\nx-test: Yes\r\nTransfer-Encoding: chunked\r\n\r\n{:x}\r\n{chunk}\r\n0\r\n\r\n",
        chunk.len()
    );
    let _ = reader.get_mut().write_all(answer.as_bytes());
    let _ = reader.get_mut().flush();
}

/// A folder of templates, removed when the test is over.
struct Templates(PathBuf);

impl Templates {
    /// Each template is an ID and what comes after the path.
    fn new(test: &str, templates: &[(&str, &str)]) -> Self {
        let name = format!("rustscan nuclei {test} {}", std::process::id());
        let folder = std::env::temp_dir().join(name);
        fs::create_dir_all(folder.join("more")).unwrap();
        for (id, rest) in templates {
            let text = format!(
                "id: {id}\ninfo:\n  name: Test\n  severity: low\n  tags: [a, b]\n\
                 http:\n  - method: GET\n    path: ['{{{{BaseURL}}}}/<x>?a=<b>#c']\n{rest}"
            );
            fs::write(folder.join("more").join(format!("{id}.yaml")), text).unwrap();
        }
        Self(folder)
    }

    fn run(&self, arguments: &[&str]) -> Output {
        Command::new(env!("CARGO_BIN_EXE_rustscan"))
            .args(["--no-config", "--no-banner", "--accessible", "-b", "10"])
            .args(["--scripts", "none", "--nuclei"])
            .arg(&self.0)
            .args(arguments)
            .stdin(Stdio::null())
            .output()
            .unwrap()
    }

    /// The entry of the templates in the JSON output, and stderr.
    fn run_json(&self, address: &str, port: &str) -> (Value, String) {
        let output = self.run(&["--scripts-output", "json", "-a", address, "-p", port]);
        let stderr = String::from_utf8(output.stderr).unwrap();
        assert!(output.status.success(), "{}", stderr);
        let host: Value = serde_json::from_slice(&output.stdout).unwrap();
        assert_eq!(host["scripts"].as_array().unwrap().len(), 1);
        (host["scripts"][0].clone(), stderr)
    }
}

impl Drop for Templates {
    fn drop(&mut self) {
        let _ = fs::remove_dir_all(&self.0);
    }
}

fn found(result: &Value) -> Vec<&str> {
    assert_eq!(result["error"], Value::Null);
    let findings = result["nuclei"].as_array().unwrap();
    findings.iter().map(|f| f["id"].as_str().unwrap()).collect()
}

const STATUS_200: &str = "      - type: status\n        status: [200, 201]\n";
const STATUS_404: &str = "      - type: status\n        status: [404]\n";

#[test]
fn matchers_find_what_they_should() {
    let or = format!("    matchers:\n{STATUS_404}{STATUS_200}");
    let and = format!("    matchers-condition: and\n{or}");
    let words =
        |rest| format!("    matchers:\n      - type: word\n        words: [Version, no]\n{rest}");
    let regex = |rest| format!("    matchers:\n      - type: regex\n{rest}");
    let templates = [
        ("a-or", or.as_str()),
        ("b-not-and", &and),
        ("c-word-or", &words("")),
        ("d-not-word-and", &words("        condition: and\n")),
        ("e-not-negative", &words("        negative: true\n")),
        ("f-not-in-header", &words("        part: header\n")),
        ("g-negative", &words("        part: header\n        negative: true\n")),
        // Names of headers are as Go writes them, and `\<` is a plain `<`.
        ("h-regex", &regex("        part: header\n        regex: ['(?m)^X-Test: \\w+\\r$']\n")),
        ("i-not-regex", &regex("        regex: ['\\<Version\\>']\n")),
        ("j-not-case", "    matchers:\n      - type: word\n        words: [VERSION]\n"),
        ("k-case", "    matchers:\n      - type: word\n        words: [VERSION]\n        case-insensitive: true\n"),
        ("l-extract", "    extractors:\n      - type: regex\n        group: 1\n        regex: ['Version ([\\d.]+)', 'GET (\\S+)']\n"),
    ];
    let port = serve("127.0.0.1", false);
    let (result, _) = Templates::new("matchers", &templates).run_json("127.0.0.1", &port);

    let expected = [
        "a-or",
        "c-word-or",
        "g-negative",
        "h-regex",
        "k-case",
        "l-extract",
    ];
    assert_eq!(found(&result), expected);
    let last = &result["nuclei"][5];
    assert_eq!(last["severity"], "low");
    assert_eq!(last["url"], format!("http://127.0.0.1:{port}/<x>?a=<b>#c"));
    assert_eq!(
        last["extracted"],
        serde_json::json!(["/%3Cx%3E?a=<b>", "1.25"])
    );
}

#[test]
fn templates_that_need_more_are_skipped_whole() {
    let matcher = |rest: &str| format!("    matchers:\n{STATUS_200}{rest}");
    let templates = [
        ("runs", matcher("")),
        ("dsl", matcher("      - type: dsl\n        dsl: ['true']\n")),
        ("raw", format!("    raw: ['GET /']\n{}", matcher(""))),
        ("unknown", format!("    unheard-of: 1\n{}", matcher(""))),
        ("part", matcher("        part: interactsh_protocol\n")),
        ("list", matcher("        words: [no]\n")),
        (
            "variable",
            format!("    body: '{{{{randstr}}}}'\n{}", matcher("")),
        ),
        ("flow", format!("{}flow: http(1)\n", matcher(""))),
    ];
    let templates: Vec<_> = templates
        .iter()
        .map(|(id, rest)| (*id, rest.as_str()))
        .collect();
    let folder = Templates::new("skipped", &templates);
    let port = serve("127.0.0.1", false);

    let (result, stderr) = folder.run_json("127.0.0.1", &port);
    assert_eq!(found(&result), ["runs"]);
    let expected = "nuclei: 1 templates will run, 7 skipped because they need a valid HTTP template (1), dsl (1), flow (1), interactsh_protocol (1), raw (1) and other things";
    assert!(stderr.contains(expected), "{}", stderr);

    let output = folder.run(&["-a", "127.0.0.1", "-p", &port]);
    let stdout = String::from_utf8(output.stdout).unwrap();
    assert!(stdout.contains(expected), "{}", stdout);
    let url = format!("[low] runs http://127.0.0.1:{port}/<x>?a=<b>#c\n");
    assert!(stdout.contains(&url), "{}", stdout);

    for option in &["--udp", "--greppable", "--proxy=socks5://127.0.0.1:1"] {
        let output = folder.run(&["-a", "127.0.0.1", "-p", &port, option]);
        assert_eq!(output.status.code(), Some(2), "{}", option);
    }
}

#[test]
fn https_with_a_bad_certificate_and_the_host_header_work() {
    let host = "    extractors:\n      - type: regex\n        regex: ['Host: \\S+']\n";
    let folder = Templates::new("https", &[("host", host)]);

    let port = serve("127.0.0.1", true);
    let (result, _) = folder.run_json("127.0.0.1", &port);
    let finding = &result["nuclei"][0];
    assert_eq!(
        finding["url"],
        format!("https://127.0.0.1:{port}/<x>?a=<b>#c")
    );

    // Some CI systems have no IPv6.
    if TcpListener::bind("[::1]:0").is_ok() {
        let port = serve("::1", false);
        let (result, _) = folder.run_json("::1", &port);
        let finding = &result["nuclei"][0];
        assert_eq!(finding["extracted"][0], format!("Host: [::1]:{port}"));
    }
}

#[test]
fn without_a_path_the_built_in_templates_run() {
    let port = serve("127.0.0.1", false);
    let run = |nuclei: &[&str]| {
        Command::new(env!("CARGO_BIN_EXE_rustscan"))
            .args(["--no-config", "--no-banner", "--scripts", "none"])
            .args(nuclei)
            .args(["--scripts-output", "json", "-a", "127.0.0.1", "-p", &port])
            .stdin(Stdio::null())
            .output()
            .unwrap()
    };

    let output = run(&["--nuclei"]);
    let stderr = String::from_utf8(output.stderr).unwrap();
    assert!(output.status.success(), "{}", stderr);
    let list = include_str!("../nuclei-templates/templates.txt");
    let release = list.split(' ').nth(2).unwrap();
    let expected = format!(
        "nuclei: {} built-in templates will run, from nuclei-templates {release}\n",
        list.lines().count() - 1
    );
    assert!(stderr.contains(&expected), "{}", stderr);
    let host: Value = serde_json::from_slice(&output.stdout).unwrap();
    assert!(
        found(&host["scripts"][0]).contains(&"web-ftp-detect"),
        "{}",
        host
    );

    // They only run if somebody asks for them.
    let output = run(&[]);
    let host: Value = serde_json::from_slice(&output.stdout).unwrap();
    assert_eq!(host["scripts"], serde_json::json!([]));
    // As in `--nuclei "$FOLDER"` with a variable that is not set.
    assert_eq!(run(&["--nuclei", ""]).status.code(), Some(2));
}
