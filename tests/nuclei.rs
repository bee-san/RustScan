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

/// Answers every request with 200, a header in lower case, and what was asked
/// for in the body.
fn serve(address: &str, tls: bool) -> String {
    let listener = TcpListener::bind((address, 0)).unwrap();
    let port = listener.local_addr().unwrap().port().to_string();
    #[allow(deprecated)] // See `tls_connector` in src/scripts/nuclei/tls.rs.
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
    let chunk = format!("Version 1.25, asked for {request}");
    let answer = format!(
        "HTTP/1.1 200 OK\r\nx-test: Yes\r\nTransfer-Encoding: chunked\r\n\r\n{:x}\r\n{chunk}\r\n0\r\n\r\n",
        chunk.len()
    );
    let _ = reader.get_mut().write_all(answer.as_bytes());
    let _ = reader.get_mut().flush();
}

/// Gives every request the same bytes, and closes the connection.
fn serve_bytes(answer: Vec<u8>) -> String {
    let listener = TcpListener::bind("127.0.0.1:0").unwrap();
    let port = listener.local_addr().unwrap().port().to_string();
    thread::spawn(move || loop {
        let Ok(Ok((stream, _))) = catch_unwind(AssertUnwindSafe(|| listener.accept())) else {
            continue;
        };
        let mut reader = BufReader::new(stream);
        let mut request = String::new();
        while !request.ends_with("\r\n\r\n") {
            if !matches!(reader.read_line(&mut request), Ok(1..)) {
                break;
            }
        }
        let _ = reader.get_mut().write_all(&answer);
    });
    port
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
        // Names of headers are as Go writes them.
        ("h-regex", &regex("        part: header\n        regex: ['(?m)^X-Test: \\w+\\r$']\n")),
        ("i-not-regex", &regex("        regex: ['^Version 9']\n")),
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
    let raw = "id: raw\ninfo:\n  name: Test\nhttp:\n  - raw: [\"GET / HTTP/1.1\\nHost: {{Hostname}}\"]\n    matchers:\n      - type: status\n        status: [200, 201]\n";
    fs::write(folder.0.join("raw.yaml"), raw).unwrap();
    let port = serve("127.0.0.1", false);

    let (result, stderr) = folder.run_json("127.0.0.1", &port);
    assert_eq!(found(&result), ["dsl", "runs", "raw"]);
    let expected = "nuclei: 3 templates will run, 5 skipped because they need a valid HTTP template (1), flow (1), interactsh_protocol (1), unheard-of (1), variables (1)";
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
fn an_answer_that_ends_too_early_is_still_looked_at() {
    let word = "    matchers:\n      - type: word\n        words: [Version]\n";
    let names: Vec<_> = (0..40).map(|n| format!("t{n:02}")).collect();
    let templates: Vec<_> = names.iter().map(|name| (name.as_str(), word)).collect();
    let folder = Templates::new("early", &templates);
    for answer in [
        "HTTP/1.1 200 OK\r\nContent-Length: 500\r\n\r\nVersion 1",
        "HTTP/1.1 200 OK\r\nTransfer-Encoding: chunked\r\n\r\n9\r\nVersion 1\r\n",
        "HTTP/1.1 200 OK\r\nTransfer-Encoding: chunked\r\n\r\n99\r\nVersion 1",
    ] {
        let port = serve_bytes(answer.into());
        let (result, _) = folder.run_json("127.0.0.1", &port);
        assert_eq!(found(&result), names, "{}", answer);
    }

    // There is nothing to look at without all of the headers.
    let port = serve_bytes("HTTP/1.1 200 OK\r\nServer: x\r\n".into());
    let (result, _) = folder.run_json("127.0.0.1", &port);
    assert_eq!(result["ports"], serde_json::json!([]));
}

#[test]
fn only_the_answer_itself_is_looked_at() {
    let size = "    matchers:\n      - type: size\n        size: [2]\n";
    let folder = Templates::new("answer", &[("size", size)]);
    let early = "HTTP/1.1 100 Continue\r\n\r\nHTTP/1.1 103 Early Hints\r\nLink: x\r\n\r\n";
    let answer = "HTTP/1.1 200 OK\r\nContent-Length: 2\r\n\r\nok, and more";
    let port = serve_bytes(format!("{early}{answer}").into());
    let (result, _) = folder.run_json("127.0.0.1", &port);
    assert_eq!(found(&result), ["size"]);
}

#[test]
fn templates_for_another_host_are_skipped() {
    let folder = Templates::new("host", &[("runs", "")]);
    let others = [
        "{{BaseURL}}.example/",
        "{{BaseURL}}@example/",
        "http://example/",
    ];
    for (n, path) in others.iter().enumerate() {
        let text = format!(
            "id: other\ninfo:\n  name: Test\nhttp:\n  - method: GET\n    path: ['{path}']\n"
        );
        fs::write(folder.0.join(format!("{n}.yaml")), text).unwrap();
    }
    let (_, stderr) = folder.run_json("127.0.0.1", &serve("127.0.0.1", false));
    let expected = "nuclei: 1 templates will run, 3 skipped because they need another path than {{BaseURL}}/... (3)";
    assert!(stderr.contains(expected), "{}", stderr);
}

#[test]
fn the_body_of_a_compressed_answer_is_not_judged() {
    let folder = Templates::new(
        "compressed",
        &[
            ("body", "    matchers:\n      - type: word\n        words: [Version]\n        negative: true\n"),
            ("extract", "    extractors:\n      - type: regex\n        part: all\n        regex: ['.+']\n"),
            ("header", "    matchers:\n      - type: word\n        part: header\n        words: [Server]\n"),
            ("status", &format!("    matchers:\n{STATUS_200}")),
        ],
    );
    let answer = |encoding| {
        format!("HTTP/1.1 200 OK\r\nServer: x\r\ncontent-encoding: {encoding}\r\n\r\nabc").into()
    };
    let (result, _) = folder.run_json("127.0.0.1", &serve_bytes(answer("gzip")));
    let ids: Vec<_> = (result["nuclei"].as_array().unwrap().iter())
        .map(|finding| finding["id"].as_str().unwrap())
        .collect();
    assert_eq!(ids, ["header", "status"]);
    let error = result["error"].as_str().unwrap();
    assert!(error.contains("2 requests"), "{}", error);
    assert!(error.contains("compressed"), "{}", error);

    let (result, _) = folder.run_json("127.0.0.1", &serve_bytes(answer("identity")));
    assert_eq!(found(&result), ["body", "extract", "header", "status"]);
}

#[test]
fn patterns_mean_the_same_as_in_go() {
    let regex = |regex| format!("    matchers:\n      - type: regex\n        regex: ['{regex}']\n");
    let word = |word| {
        format!("    matchers:\n      - type: word\n        words: ['{word}']\n        case-insensitive: true\n")
    };
    let templates = [
        ("a-class", regex("v[]&~a]1")),
        ("b-not-class", regex("v[^]&~a]1")),
        ("c-word", word("V&1 中")),
        ("d-posix", regex("v[[:punct:]]1")),
        ("skipped-word", word("CAFÉ")),
        // Rust reads these in another way than Go, without an error.
        ("skipped-minus", regex(r"[\w--.]1")),
        ("skipped-byte", regex(r"caf\xe9")),
        ("skipped-bracket", regex(r"[a[b]")),
        ("skipped-angles", regex(r"\<Version\>")),
        ("skipped-and", regex(r"v[a&&b]1")),
        ("skipped-tilde", regex(r"v[a~~b]1")),
    ];
    let templates: Vec<_> = templates
        .iter()
        .map(|(id, rest)| (*id, rest.as_str()))
        .collect();
    let folder = Templates::new("patterns", &templates);
    let port = serve_bytes("HTTP/1.1 200 OK\r\n\r\nv&1 中".into());
    let (result, stderr) = folder.run_json("127.0.0.1", &port);
    assert_eq!(found(&result), ["a-class", "c-word", "d-posix"]);
    let expected = "4 templates will run, 7 skipped because they need a regex that Rust reads in another way (6), case-insensitive letters like é (1)";
    assert!(stderr.contains(expected), "{}", stderr);
}

/// What the other tests don't look at: several paths, `size`, the order in
/// `all` and `response`, the names of matchers, and what is sent.
#[test]
fn paths_parts_sizes_and_names_work() {
    let folder = Templates::new(
        "parts",
        &[
            ("all", "    matchers:\n      - type: regex\n        part: all\n        regex: ['abcHTTP/1.1 200']\n"),
            ("names", "    matchers:\n      - type: size\n        name: three\n        size: [2, 3]\n      - type: size\n        name: four\n        size: [4]\n"),
            ("not-size", "    matchers:\n      - type: size\n        size: [4]\n"),
            ("response", "    matchers:\n      - type: regex\n        part: response\n        regex: ['\\r\\n\\r\\nabc$']\n"),
        ],
    );
    let two_paths = |id: &str, stop: bool| {
        let text = format!(
            "id: {id}\ninfo:\n  name: Test\nhttp:\n  - method: POST\n    path: ['{{{{BaseURL}}}}/1', '{{{{BaseURL}}}}/2']\n    \
             headers:\n      X-One: '{{{{Hostname}}}}'\n    body: \"a\\nb\"\n    stop-at-first-match: {stop}\n    \
             matchers:\n{STATUS_200}    extractors:\n      - type: regex\n        regex: ['X-One: \\S+', 'Content-Length: 4']\n"
        );
        fs::write(folder.0.join(format!("{id}.yaml")), text).unwrap();
    };
    two_paths("x-every-path", false);
    two_paths("y-first-path", true);

    let (result, _) = folder.run_json(
        "127.0.0.1",
        &serve_bytes("HTTP/1.1 200 OK\r\n\r\nabc".into()),
    );
    let expected = [
        "all",
        "names",
        "response",
        "x-every-path",
        "x-every-path",
        "y-first-path",
    ];
    assert_eq!(found(&result), expected);
    assert_eq!(
        result["nuclei"][1]["matchers"],
        serde_json::json!(["three"])
    );
    assert!(result["nuclei"][4]["url"].as_str().unwrap().ends_with("/2"));

    let port = serve("127.0.0.1", false);
    let (result, _) = folder.run_json("127.0.0.1", &port);
    let sent = result["nuclei"].as_array().unwrap().last().unwrap();
    // A line break in a body is sent as two characters, as nuclei does.
    let expected = [
        String::from("Content-Length: 4"),
        format!("X-One: 127.0.0.1:{port}"),
    ];
    assert_eq!(sent["extracted"], serde_json::json!(expected));
}

#[test]
fn a_server_cannot_fill_the_memory_through_extractors() {
    let folder = Templates::new(
        "long",
        &[
            (
                "a",
                "    extractors:\n      - type: regex\n        regex: ['a+']\n",
            ),
            (
                "b",
                "    extractors:\n      - type: regex\n        regex: ['[0-9]+']\n",
            ),
        ],
    );
    let numbers: String = (0..100_000).map(|n| format!("{n} ")).collect();
    let answer = format!("HTTP/1.1 200 OK\r\n\r\n{}{numbers}", "a".repeat(1_000_000));
    let (result, _) = folder.run_json("127.0.0.1", &serve_bytes(answer.into()));
    assert_eq!(found(&result), ["a", "b"]);
    for finding in result["nuclei"].as_array().unwrap() {
        let texts = finding["extracted"].as_array().unwrap().iter();
        let length: usize = texts.map(|text| text.as_str().unwrap().len()).sum();
        assert!((16_000..=16 * 1024).contains(&length), "{}", length);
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

/// Requests from `raw:` go out as written, and a template that would reach
/// another host or send a second request is skipped whole.
#[test]
fn raw_requests_are_sent_as_written_and_stay_on_the_host() {
    let folder = Templates::new(
        "raw",
        &[(
            "runs",
            "    matchers:\n      - type: status\n        status: [200, 201]\n",
        )],
    );
    let raw = |id: &str, lines: &[&str], rest: &str| {
        let body: String = lines
            .iter()
            .map(|line| format!("        {line}\n"))
            .collect();
        let text =
            format!("id: {id}\ninfo:\n  name: Test\nhttp:\n  - raw:\n      - |\n{body}{rest}");
        fs::write(folder.0.join(format!("{id}.yaml")), text).unwrap();
    };
    let word =
        |text: &str| format!("    matchers:\n      - type: word\n        words: ['{text}']\n");
    let get = ["GET /raw HTTP/1.1", "Host: {{Hostname}}"];
    raw("a-get", &get, &word("asked for GET /raw"));
    raw(
        "b-post",
        &[
            "POST /p HTTP/1.1",
            "Host: {{Hostname}}",
            "Content-Length: 3",
            "",
            "abc",
        ],
        &word("Content-Length: 3"),
    );
    raw(
        "c-timeout",
        &["@timeout: 5s", "GET / HTTP/1.1", "Host: {{Hostname}}"],
        &word("asked for GET / HTTP/1.1"),
    );
    raw(
        "d-host-annotation",
        &["@Host: {{Hostname}}", "GET / HTTP/1.1"],
        "    matchers:\n      - type: word\n        words: ['Host:']\n        negative: true\n",
    );
    raw(
        "e-absolute",
        &["GET {{BaseURL}}/abs HTTP/1.1", "Host: {{Hostname}}"],
        &word("asked for GET http://127.0.0.1:"),
    );
    raw(
        "s-other-host",
        &[
            "@Host: http://example.com",
            "GET / HTTP/1.1",
            "Host: example.com",
        ],
        &word("asked for"),
    );
    raw(
        "s-absolute-other",
        &["GET http://example.com/ HTTP/1.1", "Host: example.com"],
        &word("asked for"),
    );
    raw(
        "s-smuggled",
        &[
            "POST / HTTP/1.1",
            "Host: {{Hostname}}",
            "",
            "GET /2 HTTP/1.1",
        ],
        &word("asked for"),
    );
    raw(
        "s-connect",
        &["CONNECT example.com:443 HTTP/1.1", "Host: {{Hostname}}"],
        &word("asked for"),
    );
    raw(
        "s-variable",
        &["GET /{{path}} HTTP/1.1", "Host: {{Hostname}}"],
        &word("asked for"),
    );
    raw(
        "s-annotation",
        &["@once", "GET / HTTP/1.1", "Host: {{Hostname}}"],
        &word("asked for"),
    );

    let port = serve("127.0.0.1", false);
    let (result, stderr) = folder.run_json("127.0.0.1", &port);
    assert_eq!(
        found(&result),
        [
            "a-get",
            "b-post",
            "c-timeout",
            "d-host-annotation",
            "e-absolute",
            "runs"
        ],
        "{}",
        stderr
    );
    let expected = "nuclei: 6 templates will run, 6 skipped because they need a raw request to another host (2), a CONNECT request (1), a raw request with two requests in it (1), a valid HTTP template (1), variables (1)";
    assert!(stderr.contains(expected), "{}", stderr);
    let url = result["nuclei"][0]["url"].as_str().unwrap();
    assert_eq!(url, format!("http://127.0.0.1:{port}/raw"));
    let absolute = result["nuclei"][4]["url"].as_str().unwrap();
    assert_eq!(absolute, format!("http://127.0.0.1:{port}/abs"));
}

/// `dsl` matchers work out their expressions on the answer, and a template
/// with an expression or function that RustScan can't read is skipped whole.
#[test]
fn dsl_matchers_read_the_answer() {
    let dsl = |expr: &str| format!("    matchers:\n      - type: dsl\n        dsl: ['{expr}']\n");
    let both = |condition: &str| {
        format!(
            "    matchers:\n      - type: dsl\n        condition: {condition}\n        dsl: ['contains(body, \"Version\")', 'status_code == 404']\n"
        )
    };
    let templates = [
        ("a-contains", dsl("contains(body, \"Version\")")),
        ("b-not-contains", dsl("contains(body, \"Nope\")")),
        ("c-status", dsl("status_code == 200 && content_length > 0")),
        ("d-header", dsl("contains(header, \"X-Test: Yes\")")),
        ("e-and", both("and")),
        ("f-or", both("or")),
        (
            "g-negative",
            "    matchers:\n      - type: dsl\n        negative: true\n        dsl: ['contains(body, \"Version\")']\n".to_owned(),
        ),
        ("h-unknown-var", dsl("contains(no_such_variable, \"x\")")),
        ("i-unknown-fn", dsl("alert(body, \"x\")")),
        ("j-bad-expr", dsl("contains(body,")),
        (
            "k-vars",
            dsl("scheme == \"http\" && method == \"GET\" && path == \"/<x>?a=<b>#c\""),
        ),
    ];
    let templates: Vec<_> = templates
        .iter()
        .map(|(id, rest)| (*id, rest.as_str()))
        .collect();
    let folder = Templates::new("dsl", &templates);
    let port = serve("127.0.0.1", false);
    let (result, stderr) = folder.run_json("127.0.0.1", &port);
    assert_eq!(
        found(&result),
        ["a-contains", "c-status", "d-header", "f-or", "k-vars"],
        "{}",
        stderr
    );
    let expected = "nuclei: 9 templates will run, 2 skipped because they need a dsl expression (1), the dsl function alert (1)";
    assert!(stderr.contains(expected), "{}", stderr);
}

/// `dsl` extractors give the value of each expression, and a template with
/// one that fails to work out is still a finding when another gives a value.
#[test]
fn dsl_extractors_take_the_value_of_an_expression() {
    let folder = Templates::new(
        "dslx",
        &[
            (
                "a",
                "    extractors:\n      - type: dsl\n        dsl: ['status_code', 'body', '1 / 0']\n",
            ),
            (
                "b",
                "    extractors:\n      - type: dsl\n        dsl: ['1 / 0']\n",
            ),
            (
                "c",
                "    extractors:\n      - type: dsl\n        dsl: ['alert(body)']\n",
            ),
        ],
    );
    let port = serve("127.0.0.1", false);
    let (result, stderr) = folder.run_json("127.0.0.1", &port);
    assert_eq!(found(&result), ["a"], "{}", stderr);
    let extracted: Vec<_> = result["nuclei"][0]["extracted"]
        .as_array()
        .unwrap()
        .iter()
        .map(|value| value.as_str().unwrap().to_owned())
        .collect();
    assert_eq!(extracted.len(), 2, "{:?}", extracted);
    assert!(extracted.contains(&"200".to_owned()), "{:?}", extracted);
    assert!(
        extracted
            .iter()
            .any(|text| text.starts_with("Version 1.25")),
        "{:?}",
        extracted
    );
    let expected =
        "nuclei: 2 templates will run, 1 skipped because they need the dsl function alert (1)";
    assert!(stderr.contains(expected), "{}", stderr);
}
