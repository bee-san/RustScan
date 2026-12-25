//! Results in the format of Nmap's XML output (`-oX`), for programs that read it.
//!
//! The format is described at <https://nmap.org/book/nmap-dtd.html>.

use super::{printable, timestamp, PortResult, PortState, ScanInfo};
use crate::scanner::ScanMethod;
use std::fmt::{Result, Write};
use std::time::SystemTime;

/// The version of Nmap's format that this follows.
const FORMAT_VERSION: &str = "1.05";

/// The whole document. All `results` of a host have to be next to each other.
pub fn document(scan: &ScanInfo, results: &[PortResult]) -> String {
    let mut xml = String::new();
    write_document(&mut xml, scan, results).expect("writing to a string does not fail");
    xml
}

fn write_document(xml: &mut String, scan: &ScanInfo, results: &[PortResult]) -> Result {
    let version = env!("CARGO_PKG_VERSION");
    let method = match scan.method {
        ScanMethod::Connect | ScanMethod::Proxy => "connect",
        ScanMethod::Syn => "syn",
        ScanMethod::Udp => "udp",
    };
    writeln!(
        xml,
        r#"<?xml version="1.0" encoding="UTF-8"?>
<!-- Written by RustScan {version}, not by Nmap. The format is that of Nmap's XML output. -->
<nmaprun scanner="rustscan" args="{}" start="{}" startstr="{}" version="{version}" xmloutputversion="{FORMAT_VERSION}">
<scaninfo type="{method}" protocol="{}" numservices="{}" services="{}"/>
<verbose level="0"/>
<debugging level="0"/>"#,
        escape(&scan.command),
        seconds(scan.started),
        date(scan.started),
        scan.protocol().name(),
        scan.ports.len(),
        port_ranges(&scan.ports),
    )?;

    let mut hosts = 0;
    for host in results.chunk_by(|a, b| a.ip == b.ip) {
        write_host(xml, scan, host)?;
        hosts += 1;
    }

    let elapsed = scan.finished.duration_since(scan.started);
    writeln!(
        xml,
        r#"<runstats>
<finished time="{}" timestr="{}" elapsed="{:.2}" summary="{} addresses scanned, {hosts} with results" exit="success"/>
<hosts up="{hosts}" down="0" total="{hosts}"/>
</runstats>
</nmaprun>"#,
        seconds(scan.finished),
        date(scan.finished),
        elapsed.unwrap_or_default().as_secs_f64(),
        scan.addresses,
    )
}

/// Writes one host. `results` has at least one port of it.
fn write_host(xml: &mut String, scan: &ScanInfo, results: &[PortResult]) -> Result {
    let ip = results[0].ip;
    let last_answer = results.iter().map(|result| result.time).max();
    writeln!(
        xml,
        r#"<host starttime="{}" endtime="{}">
<status state="up" reason="{}" reason_ttl="0"/>
<address addr="{ip}" addrtype="{}"/>
<hostnames>"#,
        seconds(scan.started),
        seconds(last_answer.unwrap_or(scan.finished)),
        reason(scan.method, results[0].state),
        if ip.is_ipv4() { "ipv4" } else { "ipv6" },
    )?;
    for name in &results[0].hostnames {
        writeln!(xml, r#"<hostname name="{}" type="user"/>"#, escape(name))?;
    }
    writeln!(xml, "</hostnames>\n<ports>")?;
    for result in results {
        writeln!(
            xml,
            r#"<port protocol="{}" portid="{}"><state state="{}" reason="{}" reason_ttl="0"/></port>"#,
            result.protocol.name(),
            result.port,
            result.state.name(),
            reason(scan.method, result.state),
        )?;
    }
    writeln!(xml, "</ports>\n</host>")
}

/// How the scan knows the state of a port, in Nmap's words where it has some.
fn reason(method: ScanMethod, state: PortState) -> &'static str {
    match (method, state) {
        (ScanMethod::Proxy, _) => "proxy-response",
        (ScanMethod::Udp, _) => "udp-response",
        (_, PortState::Open) => "syn-ack",
        (ScanMethod::Syn, PortState::Closed) => "reset",
        (ScanMethod::Connect, PortState::Closed) => "conn-refused",
    }
}

fn seconds(time: SystemTime) -> i64 {
    timestamp(time).as_second()
}

/// The time as in `Fri Dec 25 21:30:00 2026`, in UTC.
fn date(time: SystemTime) -> String {
    timestamp(time).strftime("%a %b %e %H:%M:%S %Y").to_string()
}

/// The ports as in `22,80-90`, in ascending order.
fn port_ranges(ports: &[u16]) -> String {
    let mut ports = ports.to_vec();
    ports.sort_unstable();
    ports.dedup();
    let ranges: Vec<String> = ports
        .chunk_by(|a, b| a + 1 == *b)
        .map(|range| match range {
            [port] => port.to_string(),
            _ => format!("{}-{}", range[0], range[range.len() - 1]),
        })
        .collect();
    ranges.join(",")
}

/// `text` for an attribute in double quotes.
fn escape(text: &str) -> String {
    let mut escaped = String::with_capacity(text.len());
    for c in text.chars() {
        match c {
            '&' => escaped.push_str("&amp;"),
            '<' => escaped.push_str("&lt;"),
            '>' => escaped.push_str("&gt;"),
            '"' => escaped.push_str("&quot;"),
            // As they are, a parser would turn these into spaces.
            '\t' => escaped.push_str("&#9;"),
            '\n' => escaped.push_str("&#10;"),
            '\r' => escaped.push_str("&#13;"),
            // XML has no way to write the other control characters.
            c => escaped.push_str(&printable(c.encode_utf8(&mut [0; 4]))),
        }
    }
    escaped
}

#[cfg(test)]
mod tests {
    use super::super::tests::{example, example_time};
    use super::*;
    use roxmltree::Document;
    use std::time::Duration;

    fn scan(method: ScanMethod) -> ScanInfo {
        ScanInfo {
            command: "rustscan -a a.example -- --script \"a&b\"".to_owned(),
            method,
            ports: vec![443, 22, 80, 81, 82],
            addresses: 3,
            started: example_time() - Duration::from_secs(2),
            finished: example_time() + Duration::from_millis(500),
        }
    }

    #[test]
    fn document_has_the_hosts_and_their_ports() {
        let names = ["a.example", "<b>&\"c"];
        let results = [
            example("192.0.2.1", 22, &names),
            PortResult {
                state: PortState::Closed,
                ..example("192.0.2.1", 80, &names)
            },
            example("2001:db8::1", 443, &[]),
        ];
        let xml = document(&scan(ScanMethod::Connect), &results);

        let xml = Document::parse(&xml).unwrap();
        let values = |tag: &str, attribute: &str| -> Vec<String> {
            xml.descendants()
                .filter(|node| node.has_tag_name(tag))
                .map(|node| node.attribute(attribute).unwrap().to_owned())
                .collect()
        };
        assert_eq!(values("nmaprun", "scanner"), ["rustscan"]);
        assert_eq!(values("nmaprun", "start"), ["1798234198"]);
        assert_eq!(values("nmaprun", "startstr"), ["Fri Dec 25 21:29:58 2026"]);
        assert_eq!(
            values("nmaprun", "args"),
            ["rustscan -a a.example -- --script \"a&b\""]
        );
        assert_eq!(values("scaninfo", "services"), ["22,80-82,443"]);
        assert_eq!(values("address", "addr"), ["192.0.2.1", "2001:db8::1"]);
        assert_eq!(values("address", "addrtype"), ["ipv4", "ipv6"]);
        assert_eq!(values("hostname", "name"), names);
        assert_eq!(values("port", "portid"), ["22", "80", "443"]);
        assert_eq!(values("state", "state"), ["open", "closed", "open"]);
        assert_eq!(
            values("state", "reason"),
            ["syn-ack", "conn-refused", "syn-ack"]
        );
        assert_eq!(values("finished", "elapsed"), ["2.50"]);
        assert_eq!(values("hosts", "up"), ["2"]);
    }

    #[test]
    fn a_scan_without_results_is_a_document_too() {
        let xml = document(&scan(ScanMethod::Udp), &[]);
        let xml = Document::parse(&xml).unwrap();
        assert!(!xml.descendants().any(|node| node.has_tag_name("host")));
        assert!(xml.descendants().any(|node| node.has_tag_name("finished")));
    }

    #[test]
    fn any_text_survives_or_is_replaced() {
        let text = "\0 \u{1b}[0m \t\r\n ]]> <!-- &amp; ' \" \u{ffff} é";
        let xml = format!("<a b=\"{}\"/>", escape(text));
        let xml = Document::parse(&xml).unwrap();
        assert_eq!(
            xml.root_element().attribute("b"),
            Some("\u{fffd} \u{fffd}[0m \t\r\n ]]> <!-- &amp; ' \" \u{fffd} é")
        );
    }

    #[test]
    fn port_ranges_are_short() {
        let all: Vec<u16> = (1..=65535).rev().collect();
        assert_eq!(port_ranges(&all), "1-65535");
        assert_eq!(port_ranges(&[]), "");
        assert_eq!(port_ranges(&[3, 1, 2, 9, 9, 65535]), "1-3,9,65535");
    }
}
