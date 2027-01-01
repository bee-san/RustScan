//! Results in the format of Nmap's XML output (`-oX`), for programs that read it.
//!
//! The format is described at <https://nmap.org/book/nmap-dtd.html>.

use super::{printable, timestamp, HostResult, HostState, PortResult, PortState, ScanInfo};
use crate::scanner::ScanMethod;
use std::collections::{BTreeMap, BTreeSet};
use std::fmt::{Result, Write};
use std::net::IpAddr;
use std::time::SystemTime;

/// The version of Nmap's format that this follows.
const FORMAT_VERSION: &str = "1.05";

/// The whole document. All `results` of a host have to be next to each other.
/// `hosts` are the whole-host records: the hosts that host discovery skipped,
/// the hosts that answered it without an open port, and the hosts behind a
/// CDN or WAF that were only scanned on ports 80 and 443, with or without
/// port results.
pub fn document(scan: &ScanInfo, results: &[PortResult], hosts: &[HostResult]) -> String {
    let mut xml = String::new();
    write_document(&mut xml, scan, results, hosts).expect("writing to a string does not fail");
    xml
}

fn write_document(
    xml: &mut String,
    scan: &ScanInfo,
    results: &[PortResult],
    hosts: &[HostResult],
) -> Result {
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

    // Every host of the results, then every host without results, each in
    // address order. A host with results has no host record unless it is
    // behind a CDN: its results say that it is up.
    let mut with_results: BTreeMap<IpAddr, Vec<&PortResult>> = BTreeMap::new();
    for result in results {
        with_results.entry(result.ip).or_default().push(result);
    }
    let mut records: BTreeMap<IpAddr, &HostResult> = BTreeMap::new();
    for host in hosts {
        records.insert(host.ip, host);
    }
    let mut hosts_up = with_results.len();
    let mut hosts_down = 0;
    let limited = hosts
        .iter()
        .filter(|host| host.state == HostState::Limited)
        .count();
    let stopped = hosts
        .iter()
        .filter(|host| host.state == HostState::Stopped)
        .count();
    let ips: BTreeSet<IpAddr> = with_results.keys().chain(records.keys()).copied().collect();
    for ip in &ips {
        if let Some(ports) = with_results.get(ip) {
            write_host(xml, scan, ports, records.get(ip).copied())?;
        } else if let Some(host) = records.get(ip) {
            write_host_without_ports(xml, scan, host)?;
            match host.state {
                HostState::Up | HostState::Limited | HostState::Stopped => hosts_up += 1,
                HostState::Skipped => hosts_down += 1,
            }
        }
    }

    let skipped = if hosts_down == 0 {
        String::new()
    } else {
        format!(", {hosts_down} skipped by host discovery")
    };
    let cut_down = if limited == 0 {
        String::new()
    } else {
        format!(", {limited} cut down by a CDN")
    };
    let stopped_early = if stopped == 0 {
        String::new()
    } else {
        let open_ports = hosts
            .iter()
            .find_map(|host| host.stopped_after)
            .unwrap_or_default();
        format!(", {stopped} stopped after {open_ports} open ports")
    };
    let elapsed = scan.finished.duration_since(scan.started);
    writeln!(
        xml,
        r#"<runstats>
<finished time="{}" timestr="{}" elapsed="{:.2}" summary="{} addresses scanned, {} with results{skipped}{cut_down}{stopped_early}" exit="success"/>
<hosts up="{hosts_up}" down="{hosts_down}" total="{}"/>
</runstats>
</nmaprun>"#,
        seconds(scan.finished),
        date(scan.finished),
        elapsed.unwrap_or_default().as_secs_f64(),
        scan.addresses,
        with_results.len(),
        hosts_up + hosts_down,
    )
}

/// Writes one host that has port results. `results` has at least one port.
/// `record` is there when the host is behind a CDN or WAF.
fn write_host(
    xml: &mut String,
    scan: &ScanInfo,
    results: &[&PortResult],
    record: Option<&HostResult>,
) -> Result {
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
    writeln!(xml, "</ports>")?;
    if let Some(record) = record {
        match record.state {
            HostState::Limited => write_cdn_script(xml, record)?,
            HostState::Stopped => write_stopped_script(xml, record)?,
            HostState::Up | HostState::Skipped => {}
        }
    }
    writeln!(xml, "</host>")
}

/// Writes one host that has no port results: host discovery found it up,
/// skipped it, or it is behind a CDN and nothing was open on ports 80 and
/// 443. Nmap's format calls a host that no probe proved "down", and `reason`
/// says how that was found out.
fn write_host_without_ports(xml: &mut String, scan: &ScanInfo, host: &HostResult) -> Result {
    let (state, reason) = match host.state {
        HostState::Up => ("up", "host-discovery"),
        HostState::Skipped => ("down", "no-response"),
        HostState::Limited => ("up", "cdn-limited"),
        HostState::Stopped => ("up", "stopped-after-open-ports"),
    };
    writeln!(
        xml,
        r#"<host starttime="{}" endtime="{}">
<status state="{state}" reason="{reason}" reason_ttl="0"/>
<address addr="{}" addrtype="{}"/>
<hostnames>"#,
        seconds(scan.started),
        seconds(host.time),
        host.ip,
        if host.ip.is_ipv4() { "ipv4" } else { "ipv6" },
    )?;
    for name in &host.hostnames {
        writeln!(xml, r#"<hostname name="{}" type="user"/>"#, escape(name))?;
    }
    writeln!(xml, "</hostnames>")?;
    // A host that host discovery skipped was not scanned, so it has no
    // `<ports>`; one that was scanned and had no open ports has an empty one.
    if host.state != HostState::Skipped {
        writeln!(xml, "<ports/>")?;
    }
    match host.state {
        HostState::Limited => write_cdn_script(xml, host)?,
        HostState::Stopped => write_stopped_script(xml, host)?,
        HostState::Up | HostState::Skipped => {}
    }
    writeln!(xml, "</host>")
}

/// Says, where Nmap's format has what a host's scripts found, which CDN or
/// WAF the host is behind.
fn write_cdn_script(xml: &mut String, host: &HostResult) -> Result {
    if let Some(cdn) = &host.cdn {
        writeln!(
            xml,
            r#"<hostscript><script id="cdn" output="{}"/></hostscript>"#,
            escape(cdn)
        )?;
    }
    Ok(())
}

/// Says, where Nmap's format has what a host's scripts found, that the scan
/// of this host was stopped after too many open ports.
fn write_stopped_script(xml: &mut String, host: &HostResult) -> Result {
    if let Some(open_ports) = host.stopped_after {
        writeln!(
            xml,
            r#"<hostscript><script id="stopped" output="stopped after {open_ports} open ports, probably a firewall that answers on all ports"/></hostscript>"#
        )?;
    }
    Ok(())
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
        let xml = document(&scan(ScanMethod::Connect), &results, &[]);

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
        let xml = document(&scan(ScanMethod::Udp), &[], &[]);
        let xml = Document::parse(&xml).unwrap();
        assert!(!xml.descendants().any(|node| node.has_tag_name("host")));
        assert!(xml.descendants().any(|node| node.has_tag_name("finished")));
    }

    #[test]
    fn hosts_without_results_are_in_the_document() {
        let results = [
            example("192.0.2.1", 22, &["a.example"]),
            example("192.0.2.1", 80, &["a.example"]),
        ];
        let record = |ip: &str, state, names: &[&str]| HostResult {
            time: example_time(),
            ..HostResult::now(ip.parse().unwrap(), state, names.iter().copied())
        };
        let hosts = [
            record("192.0.2.7", HostState::Skipped, &["down.example"]),
            record("192.0.2.3", HostState::Up, &[]),
        ];
        let xml = document(&scan(ScanMethod::Connect), &results, &hosts);

        let xml = Document::parse(&xml).unwrap();
        let hosts: Vec<roxmltree::Node> = xml
            .descendants()
            .filter(|node| node.has_tag_name("host"))
            .collect();
        let get = |parent: roxmltree::Node, tag: &str, attribute: &str| {
            let node = parent.children().find(|node| node.has_tag_name(tag));
            node.unwrap().attribute(attribute).unwrap().to_owned()
        };
        // In address order, mixed with the hosts that have results.
        assert_eq!(
            hosts
                .iter()
                .map(|host| get(*host, "address", "addr"))
                .collect::<Vec<_>>(),
            ["192.0.2.1", "192.0.2.3", "192.0.2.7"]
        );
        // A host with results is up because of its ports.
        assert_eq!(get(hosts[0], "status", "state"), "up");
        assert_eq!(get(hosts[0], "status", "reason"), "syn-ack");
        // One that answered host discovery and had no open ports.
        assert_eq!(get(hosts[1], "status", "state"), "up");
        assert_eq!(get(hosts[1], "status", "reason"), "host-discovery");
        assert!(hosts[1].children().any(|node| node.has_tag_name("ports")));
        // One that host discovery skipped: Nmap's word for it is "down".
        assert_eq!(get(hosts[2], "status", "state"), "down");
        assert_eq!(get(hosts[2], "status", "reason"), "no-response");
        assert!(!hosts[2].children().any(|node| node.has_tag_name("ports")));
        let name = hosts[2]
            .descendants()
            .find(|node| node.has_tag_name("hostname"))
            .unwrap();
        assert_eq!(name.attribute("name"), Some("down.example"));

        // "3 addresses" are in the scan, 1 of them had results.
        let counts = xml
            .descendants()
            .find(|node| node.has_tag_name("hosts"))
            .unwrap();
        assert_eq!(counts.attribute("up"), Some("2"));
        assert_eq!(counts.attribute("down"), Some("1"));
        assert_eq!(counts.attribute("total"), Some("3"));
        let finished = xml
            .descendants()
            .find(|node| node.has_tag_name("finished"))
            .unwrap();
        assert_eq!(
            finished.attribute("summary"),
            Some("3 addresses scanned, 1 with results, 1 skipped by host discovery")
        );
    }

    #[test]
    fn hosts_cut_down_by_a_cdn_say_which_one() {
        let results = [example("192.0.2.1", 443, &["cdn.example"])];
        let record = |ip: &str, state: HostState, cdn: Option<&str>| {
            let host = HostResult {
                time: example_time(),
                ..HostResult::now(ip.parse().unwrap(), state, ["cdn.example"].iter().copied())
            };
            match cdn {
                Some(name) => host.behind(name),
                None => host,
            }
        };
        let hosts = [
            // A host behind a CDN that answered on 443, and one where nothing
            // was open on ports 80 and 443.
            record("192.0.2.1", HostState::Limited, Some("cloudflare")),
            record("192.0.2.2", HostState::Limited, Some("fastly")),
        ];
        let xml = document(&scan(ScanMethod::Connect), &results, &hosts);

        let xml = Document::parse(&xml).unwrap();
        let hosts: Vec<roxmltree::Node> = xml
            .descendants()
            .filter(|node| node.has_tag_name("host"))
            .collect();
        assert_eq!(hosts.len(), 2);
        let script = |host: roxmltree::Node| -> (String, String) {
            let node = host
                .descendants()
                .find(|node| node.has_tag_name("script"))
                .unwrap();
            (
                node.attribute("id").unwrap().to_owned(),
                node.attribute("output").unwrap().to_owned(),
            )
        };
        let status = |host: roxmltree::Node, attribute: &str| -> String {
            host.children()
                .find(|node| node.has_tag_name("status"))
                .unwrap()
                .attribute(attribute)
                .unwrap()
                .to_owned()
        };

        // The host with a port keeps its port and says which CDN it is behind.
        assert_eq!(status(hosts[0], "state"), "up");
        assert_eq!(status(hosts[0], "reason"), "syn-ack");
        assert_eq!(
            script(hosts[0]),
            ("cdn".to_owned(), "cloudflare".to_owned())
        );
        assert!(hosts[0].descendants().any(|node| node.has_tag_name("port")));

        // One with nothing open was still scanned: empty ports, and the
        // reason says why only two ports were scanned.
        assert_eq!(status(hosts[1], "state"), "up");
        assert_eq!(status(hosts[1], "reason"), "cdn-limited");
        assert_eq!(script(hosts[1]), ("cdn".to_owned(), "fastly".to_owned()));
        assert!(hosts[1]
            .descendants()
            .any(|node| node.has_tag_name("ports")));
        assert!(!hosts[1].descendants().any(|node| node.has_tag_name("port")));

        let finished = xml
            .descendants()
            .find(|node| node.has_tag_name("finished"))
            .unwrap();
        assert_eq!(
            finished.attribute("summary"),
            Some("3 addresses scanned, 1 with results, 2 cut down by a CDN")
        );
        let counts = xml
            .descendants()
            .find(|node| node.has_tag_name("hosts"))
            .unwrap();
        assert_eq!(counts.attribute("up"), Some("2"));
        assert_eq!(counts.attribute("down"), Some("0"));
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
