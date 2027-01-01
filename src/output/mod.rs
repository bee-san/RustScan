//! The results of a port scan as JSON lines, CSV and XML.
//!
//! Every format is written from the same [`PortResult`]. The user guide, which
//! also describes the fields, is `docs/saving-results.md`.
//!
//! ## Adding a field
//!
//! 1. Add it to [`PortResult`]. JSON then has it, under the same name.
//! 2. Add a column to the end of the list in `csv.rs`. A test fails if one is
//!    missing.
//! 3. Write it in `xml.rs` if Nmap's format has a place for it.
//! 4. Describe it in the user guide.
//!
//! Text that can come from the network goes through [`printable`] first.

mod csv;
mod file;
mod xml;

pub use csv::{header as csv_header, host_line as csv_host_line, line as csv_line, ExtraColumns};
pub use file::ResultFile;
pub use xml::document as xml_document;

use crate::scanner::{PortStatus, ScanMethod, Scanner};
use serde::Serializer;
use serde_derive::Serialize;
use std::convert::TryFrom;
use std::net::IpAddr;
use std::time::SystemTime;

/// What the scan found out about one port.
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
#[non_exhaustive]
pub struct PortResult {
    /// The address that was scanned.
    pub ip: IpAddr,
    /// The host names that the user gave for this address. Empty if there was
    /// only the address.
    pub hostnames: Vec<String>,
    pub port: u16,
    pub protocol: Protocol,
    pub state: PortState,
    /// When the answer came. In JSON and CSV, this is in UTC with
    /// milliseconds, such as `2026-12-25T21:30:00.123Z`.
    #[serde(serialize_with = "serialize_time")]
    pub time: SystemTime,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize)]
#[serde(rename_all = "lowercase")]
pub enum Protocol {
    Tcp,
    Udp,
}

impl Protocol {
    pub fn name(self) -> &'static str {
        match self {
            Self::Tcp => "tcp",
            Self::Udp => "udp",
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize)]
#[serde(rename_all = "lowercase")]
#[non_exhaustive]
pub enum PortState {
    Open,
    /// The host refused the connection. Only there with `--closed`.
    Closed,
}

impl PortState {
    pub fn name(self) -> &'static str {
        match self {
            Self::Open => "open",
            Self::Closed => "closed",
        }
    }
}

impl PortResult {
    /// The result for a port that just answered. `names` are the host names
    /// that the user gave for its address.
    pub fn now<'n>(
        status: PortStatus,
        protocol: Protocol,
        names: impl IntoIterator<Item = &'n str>,
    ) -> Self {
        let (socket, state) = match status {
            PortStatus::Open(socket) => (socket, PortState::Open),
            PortStatus::Closed(socket) => (socket, PortState::Closed),
        };
        Self {
            ip: socket.ip(),
            hostnames: host_names(names),
            port: socket.port(),
            protocol,
            state,
            time: SystemTime::now(),
        }
    }

    /// The result as one line of JSON, without the line break.
    pub fn json_line(&self) -> String {
        serde_json::to_string(self).expect("results have only text keys")
    }
}

/// The names that the user gave, made safe for every format: without spaces
/// (formats without lists have one between two names) and without anything
/// that could control a terminal.
fn host_names<'n>(names: impl IntoIterator<Item = &'n str>) -> Vec<String> {
    names
        .into_iter()
        .map(|name| printable(name).replace(' ', "\u{fffd}"))
        .collect()
}

/// A host as a whole, rather than one of its ports: a host that answered host
/// discovery but had no open ports, one that host discovery skipped, one that
/// is behind a CDN or WAF and was only scanned on ports 80 and 443, or one
/// that was stopped after too many open ports.
///
/// These have no `port` and no `protocol`. In CSV, those two cells are empty.
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
#[non_exhaustive]
pub struct HostResult {
    /// The address that was probed.
    pub ip: IpAddr,
    /// The host names that the user gave for this address. Empty if there was
    /// only the address.
    pub hostnames: Vec<String>,
    pub state: HostState,
    /// The CDN or WAF the host is behind, for a host whose state is
    /// [`HostState::Limited`]. Left out of the JSON when there is none.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub cdn: Option<String>,
    /// How many open ports were found when the scan of this host was stopped,
    /// for a host whose state is [`HostState::Stopped`]. Left out of the JSON
    /// when there is none.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub stopped_after: Option<usize>,
    /// When host discovery found the host, or gave up on it. In JSON and CSV,
    /// in UTC with milliseconds, such as `2026-12-25T21:30:00.123Z`.
    #[serde(serialize_with = "serialize_time")]
    pub time: SystemTime,
}

/// What a host record says about a host, for a [`HostResult`].
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize)]
#[serde(rename_all = "lowercase")]
#[non_exhaustive]
pub enum HostState {
    /// A host discovery probe proved that the host is up. It was scanned and
    /// no open port was found (no result for a port of this host is in the
    /// output).
    Up,
    /// No host discovery probe answered, so the host was not scanned. A host
    /// behind a firewall that drops the probes looks like this too.
    Skipped,
    /// The host is behind a CDN or WAF: only ports 80 and 443 (of the ports
    /// the user named) were scanned on it. Its `cdn` says which one.
    Limited,
    /// The host was stopped after `max_open_ports_per_host` open ports were
    /// found on it: the rest of its ports were not scanned. A firewall that
    /// answers on every port looks like this. Its `stopped_after` says how
    /// many open ports were found.
    Stopped,
}

impl HostState {
    pub fn name(self) -> &'static str {
        match self {
            Self::Up => "up",
            Self::Skipped => "skipped",
            Self::Limited => "limited",
            Self::Stopped => "stopped",
        }
    }
}

impl HostResult {
    /// The record for a host that just answered, or was just given up on.
    /// `names` are the host names that the user gave for its address.
    pub fn now<'n>(ip: IpAddr, state: HostState, names: impl IntoIterator<Item = &'n str>) -> Self {
        Self {
            ip,
            hostnames: host_names(names),
            state,
            cdn: None,
            stopped_after: None,
            time: SystemTime::now(),
        }
    }

    /// Adds the CDN or WAF that the host is behind.
    #[must_use]
    pub fn behind(mut self, cdn: &str) -> Self {
        self.cdn = Some(printable(cdn));
        self
    }

    /// Adds the number of open ports that were found when the scan of the
    /// host was stopped.
    #[must_use]
    pub fn stopped_after(mut self, open_ports: usize) -> Self {
        self.stopped_after = Some(open_ports);
        self
    }

    /// The record as one line of JSON, without the line break.
    pub fn json_line(&self) -> String {
        serde_json::to_string(self).expect("results have only text keys")
    }
}

/// What is true for the whole scan. Only XML has a place for this.
#[derive(Debug, Clone, PartialEq, Eq)]
#[non_exhaustive]
pub struct ScanInfo {
    /// The command line, without passwords.
    pub command: String,
    pub method: ScanMethod,
    /// The ports that were scanned on every address.
    pub ports: Vec<u16>,
    /// How many addresses were scanned.
    pub addresses: usize,
    pub started: SystemTime,
    pub finished: SystemTime,
}

impl ScanInfo {
    /// Describes a scan that starts now. Set `finished` when it has ended.
    pub fn start(scanner: &Scanner, addresses: usize, command: String) -> Self {
        let now = SystemTime::now();
        Self {
            command,
            method: scanner.method(),
            ports: scanner.ports(),
            addresses,
            started: now,
            finished: now,
        }
    }

    pub fn protocol(&self) -> Protocol {
        match self.method {
            ScanMethod::Udp => Protocol::Udp,
            ScanMethod::Connect | ScanMethod::Syn | ScanMethod::Proxy => Protocol::Tcp,
        }
    }
}

/// `text` with a `\u{fffd}` for each character that could control a terminal or
/// change how the text around it is shown, or that XML does not allow.
///
/// No real host name has these, but a list of names can come from anywhere, and
/// some DNS servers have an address for every name.
pub fn printable(text: &str) -> String {
    let is_unsafe = |c: char| {
        c.is_control()
            || matches!(c,
                // The direction of the text, and line breaks.
                '\u{200e}' | '\u{200f}' | '\u{2028}'..='\u{202e}' | '\u{2066}'..='\u{2069}'
                | '\u{fffe}' | '\u{ffff}')
    };
    text.replace(is_unsafe, "\u{fffd}")
}

fn timestamp(time: SystemTime) -> jiff::Timestamp {
    // Only fails for years that no clock shows.
    jiff::Timestamp::try_from(time).unwrap_or_default()
}

/// The time as in `2026-12-25T21:30:00.123Z`.
fn format_time(time: SystemTime) -> String {
    format!("{:.3}", timestamp(time))
}

fn serialize_time<S: Serializer>(time: &SystemTime, serializer: S) -> Result<S::Ok, S::Error> {
    serializer.serialize_str(&format_time(*time))
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::net::SocketAddr;
    use std::time::Duration;

    /// 25 December 2026, 21:30:00.123 UTC.
    pub(super) fn example_time() -> SystemTime {
        SystemTime::UNIX_EPOCH + Duration::from_millis(1_798_234_200_123)
    }

    /// An open TCP port.
    pub(super) fn example(ip: &str, port: u16, names: &[&str]) -> PortResult {
        let status = PortStatus::Open(SocketAddr::new(ip.parse().unwrap(), port));
        PortResult {
            time: example_time(),
            ..PortResult::now(status, Protocol::Tcp, names.iter().copied())
        }
    }

    #[test]
    fn json_has_all_fields() {
        assert_eq!(
            example("192.0.2.1", 80, &["a.example", "b.example"]).json_line(),
            r#"{"ip":"192.0.2.1","hostnames":["a.example","b.example"],"port":80,"protocol":"tcp","state":"open","time":"2026-12-25T21:30:00.123Z"}"#
        );

        let closed = PortResult {
            state: PortState::Closed,
            protocol: Protocol::Udp,
            ..example("2001:db8::1", 65535, &[])
        };
        assert_eq!(
            closed.json_line(),
            r#"{"ip":"2001:db8::1","hostnames":[],"port":65535,"protocol":"udp","state":"closed","time":"2026-12-25T21:30:00.123Z"}"#
        );
    }

    #[test]
    fn a_limited_host_record_names_the_cdn() {
        let limited = HostResult {
            time: example_time(),
            ..HostResult::now(
                "192.0.2.7".parse().unwrap(),
                HostState::Limited,
                ["web.example"].iter().copied(),
            )
            .behind("cloudflare")
        };
        assert_eq!(
            limited.json_line(),
            r#"{"ip":"192.0.2.7","hostnames":["web.example"],"state":"limited","cdn":"cloudflare","time":"2026-12-25T21:30:00.123Z"}"#
        );

        // A host record without a CDN has no `cdn` field at all.
        let up = HostResult {
            time: example_time(),
            ..HostResult::now(
                "192.0.2.8".parse().unwrap(),
                HostState::Up,
                [].iter().copied(),
            )
        };
        assert_eq!(
            up.json_line(),
            r#"{"ip":"192.0.2.8","hostnames":[],"state":"up","time":"2026-12-25T21:30:00.123Z"}"#
        );

        // A name can be anything the user wrote in their range file.
        let odd = limited.clone().behind("\u{1b}[31mred\u{7}");
        assert_eq!(odd.cdn.as_deref(), Some("\u{fffd}[31mred\u{fffd}"));
    }

    #[test]
    fn words_are_the_same_in_every_format() {
        for protocol in [Protocol::Tcp, Protocol::Udp] {
            assert_eq!(serde_json::to_value(protocol).unwrap(), protocol.name());
        }
        for state in [PortState::Open, PortState::Closed] {
            assert_eq!(serde_json::to_value(state).unwrap(), state.name());
        }
    }

    #[test]
    fn host_names_cannot_control_the_terminal() {
        let names = [
            "\u{1b}[31mred\u{7}",
            "\u{9b}2J",
            "a\nb\rc\0",
            "\u{202e}gpj.exe",
            "\u{ffff}",
            "a b",
        ];
        let result = example("192.0.2.1", 80, &names);
        assert_eq!(
            result.hostnames,
            [
                "\u{fffd}[31mred\u{fffd}",
                "\u{fffd}2J",
                "a\u{fffd}b\u{fffd}c\u{fffd}",
                "\u{fffd}gpj.exe",
                "\u{fffd}",
                "a\u{fffd}b"
            ]
        );
        for good in ["www.example.com", "bücher.example", "例え.テスト", "_a-b.1"] {
            assert_eq!(printable(good), good);
        }
    }
}
