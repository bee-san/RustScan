//! Results as comma-separated values, as described in RFC 4180.

use super::{format_time, HostResult, PortResult};
use std::borrow::Cow;

type Column = (&'static str, fn(&PortResult) -> String);

/// The columns have the names of the fields in JSON. New ones go to the end,
/// because some programs count columns.
const COLUMNS: [Column; 6] = [
    ("ip", |result| result.ip.to_string()),
    // `PortResult::now` makes sure that no name has a space in it.
    ("hostnames", |result| result.hostnames.join(" ")),
    ("port", |result| result.port.to_string()),
    ("protocol", |result| result.protocol.name().to_owned()),
    ("state", |result| result.state.name().to_owned()),
    ("time", |result| format_time(result.time)),
];

/// The first line, without the line break.
pub fn header() -> String {
    COLUMNS.map(|(name, _)| name).join(",")
}

/// The line for one result, without the line break.
pub fn line(result: &PortResult) -> String {
    COLUMNS.map(|(_, value)| cell(&value(result))).join(",")
}

/// The line for a host as a whole, without the line break. A host has no port
/// and no protocol, so those two cells are empty.
pub fn host_line(host: &HostResult) -> String {
    [
        cell(&host.ip.to_string()),
        // `HostResult::now` makes sure that no name has a space in it.
        cell(&host.hostnames.join(" ")),
        String::new(),
        String::new(),
        cell(host.state.name()),
        cell(&format_time(host.time)),
    ]
    .join(",")
}

/// `text` as a cell, in quotes if it needs them.
///
/// Spreadsheets take a cell that starts with one of these characters for a
/// formula, also inside quotes. With a `'` in front, it stays text.
fn cell(text: &str) -> String {
    let is_formula = text.starts_with(['=', '+', '-', '@', '\t', '\r', '＝', '＋', '－', '＠']);
    let text = if is_formula {
        Cow::Owned(format!("'{text}"))
    } else {
        Cow::Borrowed(text)
    };
    if text.contains([',', '"', '\n', '\r']) {
        format!("\"{}\"", text.replace('"', "\"\""))
    } else {
        text.into_owned()
    }
}

#[cfg(test)]
mod tests {
    use super::super::tests::example;
    use super::*;

    #[test]
    fn lines_match_the_header() {
        assert_eq!(header(), "ip,hostnames,port,protocol,state,time");
        assert_eq!(
            line(&example("192.0.2.1", 80, &["a.example", "b.example"])),
            "192.0.2.1,a.example b.example,80,tcp,open,2026-12-25T21:30:00.123Z"
        );
        assert_eq!(
            line(&example("2001:db8::1", 443, &[])),
            "2001:db8::1,,443,tcp,open,2026-12-25T21:30:00.123Z"
        );
    }

    #[test]
    fn there_is_a_column_for_every_field() {
        let json = serde_json::to_value(example("192.0.2.1", 80, &[])).unwrap();
        let mut fields: Vec<&String> = json.as_object().unwrap().keys().collect();
        let mut columns = COLUMNS.map(|(name, _)| name);
        fields.sort();
        columns.sort_unstable();
        assert_eq!(fields, columns);
    }

    #[test]
    fn a_host_line_has_a_cell_for_every_column() {
        use super::super::tests::example_time;
        use super::super::HostState;
        let host = HostResult {
            time: example_time(),
            ..HostResult::now(
                "192.0.2.7".parse().unwrap(),
                HostState::Skipped,
                ["web.example"].iter().copied(),
            )
        };
        let line = host_line(&host);
        assert_eq!(
            line,
            "192.0.2.7,web.example,,,skipped,2026-12-25T21:30:00.123Z"
        );
        assert_eq!(line.split(',').count(), header().split(',').count());

        // Every field of a host record has a column of the same name.
        let json = serde_json::to_value(&host).unwrap();
        let columns_text = header();
        let columns: Vec<&str> = columns_text.split(',').collect();
        for key in json.as_object().unwrap().keys() {
            assert!(columns.contains(&key.as_str()), "{} has no column", key);
        }
        for state in [HostState::Up, HostState::Skipped] {
            assert_eq!(serde_json::to_value(state).unwrap(), state.name());
        }
    }

    #[test]
    fn cells_are_quoted_and_are_never_formulas() {
        for (text, expected) in [
            ("a.example", "a.example"),
            ("a-b=c", "a-b=c"),
            ("a,b", "\"a,b\""),
            ("say \"hi\"", "\"say \"\"hi\"\"\""),
            ("two\nlines", "\"two\nlines\""),
            ("=1+2", "'=1+2"),
            ("+1", "'+1"),
            ("-1", "'-1"),
            ("@SUM(A1)", "'@SUM(A1)"),
            ("\t=1", "'\t=1"),
            ("=a,\"b\"", "\"'=a,\"\"b\"\"\""),
        ] {
            assert_eq!(cell(text), expected);
        }
    }
}
