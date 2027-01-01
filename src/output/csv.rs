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

/// The columns that an option adds at the end of the CSV.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub struct ExtraColumns {
    /// `cdn`, for `--cdn-http-only`.
    pub cdn: bool,
    /// `stopped_after`, for `--max-open-ports-per-host`.
    pub stopped_after: bool,
}

/// The name of the column that only `--cdn-http-only` adds.
const CDN_COLUMN: &str = "cdn";
/// The name of the column that only `--max-open-ports-per-host` adds.
const STOPPED_AFTER_COLUMN: &str = "stopped_after";

/// The first line, without the line break. `extra` are the columns that
/// `--cdn-http-only` and `--max-open-ports-per-host` add at the end.
pub fn header(extra: ExtraColumns) -> String {
    let mut names = COLUMNS.map(|(name, _)| name).join(",");
    for (is_there, name) in [
        (extra.cdn, CDN_COLUMN),
        (extra.stopped_after, STOPPED_AFTER_COLUMN),
    ] {
        if is_there {
            names.push(',');
            names.push_str(name);
        }
    }
    names
}

/// The line for one result, without the line break.
pub fn line(result: &PortResult, extra: ExtraColumns) -> String {
    let mut cells: Vec<String> = COLUMNS
        .iter()
        .map(|(_, value)| cell(&value(result)))
        .collect();
    cells.resize(cells.len() + extra_count(extra), String::new());
    cells.join(",")
}

/// The line for a host as a whole, without the line break. A host has no port
/// and no protocol, so those two cells are empty.
pub fn host_line(host: &HostResult, extra: ExtraColumns) -> String {
    let mut cells = vec![
        cell(&host.ip.to_string()),
        // `HostResult::now` makes sure that no name has a space in it.
        cell(&host.hostnames.join(" ")),
        String::new(),
        String::new(),
        cell(host.state.name()),
        cell(&format_time(host.time)),
    ];
    if extra.cdn {
        cells.push(cell(host.cdn.as_deref().unwrap_or_default()));
    }
    if extra.stopped_after {
        cells.push(cell(
            &host
                .stopped_after
                .map(|count| count.to_string())
                .unwrap_or_default(),
        ));
    }
    cells.join(",")
}

/// How many columns the options add at the end.
fn extra_count(extra: ExtraColumns) -> usize {
    usize::from(extra.cdn) + usize::from(extra.stopped_after)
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
    use super::super::tests::{example, example_time};
    use super::*;

    /// Only the `cdn` column, as `--cdn-http-only` asks for.
    const CDN: ExtraColumns = ExtraColumns {
        cdn: true,
        stopped_after: false,
    };
    /// Only the `stopped_after` column, as `--max-open-ports-per-host` asks
    /// for.
    const STOPPED: ExtraColumns = ExtraColumns {
        cdn: false,
        stopped_after: true,
    };
    /// Both columns, as both options together ask for.
    const BOTH: ExtraColumns = ExtraColumns {
        cdn: true,
        stopped_after: true,
    };
    /// No extra column at all.
    const NONE: ExtraColumns = ExtraColumns {
        cdn: false,
        stopped_after: false,
    };

    #[test]
    fn lines_match_the_header() {
        assert_eq!(header(NONE), "ip,hostnames,port,protocol,state,time");
        assert_eq!(header(CDN), "ip,hostnames,port,protocol,state,time,cdn");
        assert_eq!(
            header(STOPPED),
            "ip,hostnames,port,protocol,state,time,stopped_after"
        );
        assert_eq!(
            header(BOTH),
            "ip,hostnames,port,protocol,state,time,cdn,stopped_after"
        );
        for extra in [NONE, CDN, STOPPED, BOTH] {
            let row = line(
                &example("192.0.2.1", 80, &["a.example", "b.example"]),
                extra,
            );
            let mut expected =
                String::from("192.0.2.1,a.example b.example,80,tcp,open,2026-12-25T21:30:00.123Z");
            for is_there in [extra.cdn, extra.stopped_after] {
                if is_there {
                    expected.push(',');
                }
            }
            assert_eq!(row, expected);
            assert_eq!(
                row.split(',').count(),
                header(extra).split(',').count(),
                "{extra:?}"
            );

            let row = line(&example("2001:db8::1", 443, &[]), extra);
            let expected = match extra {
                NONE => "2001:db8::1,,443,tcp,open,2026-12-25T21:30:00.123Z",
                CDN => "2001:db8::1,,443,tcp,open,2026-12-25T21:30:00.123Z,",
                STOPPED => "2001:db8::1,,443,tcp,open,2026-12-25T21:30:00.123Z,",
                _ => "2001:db8::1,,443,tcp,open,2026-12-25T21:30:00.123Z,,",
            };
            assert_eq!(row, expected);
        }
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
        use super::super::HostState;
        let host = HostResult {
            time: example_time(),
            ..HostResult::now(
                "192.0.2.7".parse().unwrap(),
                HostState::Skipped,
                ["web.example"].iter().copied(),
            )
        };
        let line = host_line(&host, NONE);
        assert_eq!(
            line,
            "192.0.2.7,web.example,,,skipped,2026-12-25T21:30:00.123Z"
        );
        assert_eq!(line.split(',').count(), header(NONE).split(',').count());

        // A host that was cut down to ports 80 and 443 says which CDN or WAF
        // it is behind, in the last column.
        let limited = HostResult {
            time: example_time(),
            ..HostResult::now(
                "192.0.2.8".parse().unwrap(),
                HostState::Limited,
                ["cdn.example"].iter().copied(),
            )
            .behind("test cdn")
        };
        let line = host_line(&limited, CDN);
        assert_eq!(
            line,
            "192.0.2.8,cdn.example,,,limited,2026-12-25T21:30:00.123Z,test cdn"
        );
        assert_eq!(line.split(',').count(), header(CDN).split(',').count());
        // Without the option's column, the name has nowhere to go.
        assert_eq!(
            host_line(&limited, NONE),
            "192.0.2.8,cdn.example,,,limited,2026-12-25T21:30:00.123Z"
        );

        // A host that was stopped after too many open ports says after how
        // many, in the column of its own option.
        let stopped = HostResult {
            time: example_time(),
            ..HostResult::now(
                "192.0.2.9".parse().unwrap(),
                HostState::Stopped,
                [].iter().copied(),
            )
            .stopped_after(100)
        };
        assert_eq!(
            host_line(&stopped, STOPPED),
            "192.0.2.9,,,,stopped,2026-12-25T21:30:00.123Z,100"
        );
        assert_eq!(
            host_line(&stopped, BOTH),
            "192.0.2.9,,,,stopped,2026-12-25T21:30:00.123Z,,100"
        );
        // With both options, every host line still has a cell for each column.
        for extra in [NONE, CDN, STOPPED, BOTH] {
            for host in [&limited, &stopped, &host] {
                assert_eq!(
                    host_line(host, extra).split(',').count(),
                    header(extra).split(',').count(),
                    "{host:?} {extra:?}"
                );
            }
        }

        // Every field of a host record has a column of the same name.
        let json = serde_json::to_value(&limited).unwrap();
        let columns_text = header(CDN);
        let columns: Vec<&str> = columns_text.split(',').collect();
        for key in json.as_object().unwrap().keys() {
            assert!(columns.contains(&key.as_str()), "{} has no column", key);
        }
        let json = serde_json::to_value(&stopped).unwrap();
        let columns_text = header(STOPPED);
        let columns: Vec<&str> = columns_text.split(',').collect();
        for key in json.as_object().unwrap().keys() {
            assert!(columns.contains(&key.as_str()), "{} has no column", key);
        }
        for state in [
            HostState::Up,
            HostState::Skipped,
            HostState::Limited,
            HostState::Stopped,
        ] {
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
