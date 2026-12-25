//! Reads the header of a script file: `key = value` lines in TOML, written as
//! comments near the top of the file.

use super::{command, services, NseCall, XmlOutput};
use crate::input::{parse_ranges, PortRanges};
use anyhow::{anyhow, Result};
use serde::de::{Deserializer, Error};
use serde::Deserialize as _;
use serde_derive::Deserialize;
use std::fs::File;
use std::io::Read;
use std::path::{Path, PathBuf};

/// How much of a file is read to find its header.
const HEADER_LIMIT: u64 = 64 * 1024;

/// What a comment starts with in Python, shell, Perl, Ruby and PowerShell
/// (`#`), Lua (`--`), JavaScript and PHP (`//`) and batch files (`::`, `rem`).
const COMMENT_MARKERS: [&str; 5] = ["#", "--", "//", "::", "rem "];

/// The header starts at the first comment that sets one of these.
const KEYS: [&str; 10] = [
    "tags",
    "developer",
    "port",
    "ports",
    "trigger_port",
    "service",
    "services",
    "ports_separator",
    "call_format",
    "timeout",
];

/// A script and the settings from its header.
#[derive(Debug, Clone, Default, Deserialize)]
pub struct ScriptFile {
    /// Full path of the script, or `None` for the built-in Nmap call.
    #[serde(skip)]
    pub path: Option<PathBuf>,
    pub tags: Option<Vec<String>>,
    pub developer: Option<Vec<String>>,
    /// Ports that trigger the script.
    #[serde(
        default,
        alias = "ports",
        alias = "trigger_port",
        deserialize_with = "deserialize_ports"
    )]
    pub port: Option<PortRanges>,
    /// Services whose usual ports trigger the script.
    #[serde(default, alias = "service", deserialize_with = "deserialize_services")]
    pub services: Vec<String>,
    /// What to put between the ports in `{{port}}`.
    pub ports_separator: Option<String>,
    /// The command to run.
    pub call_format: Option<String>,
    /// Seconds the script may run for; 0 means no limit.
    pub timeout: Option<u64>,
    /// Only set for the Nmap call of `--nse`.
    #[serde(skip)]
    pub nse: Option<NseCall>,
    /// Where to read what Nmap's scripts reported. Only set for an Nmap call
    /// of RustScan, with JSON output.
    #[serde(skip)]
    pub xml: Option<XmlOutput>,
}

impl ScriptFile {
    /// Whether this is one of RustScan's own Nmap calls, the default one or
    /// the one for `--nse`, and not a script of the user.
    pub fn is_nmap_call(&self) -> bool {
        self.path.is_none()
    }

    /// Reads the header of the script at `path`. Returns `None` for a file
    /// without one, such as a README.
    ///
    /// # Errors
    ///
    /// Returns an error if the file can't be read or its header is invalid.
    pub fn read(path: &Path) -> Result<Option<Self>> {
        let mut start = Vec::new();
        File::open(path)?
            .take(HEADER_LIMIT)
            .read_to_end(&mut start)?;

        let script = Self::parse(&String::from_utf8_lossy(&start))?;
        Ok(script.map(|script| Self {
            path: Some(path.to_owned()),
            call_format: script.call_format.map(command::for_this_system),
            ..script
        }))
    }

    fn parse(text: &str) -> Result<Option<Self>> {
        let Some((first_line, header)) = find_header(text) else {
            return Ok(None);
        };

        let script: Self = toml::from_str(&header).map_err(|error| {
            let start = error.span().map_or(0, |span| span.start);
            let line = first_line + header[..start].matches('\n').count();
            anyhow!(
                "line {line}: {} (the header is `key = value` lines, up to the first line that is not a comment)",
                error.message()
            )
        })?;

        let call_format = script
            .call_format
            .as_deref()
            .ok_or_else(|| anyhow!("the header has no `call_format`"))?;
        command::check_placeholders(call_format)?;

        Ok(Some(script))
    }

    /// A short name for messages.
    pub fn name(&self) -> String {
        self.path.as_ref().map_or_else(
            || "nmap".to_owned(),
            |path| {
                path.file_name()
                    .unwrap_or(path.as_os_str())
                    .to_string_lossy()
                    .into_owned()
            },
        )
    }

    /// The ports that trigger this script, from both `port` and `services`.
    /// Empty if any open port does.
    pub fn trigger_ports(&self) -> Vec<(u16, u16)> {
        let mut ranges = self.port.clone().map_or_else(Vec::new, |ports| ports.0);
        for service in &self.services {
            let ports = services::ports_of(service).unwrap_or_default();
            ranges.extend(ports.iter().map(|&port| (port, port)));
        }
        ranges
    }

    /// The open ports to run this script on.
    pub fn matching_ports(&self, open_ports: &[u16]) -> Vec<u16> {
        let trigger = self.trigger_ports();
        open_ports
            .iter()
            .copied()
            .filter(|port| {
                trigger.is_empty()
                    || trigger
                        .iter()
                        .any(|(start, end)| (start..=end).contains(&port))
            })
            .collect()
    }
}

/// Splits a comment into its marker and text.
fn split_comment(line: &str) -> Option<(&'static str, &str)> {
    COMMENT_MARKERS.iter().find_map(|&marker| {
        let start = line.get(..marker.len())?;
        start
            .eq_ignore_ascii_case(marker)
            .then(|| (marker, line[marker.len()..].trim()))
    })
}

fn sets_a_key(comment: &str) -> bool {
    comment
        .split_once('=')
        .is_some_and(|(key, _)| KEYS.contains(&key.trim()))
}

/// Finds the header and returns the number of its first line, and its text
/// without the comment markers.
///
/// Only blank lines and other comments may come before the header, apart from
/// the first line, which can be anything (a shebang, `<?php`, `@echo off`).
fn find_header(text: &str) -> Option<(usize, String)> {
    let lines: Vec<&str> = text.trim_start_matches('\u{feff}').lines().collect();

    let mut start = 0;
    let mut first_line_seen = false;
    let marker = loop {
        let line = *lines.get(start)?;
        let comment = split_comment(line);
        match comment {
            Some((marker, comment)) if sets_a_key(comment) => break marker,
            None if first_line_seen && !line.trim().is_empty() => return None,
            _ => {}
        }
        first_line_seen |= !line.trim().is_empty();
        start += 1;
    };

    let header: Vec<&str> = lines[start..]
        .iter()
        .map_while(|line| split_comment(line))
        .take_while(|(line_marker, _)| *line_marker == marker)
        .map(|(_, comment)| comment)
        .collect();
    Some((start + 1, header.join("\n")))
}

/// One value or a list of them, each a number or text.
#[derive(Deserialize)]
#[serde(untagged, expecting = "expected text, a number or a list of them")]
enum OneOrMany {
    Number(u16),
    Text(String),
    Many(Vec<OneOrMany>),
}

impl OneOrMany {
    /// The values, separated by commas.
    fn into_text(self) -> String {
        match self {
            Self::Number(number) => number.to_string(),
            Self::Text(text) => text,
            Self::Many(values) => values
                .into_iter()
                .map(Self::into_text)
                .collect::<Vec<_>>()
                .join(","),
        }
    }
}

/// Reads ports written as `80`, `"80,443,8000-8100"` or `["80", "443"]`.
pub(super) fn deserialize_ports<'de, D>(deserializer: D) -> Result<Option<PortRanges>, D::Error>
where
    D: Deserializer<'de>,
{
    let ports = OneOrMany::deserialize(deserializer)?.into_text();
    if ports.trim().is_empty() {
        return Ok(None);
    }
    parse_ranges(&ports).map(Some).map_err(D::Error::custom)
}

/// Reads services written as `"http"`, `"http,https"` or `["http", "https"]`.
fn deserialize_services<'de, D>(deserializer: D) -> Result<Vec<String>, D::Error>
where
    D: Deserializer<'de>,
{
    let services = OneOrMany::deserialize(deserializer)?.into_text();
    services
        .split(',')
        .map(str::trim)
        .filter(|service| !service.is_empty())
        .map(|service| {
            if services::ports_of(service).is_none() {
                return Err(D::Error::custom(format!(
                    "unknown service `{service}`, use `port` instead or one of: {}",
                    services::known_names()
                )));
            }
            Ok(service.to_ascii_lowercase())
        })
        .collect()
}

#[cfg(test)]
mod tests {
    use super::*;

    fn parse(text: &str) -> ScriptFile {
        ScriptFile::parse(text)
            .expect("valid header")
            .expect("a header")
    }

    fn parse_error(text: &str) -> String {
        ScriptFile::parse(text).unwrap_err().to_string()
    }

    #[test]
    fn literal_hash_characters_are_kept() {
        let script = parse(
            "#!/usr/bin/env python3\n\
             #tags = [\"C#\"]\n\
             #call_format = \"fixture {{ip}} {{port}} https://example.invalid/#section\"\n\n",
        );

        assert_eq!(script.tags, Some(vec!["C#".to_owned()]));
        assert_eq!(
            script.call_format.as_deref(),
            Some("fixture {{ip}} {{port}} https://example.invalid/#section")
        );
    }

    /// The example from the wiki that #513 used. Copied with the blank line
    /// above the shebang, it used to be dropped without a word.
    #[test]
    fn wiki_example_is_read_with_leading_blank_line_and_windows_line_ends() {
        let text = "\n#!/usr/bin/python3\n\
            #tags = [\"core_approved\", \"example\",]\n\
            #developer = [ \"example\", \"https://example.org\" ]\n\
            #trigger_port = \"80\"\n\
            #call_format = \"python3 {{script}} {{ip}} {{port}}\"\n\
            \n\
            # Scriptfile parser stops at the first blank line with parsing.\n\
            import sys\n";

        for text in [text.to_owned(), text.replace('\n', "\r\n")] {
            let script = parse(&text);
            assert_eq!(script.port, Some(PortRanges(vec![(80, 80)])));
            assert_eq!(
                script.call_format.as_deref(),
                Some("python3 {{script}} {{ip}} {{port}}")
            );
        }
    }

    #[test]
    fn other_comments_may_come_before_the_header() {
        let script = parse(
            "\u{feff}#!/usr/bin/env python3\n\
             # -*- coding: utf-8 -*-\n\
             # Prints titles.\n\
             \n\
             # tags = [\"http\"]\n\
             # call_format = \"x {{ip}}\"\n",
        );

        assert_eq!(script.tags, Some(vec!["http".to_owned()]));
    }

    #[test]
    fn header_works_in_languages_with_other_comments() {
        for (first_line, marker) in [
            ("#!/usr/bin/env lua", "-- "),
            ("<?php", "// "),
            ("@echo off", ":: "),
            ("@echo off", "REM "),
        ] {
            let script = parse(&format!(
                "{first_line}\n{marker}tags = [\"a\",\n{marker}  \"b\"]\n{marker}call_format = \"x {{{{ip}}}}\"\ncode()\n"
            ));

            assert_eq!(script.tags, Some(vec!["a".to_owned(), "b".to_owned()]));
        }
    }

    #[test]
    fn files_without_a_header_are_not_scripts() {
        for text in [
            "",
            "# My scripts\n\nSome notes.\n",
            "#!/bin/sh\necho hi\n#tags = [\"late\"]\n",
            "\u{0}\u{1}binary\u{fffd}",
        ] {
            assert!(ScriptFile::parse(text).unwrap().is_none(), "{:?}", text);
        }
    }

    #[test]
    fn errors_name_the_line_and_the_problem() {
        let error = parse_error("#!/bin/sh\n#call_format = \"x\"\n#tags = \"http\"\n");
        assert!(error.starts_with("line 3: "), "{}", error);
        assert!(error.contains("expected a sequence"), "{}", error);

        let error = parse_error("#!/bin/sh\n#call_format = \"x\"\n# Looks for titles.\n");
        assert!(error.starts_with("line 3: "), "{}", error);
        assert!(error.contains("first line that is not"), "{}", error);

        let error = parse_error("#!/bin/sh\n#tags = [\"http\"]\n");
        assert!(error.contains("no `call_format`"), "{}", error);

        let error = parse_error("#!/bin/sh\n#call_format = \"x {{target}}\"\n");
        assert!(error.contains("{{target}}"), "{}", error);
        assert!(error.contains("{{ip}}"), "{}", error);

        let error = parse_error("#!/bin/sh\n#call_format = \"x\"\n#services = [\"htpp\"]\n");
        assert!(error.contains("unknown service `htpp`"), "{}", error);

        let error = parse_error("#!/bin/sh\n#call_format = \"x\"\n#port = \"http\"\n");
        assert!(error.contains("`http`"), "{}", error);
    }

    #[test]
    fn ports_can_be_written_in_several_ways() {
        for (ports, expected) in [
            ("port = \"80\"", vec![(80, 80)]),
            ("port = 80", vec![(80, 80)]),
            ("trigger_port = \"80, 443\"", vec![(80, 80), (443, 443)]),
            ("ports = [\"80\", 443]", vec![(80, 80), (443, 443)]),
            ("ports = [\"8000-8100\"]", vec![(8000, 8100)]),
        ] {
            let script = parse(&format!("#{ports}\n#call_format = \"x\"\n"));
            assert_eq!(script.port, Some(PortRanges(expected)), "{}", ports);
        }

        let script = parse("#ports = []\n#call_format = \"x\"\n");
        assert_eq!(script.port, None);
    }

    #[test]
    fn scripts_run_on_the_open_ports_they_ask_for() {
        let open = [22, 80, 443, 8080];

        let any = parse("#call_format = \"x\"\n");
        assert_eq!(any.matching_ports(&open), open);

        let web = parse("#port = \"443,9000-9100\"\n#services = \"http\"\n#call_format = \"x\"\n");
        assert_eq!(web.matching_ports(&open), [80, 443, 8080]);
        assert!(web.matching_ports(&[22]).is_empty());
    }
}
