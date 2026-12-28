//! Runs nuclei's HTTP templates on the open ports, for `--nuclei`. The user
//! guide is `docs/nuclei.md`.
//!
//! This is a part of the format. A template that uses anything else is skipped
//! as a whole, because leaving out one matcher gives false findings. Defaults
//! are those of nuclei 3.11.

mod dsl;
mod regex;
mod tls;

use self::regex::{compile, compile_rust};
use self::tls::tls_connector;

use super::{Host, ScriptResult};
use crate::output::printable;
use ::regex::bytes::Regex;
use anyhow::{anyhow, ensure, Context, Result};
use futures::stream::{self, StreamExt};
use itertools::Itertools;
use log::debug;
use serde_derive::{Deserialize, Serialize};
use std::borrow::Cow;
use std::cell::{Cell, RefCell};
use std::collections::{BTreeMap, BTreeSet};
use std::convert::TryFrom;
use std::net::{IpAddr, SocketAddr};
use std::path::{Path, PathBuf};
use std::time::{Duration, Instant};
use std::{fmt::Write, fs, io};
use tokio::io::{AsyncBufRead, AsyncBufReadExt, AsyncRead, AsyncReadExt, AsyncWrite};
use tokio::io::{AsyncWriteExt, BufReader};
use tokio::net::TcpStream;
use tokio_rustls::rustls::pki_types::ServerName;
use tokio_rustls::TlsConnector;

/// For one request, from connecting to the end of the answer.
const TIMEOUT: Duration = Duration::from_secs(10);
/// For each host. `leave_room_for_scripts` keeps 8 files for each of them.
const REQUESTS_AT_ONCE: usize = 8;
/// A port is given up after this many failed requests in a row.
const MAX_FAILURES: usize = 30;
/// How many reasons for skipping templates are shown.
const MAX_NEEDS: usize = 5;
const MAX_HEAD: u64 = 64 * 1024;
const COMPRESSED: &str = "the answer is compressed, which RustScan did not ask for";
/// The rest of a longer body is not looked at.
const MAX_BODY: usize = 10 * 1024 * 1024;
/// Of one finding, in bytes. A server chooses what is extracted, and findings
/// are kept until the end.
const MAX_EXTRACTED: usize = 16 * 1024;

#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields)]
struct Template {
    id: String,
    info: Info,
    #[serde(alias = "requests")]
    http: Vec<Request>,
}

#[derive(Debug, Deserialize)]
struct Info {
    name: String,
    #[serde(default)]
    severity: String,
    #[serde(default, deserialize_with = "tags")]
    tags: Vec<String>,
}

/// `tags` is a list or a comma-separated string.
fn tags<'de, D>(deserializer: D) -> Result<Vec<String>, D::Error>
where
    D: serde::Deserializer<'de>,
{
    #[derive(Deserialize)]
    #[serde(untagged)]
    enum Tags {
        List(Vec<String>),
        Text(String),
    }
    Ok(
        match <Tags as serde::Deserialize>::deserialize(deserializer)? {
            Tags::List(tags) => tags,
            Tags::Text(text) => text
                .split(',')
                .map(str::trim)
                .filter(|tag| !tag.is_empty())
                .map(str::to_owned)
                .collect(),
        },
    )
}

#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields, rename_all = "kebab-case")]
struct Request {
    #[serde(default)]
    method: String,
    #[serde(default)]
    path: Vec<String>,
    /// Whole requests, sent as written. A template uses `path` or `raw`.
    #[serde(default)]
    raw: Vec<String>,
    /// `raw`, parsed and checked.
    #[serde(skip)]
    raw_requests: Vec<RawRequest>,
    #[serde(default)]
    headers: BTreeMap<String, String>,
    #[serde(default)]
    body: String,
    #[serde(default)]
    matchers: Vec<Matcher>,
    #[serde(default)]
    matchers_condition: Condition,
    #[serde(default)]
    extractors: Vec<Extractor>,
    #[serde(default)]
    stop_at_first_match: bool,
}

#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields, rename_all = "kebab-case")]
struct Matcher {
    #[serde(rename = "type")]
    kind: Kind,
    name: Option<String>,
    #[serde(default)]
    status: Vec<u16>,
    #[serde(default)]
    size: Vec<usize>,
    #[serde(default)]
    words: Vec<String>,
    #[serde(default)]
    regex: Vec<String>,
    #[serde(default)]
    part: Part,
    #[serde(default)]
    condition: Condition,
    #[serde(default)]
    negative: bool,
    #[serde(default)]
    case_insensitive: bool,
    #[serde(default)]
    dsl: Vec<String>,
    /// `words` or `regex`.
    #[serde(skip)]
    patterns: Vec<Regex>,
    #[serde(skip)]
    exprs: Vec<dsl::Expr>,
}

#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields)]
struct Extractor {
    #[serde(rename = "type")]
    kind: Kind,
    #[serde(rename = "name")]
    _name: Option<String>,
    #[serde(default)]
    regex: Vec<String>,
    #[serde(default)]
    dsl: Vec<String>,
    #[serde(default)]
    group: usize,
    #[serde(default)]
    part: Part,
    #[serde(skip)]
    patterns: Vec<Regex>,
    #[serde(skip)]
    exprs: Vec<dsl::Expr>,
}

#[derive(Debug, Deserialize, Clone, Copy, PartialEq)]
#[serde(rename_all = "lowercase")]
enum Kind {
    Status,
    Size,
    Word,
    Regex,
    Dsl,
}

#[derive(Debug, Deserialize, Clone, Copy, Default)]
#[serde(rename_all = "lowercase")]
enum Condition {
    And,
    #[default]
    Or,
}

#[derive(Debug, Deserialize, Clone, Copy, Default)]
#[serde(rename_all = "lowercase")]
enum Part {
    #[default]
    Body,
    #[serde(alias = "all_headers")]
    Header,
    /// The body and then the headers.
    All,
    /// The headers and then the body.
    Response,
}

/// What a template found.
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct NucleiFinding {
    /// The template's ID.
    pub id: String,
    pub name: String,
    pub severity: String,
    pub url: String,
    /// The names of the matchers that matched, if they have any and one is
    /// enough.
    pub matchers: Vec<String>,
    pub extracted: Vec<String>,
}

/// The templates that `--nuclei` runs.
#[derive(Debug, Default)]
pub struct NucleiTemplates {
    templates: Vec<Template>,
    /// How many templates were skipped for each thing they need.
    skipped: BTreeMap<String, usize>,
}

impl NucleiTemplates {
    /// Reads a template, or all those in a folder and the folders in it.
    ///
    /// # Errors
    ///
    /// Returns an error if `path` can't be read or has no template that can run.
    pub fn load(path: &Path) -> Result<Self> {
        let mut files = Vec::new();
        if path.is_dir() {
            find_templates(path, &mut files).with_context(|| path.display().to_string())?;
            files.sort();
        } else {
            files.push(path.to_owned());
        }

        let mut loaded = Self::default();
        for file in files {
            let text = fs::read_to_string(&file).with_context(|| file.display().to_string())?;
            match Template::parse(&text) {
                Ok(template) => loaded.templates.push(template),
                Err(need) => {
                    debug!("Skipping {}: needs {need}", file.display());
                    *loaded.skipped.entry(need).or_default() += 1;
                }
            }
        }
        ensure!(!loaded.templates.is_empty(), "{}", loaded.summary());
        Ok(loaded)
    }

    /// How many templates will run, and what the others need.
    pub fn summary(&self) -> String {
        let run = self.templates.len();
        let skipped: usize = self.skipped.values().sum();
        let mut text = format!("nuclei: {run} templates will run, {skipped} skipped");
        let needs = self
            .skipped
            .iter()
            .sorted_by_key(|(_, count)| usize::MAX - **count);
        let needs = needs.map(|(need, count)| format!("{} ({count})", printable(need)));
        let needs: Vec<_> = needs.take(MAX_NEEDS + 1).collect();
        if !needs.is_empty() {
            let _ = write!(
                text,
                " because they need {}",
                needs.iter().take(MAX_NEEDS).join(", ")
            );
        }
        if needs.len() > MAX_NEEDS {
            text.push_str(" and other things");
        }
        text
    }

    /// Runs the templates on the open ports of `host` that speak HTTP.
    pub(super) fn run(&self, host: &Host) -> ScriptResult {
        let start = Instant::now();
        let mut result = ScriptResult {
            script: "nuclei".to_owned(),
            ..ScriptResult::default()
        };
        let runtime = tokio::runtime::Builder::new_current_thread()
            .enable_io()
            .enable_time()
            .build();
        match runtime {
            Ok(runtime) => runtime.block_on(self.run_on_ports(host, &mut result)),
            Err(error) => result.error = Some(error.to_string()),
        }
        result.duration_ms = u64::try_from(start.elapsed().as_millis()).unwrap_or(u64::MAX);
        result
    }

    async fn run_on_ports(&self, host: &Host, result: &mut ScriptResult) {
        let tls = tls_connector();
        let targets: Vec<Target> = stream::iter(&host.open_ports)
            .map(|port| Target::find(host, *port, &tls))
            .buffered(REQUESTS_AT_ONCE)
            .filter_map(|target| async { target })
            .collect()
            .await;

        let mut findings = Vec::new();
        let mut errors = Vec::new();
        for target in &targets {
            let found: Vec<_> = stream::iter(&self.templates)
                .map(|template| template.run(target))
                .buffered(REQUESTS_AT_ONCE)
                .collect()
                .await;
            findings.extend(found.into_iter().flatten());
            errors.extend(target.describe_failures());
            result.ports.push(target.address.port());
        }

        for finding in &findings {
            let _ = writeln!(result.stdout, "{}", printable(&finding.describe()));
        }
        let _ = writeln!(
            result.stdout,
            "Templates: {}, HTTP ports: {}, findings: {}",
            self.templates.len(),
            targets.len(),
            findings.len()
        );
        result.error = (!errors.is_empty()).then(|| errors.join("; "));
        result.nuclei = Some(findings);
    }
}

fn find_templates(folder: &Path, files: &mut Vec<PathBuf>) -> io::Result<()> {
    for entry in fs::read_dir(folder)? {
        let entry = entry?;
        let path = entry.path();
        // Links to folders are not followed, they could go round in circles.
        if entry.file_type()?.is_dir() {
            find_templates(&path, files)?;
        } else if path.extension().is_some_and(|e| e == "yaml" || e == "yml") {
            files.push(path);
        }
    }
    Ok(())
}

impl NucleiFinding {
    fn describe(&self) -> String {
        let mut text = format!("[{}] {}", self.severity, self.id);
        for name in &self.matchers {
            let _ = write!(text, ":{name}");
        }
        let _ = write!(text, " {}", self.url);
        if !self.extracted.is_empty() {
            let _ = write!(text, " {:?}", self.extracted);
        }
        text
    }
}

impl Template {
    /// Reads a template. The error is what it needs that is not supported.
    fn parse(text: &str) -> Result<Self, String> {
        let mut template: Self = serde_norway::from_str(text).map_err(|error| {
            let error = error.to_string();
            // As in "unknown field `raw`, expected one of ...".
            match error.split('`').nth(1) {
                Some(name) if error.contains(": unknown ") || error.starts_with("unknown ") => {
                    name.to_owned()
                }
                _ => "a valid HTTP template".to_owned(),
            }
        })?;
        if template.http.len() != 1 {
            return Err("several requests".to_owned());
        }
        template.http[0].prepare()?;
        Ok(template)
    }

    async fn run(&self, target: &Target<'_>) -> Vec<NucleiFinding> {
        let request = &self.http[0];
        let mut findings = Vec::new();
        let tags = self.info.tags.join(",");
        for send in request.sends() {
            let (response, url, path, method) = match send {
                Send::Path(path) => {
                    let Some(response) = target.send(request, path).await else {
                        continue;
                    };
                    let url = target.expand(path);
                    let path = url.strip_prefix(&target.base).unwrap_or(&url).to_owned();
                    (response, url, path, request.method.to_uppercase())
                }
                Send::Raw(raw) => {
                    let Some(response) = target.send_raw(raw).await else {
                        continue;
                    };
                    let url = target.url_for_raw(raw);
                    let path = url.strip_prefix(&target.base).unwrap_or(&url).to_owned();
                    (response, url, path, raw.method.clone())
                }
            };
            if response.is_compressed && request.reads_body() {
                target.failures.borrow_mut().push(COMPRESSED.to_owned());
                continue;
            }
            let vars = dsl::Vars {
                response: &response,
                target,
                template_id: &self.id,
                template_name: &self.info.name,
                severity: &self.info.severity,
                tags: &tags,
                path: &path,
                method: &method,
            };
            if let Some((matchers, extracted)) = request.evaluate(&response, &vars) {
                findings.push(NucleiFinding {
                    id: self.id.clone(),
                    name: self.info.name.clone(),
                    severity: self.info.severity.clone(),
                    url,
                    matchers,
                    extracted,
                });
                if request.stop_at_first_match {
                    break;
                }
            }
        }
        findings
    }
}

impl Request {
    /// The requests to send: each path, or each entry of `raw`.
    fn sends(&self) -> impl Iterator<Item = Send<'_>> + '_ {
        let paths = self.path.iter().map(|path| Send::Path(path));
        let raws = self.raw_requests.iter().map(Send::Raw);
        paths.chain(raws)
    }

    /// Checks what the types of the fields don't, and compiles the patterns.
    fn prepare(&mut self) -> Result<(), String> {
        if self.raw.is_empty() {
            for path in &self.path {
                let rest = path
                    .strip_prefix("{{BaseURL}}")
                    .or_else(|| path.strip_prefix("{{RootURL}}"));
                if !rest.is_some_and(|rest| rest.is_empty() || rest.starts_with(&['/', '?'][..])) {
                    return Err("another path than {{BaseURL}}/...".to_owned());
                }
            }
            if self.method.is_empty() || !self.method.chars().all(|c| c.is_ascii_alphabetic()) {
                return Err("a valid HTTP template".to_owned());
            }
        } else {
            if !self.path.is_empty() || !self.method.is_empty() {
                return Err("a valid HTTP template".to_owned());
            }
            for raw in &self.raw {
                self.raw_requests.push(RawRequest::parse(raw)?);
            }
        }
        let texts = self.path.iter().chain(self.headers.values());
        let raw_texts = self.raw_requests.iter().map(|raw| &raw.text);
        for text in texts.chain(raw_texts).chain(Some(&self.body)) {
            if VARIABLES
                .iter()
                .fold(text.clone(), |text, name| text.replace(name, ""))
                .contains("{{")
            {
                return Err("variables".to_owned());
            }
        }
        let mut headers = self.headers.iter().flat_map(|(name, value)| [name, value]);
        if headers.any(|text| text.contains(char::is_control)) {
            return Err("a valid HTTP template".to_owned());
        }
        // This is how nuclei sends it.
        if !self.body.contains("\r\n") {
            self.body = self.body.replace('\n', "\r\n");
        }

        for matcher in &mut self.matchers {
            matcher.prepare()?;
        }
        for extractor in &mut self.extractors {
            match extractor.kind {
                Kind::Regex => {
                    extractor.patterns = compile(&extractor.regex)?;
                    let has_group = |pattern: &Regex| extractor.group < pattern.captures_len();
                    if !extractor.patterns.iter().all(has_group) {
                        return Err("a valid HTTP template".to_owned());
                    }
                }
                Kind::Dsl => extractor.exprs = parse_dsl(&extractor.dsl)?,
                _ => return Err(format!("{:?} extractors", extractor.kind).to_lowercase()),
            }
        }
        Ok(())
    }

    /// If the result depends on more than the status and the headers.
    fn reads_body(&self) -> bool {
        let matchers = self.matchers.iter().filter(|m| m.kind != Kind::Status);
        let parts = matchers.map(|matcher| matcher.part);
        parts
            .chain(self.extractors.iter().map(|extractor| extractor.part))
            .any(|part| !matches!(part, Part::Header))
    }

    /// The names of the matchers and the extracted texts, if this is a finding.
    fn evaluate(
        &self,
        response: &Response,
        vars: &dsl::Vars<'_>,
    ) -> Option<(Vec<String>, Vec<String>)> {
        let results: Vec<bool> = self
            .matchers
            .iter()
            .map(|m| m.matches(response, vars))
            .collect();
        let mut extracted = BTreeSet::new();
        let mut room = MAX_EXTRACTED;
        for extractor in &self.extractors {
            extractor.extract(response, vars, &mut extracted, &mut room);
        }
        let is_match = if results.is_empty() {
            !extracted.is_empty()
        } else {
            self.matchers_condition.combine(results.iter().copied())
        };
        if !is_match {
            return None;
        }

        let names = match self.matchers_condition {
            Condition::And => Vec::new(),
            Condition::Or => (self.matchers.iter().zip(&results))
                .filter(|(_, is_match)| **is_match)
                .filter_map(|(matcher, _)| matcher.name.clone())
                .collect(),
        };
        Some((names, extracted.into_iter().collect()))
    }
}

/// What a request sends: a path, or a whole request from `raw:`.
enum Send<'a> {
    Path(&'a str),
    Raw(&'a RawRequest),
}

/// One request from `raw:`, parsed and checked.
#[derive(Debug, Clone)]
struct RawRequest {
    /// The method, for answers that have no body.
    method: String,
    /// The request line, headers and body, with variables still in them.
    text: String,
    /// What the request line asks for, for the finding's URL.
    target: String,
    timeout: Option<Duration>,
}

impl RawRequest {
    /// Reads one entry of `raw:`. The error is what it needs that is not
    /// supported.
    fn parse(raw: &str) -> Result<Self, String> {
        let text = raw.replace("\r\n", "\n");
        let mut lines = text.trim().lines().map(|line| line.trim_end());
        let mut timeout = None;
        let mut host_annotation = false;
        while let Some(line) = lines.clone().next() {
            let Some(rest) = line.trim().strip_prefix('@') else {
                break;
            };
            lines.next();
            let (name, value) = rest.split_once(':').ok_or(INVALID)?;
            let value = value.trim();
            match name.trim() {
                "timeout" => timeout = Some(parse_timeout(value)?),
                "Host" if matches!(value, "{{Hostname}}" | "{{BaseURL}}" | "{{RootURL}}") => {
                    host_annotation = true
                }
                "Host" => return Err("a raw request to another host".to_owned()),
                _ => return Err(INVALID.to_owned()),
            }
        }
        let first = lines.next().ok_or(INVALID)?;
        let mut words = first.split_whitespace();
        let (method, target, version) = match (words.next(), words.next(), words.next()) {
            (Some(method), Some(target), Some(version)) if words.next().is_none() => {
                (method, target, version)
            }
            _ => return Err(INVALID.to_owned()),
        };
        if !matches!(version, "HTTP/1.0" | "HTTP/1.1")
            || method.is_empty()
            || !method.chars().all(|c| c.is_ascii_alphabetic())
        {
            return Err(INVALID.to_owned());
        }
        if method == "CONNECT" {
            return Err("a CONNECT request".to_owned());
        }
        let absolute = target.starts_with("{{BaseURL}}") || target.starts_with("{{RootURL}}");
        if target.contains("://") && !absolute {
            return Err("a raw request to another host".to_owned());
        }
        let rest: Vec<_> = lines.collect();
        let blank = rest.iter().position(|line| line.is_empty());
        let (headers, body) = match blank {
            Some(at) => (&rest[..at], &rest[at + 1..]),
            None => (&rest[..], &[][..]),
        };
        for line in headers {
            let Some((name, _)) = line.split_once(':') else {
                return Err(INVALID.to_owned());
            };
            if name.is_empty() || name.contains(char::is_whitespace) {
                return Err(INVALID.to_owned());
            }
        }
        // A second request line would be a second request to a server that
        // reads it as one.
        if headers.iter().chain(body).any(|line| is_request_line(line)) {
            return Err("a raw request with two requests in it".to_owned());
        }
        let has_host = headers
            .iter()
            .any(|line| line.to_ascii_lowercase().starts_with("host:"));
        let mut out = format!("{first}\r\n");
        for line in headers {
            out.push_str(line);
            out.push_str("\r\n");
        }
        if !has_host && !host_annotation {
            out.push_str("Host: {{Hostname}}\r\n");
        }
        out.push_str("\r\n");
        out.push_str(&body.join("\r\n"));
        Ok(Self {
            method: method.to_owned(),
            text: out,
            target: target.to_owned(),
            timeout,
        })
    }
}

/// `GET / HTTP/1.1`, the shape of a request line.
fn is_request_line(line: &str) -> bool {
    let mut words = line.split_whitespace();
    let (Some(method), Some(target), Some(version)) = (words.next(), words.next(), words.next())
    else {
        return false;
    };
    words.next().is_none()
        && !method.is_empty()
        && method.chars().all(|c| c.is_ascii_uppercase())
        && (target.starts_with('/') || target.contains("://"))
        && version.starts_with("HTTP/")
}

/// `@timeout: 30s`. Longer ones are cut to a minute.
fn parse_timeout(value: &str) -> Result<Duration, String> {
    let seconds = value
        .strip_suffix('s')
        .ok_or(INVALID)?
        .parse::<u64>()
        .map_err(|_| INVALID.to_owned())?;
    Ok(Duration::from_secs(seconds.clamp(1, 60)))
}

const INVALID: &str = "a valid HTTP template";

impl Matcher {
    fn prepare(&mut self) -> Result<(), String> {
        // Nuclei refuses a list that is for another type, too.
        let lists = [
            (Kind::Status, self.status.is_empty()),
            (Kind::Size, self.size.is_empty()),
            (Kind::Word, self.words.is_empty()),
            (Kind::Regex, self.regex.is_empty()),
            (Kind::Dsl, self.dsl.is_empty()),
        ];
        if lists
            .iter()
            .any(|(kind, is_empty)| (*kind == self.kind) == *is_empty)
            || (self.case_insensitive && self.kind != Kind::Word)
        {
            return Err("a valid HTTP template".to_owned());
        }
        if self.kind == Kind::Dsl {
            self.exprs = parse_dsl(&self.dsl)?;
            return Ok(());
        }
        if self.words.iter().any(|word| word.contains("{{")) {
            return Err("variables".to_owned());
        }
        // The patterns only know the case of ASCII letters.
        let has_case = |c: char| !c.is_ascii() && (c.is_lowercase() || c.is_uppercase());
        if self.case_insensitive && self.words.iter().any(|word| word.contains(has_case)) {
            return Err("case-insensitive letters like é".to_owned());
        }
        self.patterns = if self.kind == Kind::Word {
            let flag = if self.case_insensitive { "(?i)" } else { "" };
            let words = self.words.iter();
            compile_rust(words.map(|word| format!("{flag}{}", ::regex::escape(word))))?
        } else {
            compile(&self.regex)?
        };
        Ok(())
    }

    fn matches(&self, response: &Response, vars: &dsl::Vars<'_>) -> bool {
        let text = response.part(self.part);
        let is_match = match self.kind {
            Kind::Status => self.status.contains(&response.status),
            Kind::Size => self.size.contains(&text.len()),
            Kind::Word | Kind::Regex => self
                .condition
                .combine(self.patterns.iter().map(|pattern| pattern.is_match(&text))),
            Kind::Dsl => self
                .condition
                .combine(self.exprs.iter().map(|expr| dsl::eval_bool(expr, vars))),
        };
        is_match != self.negative
    }
}

impl Extractor {
    /// Adds what the patterns find to `texts`, until there is no `room`.
    fn extract(
        &self,
        response: &Response,
        vars: &dsl::Vars<'_>,
        texts: &mut BTreeSet<String>,
        room: &mut usize,
    ) {
        if self.kind == Kind::Dsl {
            for expr in &self.exprs {
                if *room == 0 {
                    break;
                }
                let Some(text) = dsl::eval_text(expr, vars) else {
                    continue;
                };
                let bytes = &text.as_bytes()[..text.len().min(*room)];
                if texts.insert(String::from_utf8_lossy(bytes).into_owned()) {
                    *room -= bytes.len();
                }
            }
            return;
        }
        let text = response.part(self.part);
        let captures = self.patterns.iter().flat_map(|p| p.captures_iter(&text));
        let found = captures
            .filter_map(|captures| captures.get(self.group))
            .filter(|found| !found.is_empty());
        for found in found {
            if *room == 0 {
                break;
            }
            let bytes = &found.as_bytes()[..found.len().min(*room)];
            if texts.insert(String::from_utf8_lossy(bytes).into_owned()) {
                *room -= bytes.len();
            }
        }
    }
}

fn parse_dsl(expressions: &[String]) -> Result<Vec<dsl::Expr>, String> {
    expressions
        .iter()
        .map(|text| {
            let expr = dsl::parse(text)?;
            check_functions(&expr)?;
            Ok(expr)
        })
        .collect()
}

fn check_functions(expr: &dsl::Expr) -> Result<(), String> {
    match expr {
        dsl::Expr::Call(name, args) => {
            if !dsl::has_function(name) {
                return Err(format!("the dsl function {name}"));
            }
            args.iter().try_for_each(check_functions)
        }
        dsl::Expr::Not(inner) | dsl::Expr::Neg(inner) => check_functions(inner),
        dsl::Expr::Bin(_, left, right) => {
            check_functions(left)?;
            check_functions(right)
        }
        dsl::Expr::Lit(_) | dsl::Expr::Var(_) => Ok(()),
    }
}

impl Condition {
    fn combine(self, mut results: impl Iterator<Item = bool>) -> bool {
        match self {
            Self::And => results.all(|is_match| is_match),
            Self::Or => results.any(|is_match| is_match),
        }
    }
}

const VARIABLES: [&str; 3] = ["{{BaseURL}}", "{{RootURL}}", "{{Hostname}}"];

/// An open port that speaks HTTP.
struct Target<'t> {
    address: SocketAddr,
    /// The name or address without the port.
    host: String,
    /// `http` or `https`.
    scheme: &'static str,
    /// The name or address in URLs, and the port if it is not the usual one.
    authority: String,
    /// The URL without a path.
    base: String,
    server_name: ServerName<'static>,
    tls: Option<&'t TlsConnector>,
    failures: RefCell<Vec<String>>,
    failures_in_a_row: Cell<usize>,
}

impl<'t> Target<'t> {
    /// Finds out if the port speaks HTTP or HTTPS. Many HTTPS servers answer a
    /// plain request with an error or a redirect.
    async fn find(host: &Host, port: u16, tls: &'t TlsConnector) -> Option<Target<'t>> {
        let plain = Self::new(host, port, None);
        let answer = plain.fetch("GET", "/", &BTreeMap::new(), "").await;
        if let Ok(response) = &answer {
            if response.status != 400 && response.status / 100 != 3 {
                return Some(plain);
            }
        }
        let secure = Self::new(host, port, Some(tls));
        if secure.fetch("GET", "/", &BTreeMap::new(), "").await.is_ok() {
            return Some(secure);
        }
        answer.is_ok().then_some(plain)
    }

    fn new(host: &Host, port: u16, tls: Option<&'t TlsConnector>) -> Self {
        let name = match (&host.hostname, host.ip) {
            (Some(name), _) if name.parse::<IpAddr>().is_err() => name.clone(),
            (_, IpAddr::V6(ip)) => format!("[{ip}]"),
            (_, ip) => ip.to_string(),
        };
        let server_name = ServerName::try_from(name.clone());
        let (scheme, authority) = match (tls.is_some(), port) {
            (false, 80) => ("http", name.clone()),
            (false, _) => ("http", format!("{name}:{port}")),
            (true, 443) => ("https", name.clone()),
            (true, _) => ("https", format!("{name}:{port}")),
        };
        Self {
            address: SocketAddr::new(host.ip, port),
            server_name: server_name.unwrap_or_else(|_| host.ip.into()),
            base: format!("{scheme}://{authority}"),
            host: name,
            scheme,
            authority,
            tls,
            failures: RefCell::default(),
            failures_in_a_row: Cell::new(0),
        }
    }

    fn expand(&self, text: &str) -> String {
        text.replace("{{BaseURL}}", &self.base)
            .replace("{{RootURL}}", &self.base)
            .replace("{{Hostname}}", &self.authority)
    }

    /// Sends a request of a template. Failures are kept for the report.
    async fn send(&self, request: &Request, path: &str) -> Option<Response> {
        if self.failures_in_a_row.get() >= MAX_FAILURES {
            return None;
        }
        let headers = (request.headers.iter())
            .map(|(name, value)| (name.to_lowercase(), (name.as_str(), self.expand(value))))
            .collect();
        let url = self.expand(path);
        let path = url.strip_prefix(&self.base).unwrap_or_default();
        let method = request.method.to_uppercase();
        let answer = self
            .fetch(&method, path, &headers, &self.expand(&request.body))
            .await;
        self.record(answer)
    }

    /// Sends a whole request from `raw:`. Failures are kept for the report.
    async fn send_raw(&self, raw: &RawRequest) -> Option<Response> {
        if self.failures_in_a_row.get() >= MAX_FAILURES {
            return None;
        }
        let timeout = raw.timeout.unwrap_or(TIMEOUT);
        let answer = self
            .fetch_raw(&raw.method, &self.expand(&raw.text), timeout)
            .await;
        self.record(answer)
    }

    fn record<T>(&self, answer: Result<T>) -> Option<T> {
        match answer {
            Ok(value) => {
                self.failures_in_a_row.set(0);
                Some(value)
            }
            Err(error) => {
                self.failures_in_a_row.set(self.failures_in_a_row.get() + 1);
                self.failures.borrow_mut().push(format!("{error:#}"));
                None
            }
        }
    }

    /// The URL of a request from `raw:`, for the finding.
    fn url_for_raw(&self, raw: &RawRequest) -> String {
        let target = self.expand(&raw.target);
        if target.starts_with('/') {
            format!("{}{}", self.base, target)
        } else {
            target
        }
    }

    fn describe_failures(&self) -> Option<String> {
        let failures = self.failures.borrow();
        let first = failures.first()?;
        let port = self.address.port();
        let mut text = format!(
            "{} requests to port {port} failed ({first})",
            failures.len()
        );
        if self.failures_in_a_row.get() >= MAX_FAILURES {
            text.push_str(", so the rest were not sent");
        }
        Some(text)
    }

    /// Sends a request. The keys of `headers` are the names in lower case.
    async fn fetch(
        &self,
        method: &str,
        path: &str,
        headers: &BTreeMap<String, (&str, String)>,
        body: &str,
    ) -> Result<Response> {
        let start = if path.starts_with('/') { "" } else { "/" };
        let mut head = format!("{method} {start}{} HTTP/1.1\r\n", encode(path));
        let defaults = [
            ("Host", self.authority.as_str()),
            (
                "User-Agent",
                concat!("RustScan/", env!("CARGO_PKG_VERSION")),
            ),
            ("Accept", "*/*"),
            ("Accept-Language", "en"),
            ("Connection", "close"),
        ];
        for (name, value) in &defaults {
            if !headers.contains_key(&name.to_lowercase()) {
                let _ = write!(head, "{name}: {value}\r\n");
            }
        }
        for (key, (name, value)) in headers {
            if key != "content-length" && key != "transfer-encoding" {
                let _ = write!(head, "{name}: {value}\r\n");
            }
        }
        if !body.is_empty() || matches!(method, "POST" | "PUT" | "PATCH") {
            let _ = write!(head, "Content-Length: {}\r\n", body.len());
        }
        let message = format!("{head}\r\n{body}");
        self.fetch_raw(method, &message, TIMEOUT).await
    }

    async fn fetch_raw(&self, method: &str, message: &str, timeout: Duration) -> Result<Response> {
        let start = Instant::now();
        let answer = async {
            let stream = TcpStream::connect(self.address).await?;
            match self.tls {
                Some(tls) => {
                    let stream = tls.connect(self.server_name.clone(), stream).await?;
                    exchange(stream, message, method).await
                }
                None => exchange(stream, message, method).await,
            }
        };
        let mut response = tokio::time::timeout(timeout, answer)
            .await
            .map_err(|_| anyhow!("no complete answer in {} seconds", timeout.as_secs()))??;
        response.duration = start.elapsed().as_secs_f64();
        Ok(response)
    }
}

/// Escapes what can't be in a URL, and nothing else: some templates are about
/// paths that are not clean. As in nuclei, the query keeps characters such as
/// `<`, which some templates look for in the answer. A `#` ends the URL.
fn encode(path: &str) -> String {
    let mut out = String::new();
    let mut in_query = false;
    for byte in path.bytes().take_while(|byte| *byte != b'#') {
        in_query |= byte == b'?';
        if byte.is_ascii_graphic() && (in_query || !b"\"<>\\^`{|}".contains(&byte)) {
            out.push(byte.into());
        } else {
            let _ = write!(out, "%{byte:02X}");
        }
    }
    out
}

#[derive(Debug, Default)]
struct Response {
    status: u16,
    /// The first line and the headers, sorted and with the names written as Go
    /// does, which the templates expect.
    head: Vec<u8>,
    body: Vec<u8>,
    /// `body` is not the text that the templates look for.
    is_compressed: bool,
    /// The `Content-Type` header, if there was one.
    content_type: String,
    /// How long the request took, in seconds.
    duration: f64,
}

impl Response {
    fn part(&self, part: Part) -> Cow<'_, [u8]> {
        match part {
            Part::Body => (&self.body).into(),
            Part::Header => (&self.head).into(),
            Part::All => [&self.body[..], &self.head].concat().into(),
            Part::Response => [&self.head[..], &self.body].concat().into(),
        }
    }
}

async fn exchange(
    mut stream: impl AsyncRead + AsyncWrite + Unpin,
    message: &str,
    method: &str,
) -> Result<Response> {
    stream.write_all(message.as_bytes()).await?;
    stream.flush().await?;
    let mut reader = BufReader::new(stream);
    loop {
        let (response, headers) = read_head(&mut reader).await?;
        // "100 Continue" and the like come before the answer.
        if !(102..200).contains(&response.status) && response.status != 100 {
            return read_body(reader, response, &headers, method).await;
        }
    }
}

type Headers = Vec<(String, String)>;

async fn read_head(reader: &mut (impl AsyncBufRead + Unpin)) -> Result<(Response, Headers)> {
    let mut reader = reader.take(MAX_HEAD);
    let first = read_line(&mut reader).await?;
    ensure!(first.starts_with("HTTP/"), "the answer is not HTTP");
    let status = first.split(' ').nth(1).unwrap_or_default().parse()?;

    let mut headers = Headers::new();
    loop {
        let line = read_line(&mut reader).await?;
        if line.is_empty() {
            break;
        }
        if let Some((name, value)) = line.split_once(':') {
            headers.push((canonical(name.trim()), value.trim().to_owned()));
        }
    }
    headers.sort_by(|a, b| a.0.cmp(&b.0));

    let mut head = format!("{first}\r\n");
    for (name, value) in &headers {
        let _ = write!(head, "{name}: {value}\r\n");
    }
    head.push_str("\r\n");
    let content_type = headers
        .iter()
        .find(|(name, _)| name == "Content-Type")
        .map(|(_, value)| value.clone())
        .unwrap_or_default();
    let response = Response {
        status,
        head: head.into_bytes(),
        body: Vec::new(),
        is_compressed: headers.iter().any(|(name, value)| {
            name == "Content-Encoding"
                && !value.is_empty()
                && !value.eq_ignore_ascii_case("identity")
        }),
        content_type,
        duration: 0.0,
    };
    Ok((response, headers))
}

/// `content-type` as `Content-Type`.
fn canonical(name: &str) -> String {
    name.split('-')
        .map(|word| {
            let (first, rest) = word.split_at(word.chars().next().map_or(0, char::len_utf8));
            first.to_ascii_uppercase() + &rest.to_ascii_lowercase()
        })
        .join("-")
}

async fn read_line(reader: &mut (impl AsyncBufRead + Unpin)) -> Result<String> {
    let mut line = Vec::new();
    reader.read_until(b'\n', &mut line).await?;
    ensure!(line.ends_with(b"\n"), cut_off());
    Ok(String::from_utf8_lossy(&line).trim_end().to_owned())
}

async fn read_body(
    reader: impl AsyncBufRead + Unpin,
    mut response: Response,
    headers: &Headers,
    method: &str,
) -> Result<Response> {
    // These have none, whatever the headers say.
    if method == "HEAD" || matches!(response.status, 101 | 204 | 304) {
        return Ok(response);
    }
    if let Err(error) = read_body_into(&mut response.body, reader, headers).await {
        // Like nuclei, take what there is: some devices send a wrong length,
        // and many servers just close a TLS connection.
        let kind = error.downcast_ref().map(io::Error::kind);
        ensure!(kind == Some(io::ErrorKind::UnexpectedEof), error);
    }
    Ok(response)
}

async fn read_body_into(
    body: &mut Vec<u8>,
    mut reader: impl AsyncBufRead + Unpin,
    headers: &Headers,
) -> Result<()> {
    let header = |name| headers.iter().find(|(n, _)| n == name).map(|(_, v)| v);
    if header("Transfer-Encoding").is_some_and(|v| v.eq_ignore_ascii_case("chunked")) {
        while body.len() < MAX_BODY {
            let line = read_line(&mut (&mut reader).take(MAX_HEAD)).await?;
            let size = line.split(';').next().unwrap_or_default().trim();
            let size = usize::from_str_radix(size, 16)?;
            if size == 0 {
                break;
            }
            read_exactly(&mut reader, size, body).await?;
            if body.len() < MAX_BODY {
                read_line(&mut (&mut reader).take(2)).await?;
            }
        }
    } else if let Some(length) = header("Content-Length") {
        read_exactly(&mut reader, length.parse()?, body).await?;
    } else {
        reader.take(MAX_BODY as u64).read_to_end(body).await?;
    }
    Ok(())
}

fn cut_off() -> io::Error {
    io::Error::new(io::ErrorKind::UnexpectedEof, "the answer is cut off")
}

/// Adds `length` bytes to `body`, or as many as fit.
async fn read_exactly(
    reader: &mut (impl AsyncBufRead + Unpin),
    length: usize,
    body: &mut Vec<u8>,
) -> Result<()> {
    let length = length.min(MAX_BODY - body.len());
    let count = reader.take(length as u64).read_to_end(body).await?;
    ensure!(count == length, cut_off());
    Ok(())
}
