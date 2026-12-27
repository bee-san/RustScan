//! Runs nuclei's HTTP templates on the open ports, for `--nuclei`. The user
//! guide is `docs/nuclei.md`.
//!
//! This is a part of the format. A template that uses anything else is skipped
//! as a whole, because leaving out one matcher gives false findings. Defaults
//! are those of nuclei 3.11.
//!
//! `nuclei-templates/update.py` makes the templates that are built in.

use super::{Host, ScriptResult};
use crate::output::printable;
use anyhow::{anyhow, ensure, Context, Result};
use futures::stream::{self, StreamExt};
use itertools::Itertools;
use log::debug;
use regex::bytes::{Regex, RegexBuilder};
use serde_derive::{Deserialize, Serialize};
use std::borrow::Cow;
use std::cell::{Cell, RefCell};
use std::collections::{BTreeMap, BTreeSet};
use std::convert::TryFrom;
use std::net::{IpAddr, SocketAddr};
use std::path::{Path, PathBuf};
use std::sync::Arc;
use std::time::{Duration, Instant};
use std::{fmt::Write, fs, io};
use tokio::io::{AsyncBufRead, AsyncBufReadExt, AsyncRead, AsyncReadExt, AsyncWrite};
use tokio::io::{AsyncWriteExt, BufReader};
use tokio::net::TcpStream;
use tokio_rustls::rustls::client::danger::{
    HandshakeSignatureValid, ServerCertVerified, ServerCertVerifier,
};
use tokio_rustls::rustls::crypto::{ring, CryptoProvider};
use tokio_rustls::rustls::pki_types::{CertificateDer, ServerName, UnixTime};
use tokio_rustls::rustls::{self, ClientConfig, DigitallySignedStruct, SignatureScheme};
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

/// `pack` in `nuclei-templates/update.py` describes the format.
const BUILT_IN: &[u8] = include_bytes!("../../nuclei-templates/templates.bin");
/// Unpacked. The script has the same limit.
const MAX_BUILT_IN: usize = 32 * 1024 * 1024;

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
}

#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields, rename_all = "kebab-case")]
struct Request {
    method: String,
    path: Vec<String>,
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
    /// `words` or `regex`.
    #[serde(skip)]
    patterns: Vec<Regex>,
}

#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields)]
struct Extractor {
    #[serde(rename = "type")]
    kind: Kind,
    #[serde(rename = "name")]
    _name: Option<String>,
    regex: Vec<String>,
    #[serde(default)]
    group: usize,
    #[serde(default)]
    part: Part,
    #[serde(skip)]
    patterns: Vec<Regex>,
}

#[derive(Debug, Deserialize, Clone, Copy, PartialEq)]
#[serde(rename_all = "lowercase")]
enum Kind {
    Status,
    Size,
    Word,
    Regex,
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
    /// The release of nuclei-templates, if these are built in.
    release: Option<String>,
}

impl NucleiTemplates {
    /// The templates that are built into RustScan: those of a release of
    /// nuclei-templates that it can run, without the ones that change something
    /// on the server or are unreliable.
    ///
    /// # Errors
    ///
    /// Returns an error if they are damaged.
    pub fn built_in() -> Result<Self> {
        let records = unpack(BUILT_IN)?;
        let mut records = records.split_terminator('\0');
        let release = records.next().and_then(|first| first.split(' ').next());
        let release = release.map(str::to_owned);
        // The licence of the templates has to be in every copy of them.
        records.next();

        let mut loaded = Self {
            release,
            ..Self::default()
        };
        for (path, text) in records.filter_map(|record| record.split_once('\n')) {
            loaded.add(path, text);
        }
        ensure!(!loaded.templates.is_empty(), "{}", loaded.summary());
        Ok(loaded)
    }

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
            loaded.add(&file.display().to_string(), &text);
        }
        ensure!(!loaded.templates.is_empty(), "{}", loaded.summary());
        Ok(loaded)
    }

    fn add(&mut self, name: &str, text: &str) {
        match Template::parse(text) {
            Ok(template) => self.templates.push(template),
            Err(need) => {
                debug!("Skipping {name}: needs {need}");
                *self.skipped.entry(need).or_default() += 1;
            }
        }
    }

    /// How many templates will run, and what the others need.
    pub fn summary(&self) -> String {
        let run = self.templates.len();
        let skipped: usize = self.skipped.values().sum();
        let mut text = match &self.release {
            Some(release) if skipped == 0 => {
                return format!(
                    "nuclei: {run} built-in templates will run, from nuclei-templates {release}"
                )
            }
            _ => format!("nuclei: {run} templates will run, {skipped} skipped"),
        };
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

fn unpack(packed: &[u8]) -> Result<String> {
    let data = miniz_oxide::inflate::decompress_to_vec_zlib_with_limit(packed, MAX_BUILT_IN)
        .map_err(|error| anyhow!("the built-in templates are damaged: {error}"))?;
    Ok(String::from_utf8(data)?)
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
        for path in &request.path {
            let Some(response) = target.send(request, path).await else {
                continue;
            };
            if response.is_compressed && request.reads_body() {
                target.failures.borrow_mut().push(COMPRESSED.to_owned());
                continue;
            }
            if let Some((matchers, extracted)) = request.evaluate(&response) {
                findings.push(NucleiFinding {
                    id: self.id.clone(),
                    name: self.info.name.clone(),
                    severity: self.info.severity.clone(),
                    url: target.expand(path),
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
    /// Checks what the types of the fields don't, and compiles the patterns.
    fn prepare(&mut self) -> Result<(), String> {
        for path in &self.path {
            let rest = path
                .strip_prefix("{{BaseURL}}")
                .or_else(|| path.strip_prefix("{{RootURL}}"));
            if !rest.is_some_and(|rest| rest.is_empty() || rest.starts_with(&['/', '?'][..])) {
                return Err("another path than {{BaseURL}}/...".to_owned());
            }
        }
        let texts = self.path.iter().chain(self.headers.values());
        for text in texts.chain(Some(&self.body)) {
            if VARIABLES
                .iter()
                .fold(text.clone(), |text, name| text.replace(name, ""))
                .contains("{{")
            {
                return Err("variables".to_owned());
            }
        }
        let mut headers = self.headers.iter().flat_map(|(name, value)| [name, value]);
        if headers.any(|text| text.contains(char::is_control))
            || self.method.is_empty()
            || !self.method.chars().all(|c| c.is_ascii_alphabetic())
        {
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
            if extractor.kind != Kind::Regex {
                return Err(format!("{:?} extractors", extractor.kind).to_lowercase());
            }
            extractor.patterns = compile(&extractor.regex)?;
            let has_group = |pattern: &Regex| extractor.group < pattern.captures_len();
            if !extractor.patterns.iter().all(has_group) {
                return Err("a valid HTTP template".to_owned());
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
    fn evaluate(&self, response: &Response) -> Option<(Vec<String>, Vec<String>)> {
        let results: Vec<bool> = self.matchers.iter().map(|m| m.matches(response)).collect();
        let mut extracted = BTreeSet::new();
        let mut room = MAX_EXTRACTED;
        for extractor in &self.extractors {
            extractor.extract(response, &mut extracted, &mut room);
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

impl Matcher {
    fn prepare(&mut self) -> Result<(), String> {
        // Nuclei refuses a list that is for another type, too.
        let lists = [
            (Kind::Status, self.status.is_empty()),
            (Kind::Size, self.size.is_empty()),
            (Kind::Word, self.words.is_empty()),
            (Kind::Regex, self.regex.is_empty()),
        ];
        if lists
            .iter()
            .any(|(kind, is_empty)| (*kind == self.kind) == *is_empty)
            || (self.case_insensitive && self.kind != Kind::Word)
        {
            return Err("a valid HTTP template".to_owned());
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
            compile_rust(words.map(|word| format!("{flag}{}", regex::escape(word))))?
        } else {
            compile(&self.regex)?
        };
        Ok(())
    }

    fn matches(&self, response: &Response) -> bool {
        let text = response.part(self.part);
        let is_match = match self.kind {
            Kind::Status => self.status.contains(&response.status),
            Kind::Size => self.size.contains(&text.len()),
            Kind::Word | Kind::Regex => self
                .condition
                .combine(self.patterns.iter().map(|pattern| pattern.is_match(&text))),
        };
        is_match != self.negative
    }
}

impl Extractor {
    /// Adds what the patterns find to `texts`, until there is no `room`.
    fn extract(&self, response: &Response, texts: &mut BTreeSet<String>, room: &mut usize) {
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

impl Condition {
    fn combine(self, mut results: impl Iterator<Item = bool>) -> bool {
        match self {
            Self::And => results.all(|is_match| is_match),
            Self::Or => results.any(|is_match| is_match),
        }
    }
}

fn compile(patterns: &[String]) -> Result<Vec<Regex>, String> {
    // It would match everything, so nuclei refuses it.
    if patterns.iter().any(String::is_empty) {
        return Err("a valid HTTP template".to_owned());
    }
    let patterns: Option<Vec<_>> = patterns.iter().map(|p| from_go_regex(p)).collect();
    compile_rust(patterns.ok_or(UNREADABLE)?.into_iter())
}

/// Without Unicode, `\d`, `\w`, `\s` and `\b` are about ASCII, as in Go.
fn compile_rust(patterns: impl Iterator<Item = String>) -> Result<Vec<Regex>, String> {
    patterns
        .map(|pattern| RegexBuilder::new(&pattern).unicode(false).build())
        .collect::<Result<_, _>>()
        .map_err(|_| UNREADABLE.to_owned())
}

const UNREADABLE: &str = "a regex that Rust can't read";

/// Escapes what is an ordinary character in Go's regexes, but not in Rust's:
/// `\<` and `\>`, and `[`, `&` and `~` in a class. There is no result for what
/// Rust would accept with another meaning: `--` in a class, which subtracts, and
/// `\x80` to `\xff`, which are bytes and not characters.
fn from_go_regex(pattern: &str) -> Option<String> {
    let mut out = String::new();
    let mut in_class = false;
    let mut chars = pattern.chars().peekable();
    while let Some(c) = chars.next() {
        match c {
            '\\' => match chars.next() {
                Some(c @ ('<' | '>')) => out.push(c),
                Some('x') if matches!(chars.peek(), Some('8' | '9' | 'a'..='f' | 'A'..='F')) => {
                    return None
                }
                c => {
                    out.push('\\');
                    out.extend(c);
                }
            },
            '[' if in_class && chars.peek() == Some(&':') => {
                out.push('[');
                out.extend(chars.by_ref().peeking_take_while(|c| *c != ']'));
                out.extend(chars.next());
            }
            '[' if !in_class => {
                in_class = true;
                out.push('[');
                out.extend(chars.next_if_eq(&'^'));
                if chars.next_if_eq(&']').is_some() {
                    out.push_str("\\]");
                }
            }
            '-' if in_class && chars.peek() == Some(&'-') => return None,
            '[' | '&' | '~' if in_class => {
                out.push('\\');
                out.push(c);
            }
            _ => {
                in_class &= c != ']';
                out.push(c);
            }
        }
    }
    Some(out)
}

const VARIABLES: [&str; 3] = ["{{BaseURL}}", "{{RootURL}}", "{{Hostname}}"];

/// An open port that speaks HTTP.
struct Target<'t> {
    address: SocketAddr,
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
            (false, 80) => ("http", name),
            (false, _) => ("http", format!("{name}:{port}")),
            (true, 443) => ("https", name),
            (true, _) => ("https", format!("{name}:{port}")),
        };
        Self {
            address: SocketAddr::new(host.ip, port),
            server_name: server_name.unwrap_or_else(|_| host.ip.into()),
            base: format!("{scheme}://{authority}"),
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
        match answer {
            Ok(response) => {
                self.failures_in_a_row.set(0);
                Some(response)
            }
            Err(error) => {
                self.failures_in_a_row.set(self.failures_in_a_row.get() + 1);
                self.failures.borrow_mut().push(format!("{error:#}"));
                None
            }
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

        let answer = async {
            let stream = TcpStream::connect(self.address).await?;
            match self.tls {
                Some(tls) => {
                    let stream = tls.connect(self.server_name.clone(), stream).await?;
                    exchange(stream, &message, method).await
                }
                None => exchange(stream, &message, method).await,
            }
        };
        tokio::time::timeout(TIMEOUT, answer)
            .await
            .map_err(|_| anyhow!("no complete answer in {} seconds", TIMEOUT.as_secs()))?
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
    let response = Response {
        status,
        head: head.into_bytes(),
        body: Vec::new(),
        is_compressed: headers.iter().any(|(name, value)| {
            name == "Content-Encoding"
                && !value.is_empty()
                && !value.eq_ignore_ascii_case("identity")
        }),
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

fn tls_connector() -> TlsConnector {
    // Deprecated because it has no post-quantum key exchange. The other one,
    // aws-lc-rs, needs a C compiler for every system that RustScan is built for.
    #[allow(deprecated)]
    let provider = Arc::new(ring::default_provider());
    let config = ClientConfig::builder_with_provider(Arc::clone(&provider))
        .with_safe_default_protocol_versions()
        .expect("ring has ciphers for TLS 1.2 and 1.3")
        .dangerous()
        .with_custom_certificate_verifier(Arc::new(AnyCertificate(provider)))
        .with_no_client_auth();
    TlsConnector::from(Arc::new(config))
}

/// Accepts every certificate, like nuclei: a scanner has to look at servers
/// with a certificate that is self-signed, expired or for another name, and
/// sends them no secrets.
#[derive(Debug)]
struct AnyCertificate(Arc<CryptoProvider>);

impl ServerCertVerifier for AnyCertificate {
    fn verify_server_cert(
        &self,
        _: &CertificateDer<'_>,
        _: &[CertificateDer<'_>],
        _: &ServerName<'_>,
        _: &[u8],
        _: UnixTime,
    ) -> Result<ServerCertVerified, rustls::Error> {
        Ok(ServerCertVerified::assertion())
    }

    // The default can't read some old certificates.
    fn verify_tls12_signature(
        &self,
        _: &[u8],
        _: &CertificateDer<'_>,
        _: &DigitallySignedStruct,
    ) -> Result<HandshakeSignatureValid, rustls::Error> {
        Ok(HandshakeSignatureValid::assertion())
    }

    fn verify_tls13_signature(
        &self,
        _: &[u8],
        _: &CertificateDer<'_>,
        _: &DigitallySignedStruct,
    ) -> Result<HandshakeSignatureValid, rustls::Error> {
        Ok(HandshakeSignatureValid::assertion())
    }

    fn supported_verify_schemes(&self) -> Vec<SignatureScheme> {
        self.0.signature_verification_algorithms.supported_schemes()
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[derive(Deserialize)]
    struct Tagged {
        info: Tags,
    }

    #[derive(Deserialize)]
    struct Tags {
        tags: String,
    }

    #[test]
    fn every_built_in_template_loads() {
        let records = unpack(BUILT_IN).unwrap();
        let mut records = records.split_terminator('\0');
        let list = include_str!("../../nuclei-templates/templates.txt");
        let mut list = list.lines();
        let release = records.next().unwrap();
        assert_eq!(
            list.next().unwrap(),
            format!("# nuclei-templates {release}")
        );
        let licence = include_str!("../../nuclei-templates/LICENSE-nuclei-templates");
        assert!(records.next().unwrap().lines().eq(licence.lines()));

        let mut count = 0;
        for record in records {
            let (path, text) = record.split_once('\n').unwrap();
            assert_eq!(list.next(), Some(path));
            if let Err(need) = Template::parse(text) {
                panic!("{} needs {}", path, need);
            }
            // The script finds the tags without a YAML parser.
            let tags = serde_norway::from_str::<Tagged>(text).unwrap().info.tags;
            let left_out = ["intrusive", "dos", "fuzz", "bruteforce", "local"];
            let mut tags = tags.split(',').map(str::trim);
            assert!(!tags.any(|tag| left_out.contains(&tag)), "{}", path);
            count += 1;
        }
        assert_eq!(list.next(), None);

        let loaded = NucleiTemplates::built_in().unwrap();
        assert_eq!(loaded.templates.len(), count);
        assert!(count > 1000, "{}", count);
    }
}
