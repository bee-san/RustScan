//! `--output-json`, `--output-csv` and `--output-xml`: collects the results
//! during the scan and writes them.

use rustscan::address::Targets;
use rustscan::detail;
use rustscan::discovery::Discovery;
use rustscan::input::{Opts, OutputFormat};
use rustscan::output::{
    csv_header, csv_host_line, csv_line, xml_document, HostResult, HostState, PortResult,
    ResultFile, ScanInfo,
};
use rustscan::scanner::{PortStatus, ProxyUrl, Scanner};
use rustscan::tui::println_safe;
use std::collections::{BTreeSet, HashMap, HashSet};
use std::fmt::Write;
use std::net::IpAddr;
use std::time::SystemTime;

/// Where the results go.
pub struct Outputs {
    stdout: Option<OutputFormat>,
    files: Vec<(OutputFormat, ResultFile)>,
    command: String,
}

impl Outputs {
    /// The outputs that the options ask for, if any. Checks that the files can
    /// be written, so that the user knows before the scan.
    ///
    /// # Errors
    ///
    /// Returns an error if one of them can't, or already exists.
    pub fn new(opts: &Opts) -> anyhow::Result<Option<Self>> {
        if opts.outputs().next().is_none() {
            return Ok(None);
        }
        let files = opts
            .output_files()
            .map(|(format, path)| Ok((format, ResultFile::new(path, opts.overwrite)?)))
            .collect::<anyhow::Result<_>>()?;
        let arguments = std::env::args_os().skip(1);
        let arguments = arguments.map(|argument| argument.to_string_lossy().into_owned());
        Ok(Some(Self {
            stdout: opts.stdout_format(),
            files,
            command: command_line(arguments, opts.proxy.as_ref()),
        }))
    }

    /// Call this right before the scan. `discovery` is there when host
    /// discovery ran: its skipped hosts are results of their own, and the
    /// hosts that answered get a record if no port of theirs is found.
    pub fn start<'t>(
        self,
        scanner: &Scanner,
        targets: &'t Targets,
        discovery: Option<&Discovery>,
    ) -> Report<'t> {
        if self.stdout == Some(OutputFormat::Csv) {
            println_safe(format_args!("{}", csv_header()));
        }
        let mut report = Report {
            scan: ScanInfo::start(scanner, targets.ips.len(), self.command),
            stdout: self.stdout,
            files: self.files,
            targets,
            results: Vec::new(),
            hosts: Vec::new(),
            live: Vec::new(),
            printed: HashSet::new(),
        };
        if let Some(discovery) = discovery {
            report.live.clone_from(&discovery.live);
            for ip in &discovery.skipped {
                report.add_host(*ip, HostState::Skipped);
            }
        }
        report
    }
}

/// The results of a running scan.
pub struct Report<'t> {
    scan: ScanInfo,
    stdout: Option<OutputFormat>,
    files: Vec<(OutputFormat, ResultFile)>,
    targets: &'t Targets,
    results: Vec<PortResult>,
    /// A record for each host that host discovery skipped and, at the end,
    /// for each host that answered it without an open port.
    hosts: Vec<HostResult>,
    /// The hosts that answered host discovery. Empty when it did not run.
    live: Vec<IpAddr>,
    /// The ports that were already taken, so that a port that host discovery
    /// found open and then the scan found again is only reported once.
    printed: HashSet<(IpAddr, u16)>,
}

impl Report<'_> {
    /// Takes the result of a port, and prints it if stdout is for that.
    pub fn add(&mut self, status: PortStatus) {
        let (PortStatus::Open(socket) | PortStatus::Closed(socket)) = status;
        if !self.printed.insert((socket.ip(), socket.port())) {
            return;
        }
        let names = self.targets.names(socket.ip());
        let result = PortResult::now(status, self.scan.protocol(), names);
        match self.stdout {
            Some(OutputFormat::Json) => println_safe(format_args!("{}", result.json_line())),
            Some(OutputFormat::Csv) => println_safe(format_args!("{}", csv_line(&result))),
            // This has the ports of each host together.
            Some(OutputFormat::Xml) | None => {}
        }
        self.results.push(result);
    }

    /// Adds a record for a host that has no port results, and prints it if
    /// stdout is for that.
    fn add_host(&mut self, ip: IpAddr, state: HostState) {
        let names = self.targets.names(ip);
        let record = HostResult::now(ip, state, names);
        match self.stdout {
            Some(OutputFormat::Json) => println_safe(format_args!("{}", record.json_line())),
            Some(OutputFormat::Csv) => println_safe(format_args!("{}", csv_host_line(&record))),
            Some(OutputFormat::Xml) | None => {}
        }
        self.hosts.push(record);
    }

    /// Writes the files when the scan is complete. Returns whether that worked.
    pub fn finish(mut self, opts: &Opts) -> bool {
        self.scan.finished = SystemTime::now();
        self.results.sort_by_key(|result| (result.ip, result.port));

        // A host that answered host discovery and has no result for any of
        // its ports was scanned and has no open ports.
        let with_results: BTreeSet<IpAddr> = self.results.iter().map(|result| result.ip).collect();
        let live = std::mem::take(&mut self.live);
        for ip in live {
            if !with_results.contains(&ip) {
                self.add_host(ip, HostState::Up);
            }
        }
        self.hosts.sort_by_key(|host| host.ip);

        let mut is_saved = true;
        for (format, file) in &self.files {
            match file.write(&self.text(*format)) {
                Ok(()) => detail!(
                    format!("Results saved in {}", file.path().display()),
                    opts.greppable,
                    opts.accessible
                ),
                Err(e) => {
                    eprintln!("error: {e:#}");
                    is_saved = false;
                }
            }
        }
        // Last, because RustScan ends here if nobody reads it.
        if self.stdout == Some(OutputFormat::Xml) {
            println_safe(format_args!("{}", self.text(OutputFormat::Xml).trim_end()));
        }
        is_saved
    }

    /// All results in one text. Each host's ports are next to each other, by
    /// number; a host without port results has a line or element of its own,
    /// in address order.
    fn text(&self, format: OutputFormat) -> String {
        if format == OutputFormat::Xml {
            return xml_document(&self.scan, &self.results, &self.hosts);
        }
        let mut text = String::new();
        let mut add = |line: String| {
            text.push_str(&line);
            text.push('\n');
        };
        if format == OutputFormat::Csv {
            add(csv_header());
        }
        let hosts: HashMap<IpAddr, &HostResult> =
            self.hosts.iter().map(|host| (host.ip, host)).collect();
        let mut ips: BTreeSet<IpAddr> = self.results.iter().map(|result| result.ip).collect();
        ips.extend(hosts.keys());
        let mut next = 0;
        for ip in ips {
            let mut found = false;
            while next < self.results.len() && self.results[next].ip == ip {
                let result = &self.results[next];
                match format {
                    OutputFormat::Json => add(result.json_line()),
                    OutputFormat::Csv => add(csv_line(result)),
                    OutputFormat::Xml => {}
                }
                next += 1;
                found = true;
            }
            if !found {
                if let Some(host) = hosts.get(&ip) {
                    match format {
                        OutputFormat::Json => add(host.json_line()),
                        OutputFormat::Csv => add(csv_host_line(host)),
                        OutputFormat::Xml => {}
                    }
                }
            }
        }
        text
    }
}

/// The command line for people to read, without the login of the proxy.
fn command_line(arguments: impl Iterator<Item = String>, proxy: Option<&ProxyUrl>) -> String {
    let mut command = "rustscan".to_owned();
    let mut is_proxy = false;
    for argument in arguments {
        let shown = match proxy {
            Some(proxy) if is_proxy => format!("socks5://{proxy}"),
            Some(proxy) if argument.starts_with("--proxy=") => format!("--proxy=socks5://{proxy}"),
            _ => argument.clone(),
        };
        is_proxy = argument == "--proxy";
        let is_plain = !shown.is_empty() && !shown.contains([' ', '\t', '\n', '"', '\'']);
        let written = if is_plain {
            write!(command, " {shown}")
        } else {
            write!(command, " {shown:?}")
        };
        written.expect("writing to a string does not fail");
    }
    command
}

#[cfg(test)]
mod tests {
    use super::command_line;

    #[test]
    fn command_line_has_no_password() {
        let proxy = "socks5://me:secret@127.0.0.1:1080";
        let url = proxy.parse().unwrap();
        for (arguments, expected) in [
            (
                vec!["-a", "192.0.2.1", "--proxy", proxy, "-g"],
                "rustscan -a 192.0.2.1 --proxy socks5://127.0.0.1:1080 -g",
            ),
            (
                vec![&*format!("--proxy={proxy}"), "--", "--script", "a or b", ""],
                "rustscan --proxy=socks5://127.0.0.1:1080 -- --script \"a or b\" \"\"",
            ),
        ] {
            let arguments = arguments.into_iter().map(ToOwned::to_owned);
            assert_eq!(command_line(arguments, Some(&url)), expected);
        }
    }
}
