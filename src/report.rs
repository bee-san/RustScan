//! `--output-json`, `--output-csv` and `--output-xml`: collects the results
//! during the scan and writes them.

use rustscan::address::Targets;
use rustscan::cdn::Limited;
use rustscan::detail;
use rustscan::discovery::Discovery;
use rustscan::input::{Opts, OutputFormat};
use rustscan::output::{
    csv_header, csv_host_line, csv_line, xml_document, ExtraColumns, HostResult, HostState,
    PortResult, ResultFile, ScanInfo,
};
use rustscan::scanner::{PortStatus, ProxyUrl, Scanner};
use rustscan::tui::println_safe;
use std::collections::{BTreeSet, HashMap, HashSet};
use std::fmt::Write;
use std::net::IpAddr;
use std::time::SystemTime;

/// After a rename, stdout would keep writing to the old file,
/// which may no longer have a name.
fn is_stdout_file(path: &std::path::Path) -> bool {
    let Ok(file) = path.metadata() else {
        return false;
    };
    // Never open a pipe or a device to check its identity.
    if !file.is_file() {
        return false;
    }
    let Ok(stdout) = same_file::Handle::stdout() else {
        return false;
    };
    #[cfg(unix)]
    {
        // Redirection only needs write permission. Avoid reopening for read.
        use std::os::unix::fs::MetadataExt;
        file.dev() == stdout.dev() && file.ino() == stdout.ino()
    }
    #[cfg(not(unix))]
    {
        same_file::Handle::from_path(path).is_ok_and(|handle| handle == stdout)
    }
}

/// Where the results go.
pub struct Outputs {
    stdout: Option<OutputFormat>,
    files: Vec<(OutputFormat, ResultFile)>,
    command: String,
    /// The columns that an option adds to the CSV.
    columns: ExtraColumns,
}

impl Outputs {
    /// The outputs that the options ask for, if any. Checks that the files can
    /// be written, so that the user knows before the scan.
    ///
    /// # Errors
    ///
    /// Returns an error if a file can't be written or would replace stdout.
    pub fn new(opts: &Opts) -> anyhow::Result<Option<Self>> {
        if opts.outputs().next().is_none() {
            return Ok(None);
        }
        let files = opts
            .output_files()
            .map(|(format, path)| {
                if opts.overwrite && is_stdout_file(path) {
                    anyhow::bail!(
                        "{} would replace {} while stdout is redirected there. Choose another file.",
                        format.option(),
                        path.display()
                    );
                }
                Ok((format, ResultFile::new(path, opts.overwrite)?))
            })
            .collect::<anyhow::Result<_>>()?;
        let arguments = std::env::args_os().skip(1);
        let arguments = arguments.map(|argument| argument.to_string_lossy().into_owned());
        Ok(Some(Self {
            stdout: opts.stdout_format(),
            files,
            command: command_line(arguments, opts.proxy.as_ref()),
            columns: ExtraColumns {
                cdn: opts.cdn_http_only,
                stopped_after: opts.max_open_ports_per_host.is_some(),
            },
        }))
    }

    /// Call this right before the scan. `discovery` is there when host
    /// discovery ran: its skipped hosts are results of their own, and the
    /// hosts that answered get a record if no port of theirs is found.
    /// `cdn` is there with `--cdn-http-only`: its hosts get a record that
    /// says which CDN or WAF they are behind.
    pub fn start<'t>(
        self,
        scanner: &Scanner,
        targets: &'t Targets,
        discovery: Option<&Discovery>,
        cdn: Option<&Limited>,
    ) -> Report<'t> {
        if self.stdout == Some(OutputFormat::Csv) {
            println_safe(format_args!("{}", csv_header(self.columns)));
        }
        let mut report = Report {
            scan: ScanInfo::start(scanner, targets.ips.len(), self.command),
            stdout: self.stdout,
            files: self.files,
            targets,
            columns: self.columns,
            results: Vec::new(),
            hosts: Vec::new(),
            live: Vec::new(),
            printed: HashSet::new(),
        };
        if let Some(discovery) = discovery {
            report.live.clone_from(&discovery.live);
            for ip in &discovery.skipped {
                report.add_host(*ip, HostState::Skipped, None, None);
            }
        }
        if let Some(cdn) = cdn {
            for host in &cdn.hosts {
                report.add_host(host.ip, HostState::Limited, Some(&host.cdn), None);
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
    columns: ExtraColumns,
    results: Vec<PortResult>,
    /// A record for each host that host discovery skipped, for each host that
    /// answered it without an open port, for each host behind a CDN, and for
    /// each host that was stopped after too many open ports.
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
            Some(OutputFormat::Csv) => {
                println_safe(format_args!("{}", csv_line(&result, self.columns)));
            }
            // This has the ports of each host together.
            Some(OutputFormat::Xml) | None => {}
        }
        self.results.push(result);
    }

    /// Adds the record of a host that was stopped after reaching the
    /// open-port limit: `open_ports` were found on it.
    pub fn host_stopped(&mut self, ip: IpAddr, open_ports: usize) {
        self.add_host(ip, HostState::Stopped, None, Some(open_ports));
    }

    /// Adds a record for a host as a whole: behind a CDN, skipped by host
    /// discovery, stopped after too many open ports, or scanned without an
    /// open port. Prints it if stdout is for that.
    fn add_host(
        &mut self,
        ip: IpAddr,
        state: HostState,
        cdn: Option<&str>,
        stopped_after: Option<usize>,
    ) {
        let names = self.targets.names(ip);
        let mut record = HostResult::now(ip, state, names);
        if let Some(cdn) = cdn {
            record = record.behind(cdn);
        }
        if let Some(open_ports) = stopped_after {
            record = record.stopped_after(open_ports);
        }
        match self.stdout {
            Some(OutputFormat::Json) => println_safe(format_args!("{}", record.json_line())),
            Some(OutputFormat::Csv) => {
                println_safe(format_args!("{}", csv_host_line(&record, self.columns)));
            }
            Some(OutputFormat::Xml) | None => {}
        }
        self.hosts.push(record);
    }

    /// Writes the files when the scan is complete. Returns whether that worked.
    pub fn finish(mut self, opts: &Opts) -> bool {
        self.scan.finished = SystemTime::now();
        self.results.sort_by_key(|result| (result.ip, result.port));

        // A host that answered host discovery and has no result for any of
        // its ports was scanned and has no open ports. A host behind a CDN
        // already has its record.
        let with_results: BTreeSet<IpAddr> = self.results.iter().map(|result| result.ip).collect();
        let recorded: HashSet<IpAddr> = self.hosts.iter().map(|host| host.ip).collect();
        let live = std::mem::take(&mut self.live);
        for ip in live {
            if !with_results.contains(&ip) && !recorded.contains(&ip) {
                self.add_host(ip, HostState::Up, None, None);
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
    /// number; a host with a record of its own has it after its ports, or on
    /// its own when it has none, in address order.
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
            add(csv_header(self.columns));
        }
        let hosts: HashMap<IpAddr, &HostResult> =
            self.hosts.iter().map(|host| (host.ip, host)).collect();
        let mut ips: BTreeSet<IpAddr> = self.results.iter().map(|result| result.ip).collect();
        ips.extend(hosts.keys());
        let mut next = 0;
        for ip in ips {
            while next < self.results.len() && self.results[next].ip == ip {
                let result = &self.results[next];
                match format {
                    OutputFormat::Json => add(result.json_line()),
                    OutputFormat::Csv => add(csv_line(result, self.columns)),
                    OutputFormat::Xml => {}
                }
                next += 1;
            }
            if let Some(host) = hosts.get(&ip) {
                match format {
                    OutputFormat::Json => add(host.json_line()),
                    OutputFormat::Csv => add(csv_host_line(host, self.columns)),
                    OutputFormat::Xml => {}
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
