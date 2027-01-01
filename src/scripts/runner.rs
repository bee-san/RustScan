//! Runs the selected scripts on hosts as soon as their scan is done.

use super::command::{commands_for, ScriptCommand};
use super::nmap_xml::{self, NmapScan, NseResult, XmlOutput};
use super::{process, Host, NucleiFinding, NucleiTemplates, ScriptFile};
use crate::input::ScriptsOutput;
use crate::tui::println_safe;
use crate::{detail, output, warning};
use log::debug;
use serde_derive::Serialize;
use std::convert::TryFrom;
use std::fs;
use std::net::IpAddr;
use std::process::ExitStatus;
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::mpsc::{self, Receiver, Sender};
use std::sync::{Arc, Mutex};
use std::thread::{self, JoinHandle};
use std::time::{Duration, Instant};

/// How a [`ScriptRunner`] runs scripts and reports what they did.
#[derive(Debug, Clone)]
pub struct RunnerOptions {
    /// How many hosts to run scripts on at the same time.
    pub parallel: usize,
    /// The time limit for scripts that don't set their own.
    pub timeout: Option<Duration>,
    pub output: ScriptsOutput,
    /// Leave out the `[~]` tags, for screen readers.
    pub accessible: bool,
    /// Run these after the scripts, for `--nuclei`.
    pub nuclei: Option<Arc<NucleiTemplates>>,
}

/// What one run of a script did.
#[derive(Debug, Default, Serialize)]
pub struct ScriptResult {
    /// The file name of the script, or `nmap`.
    pub script: String,
    /// The command line that ran.
    pub command: String,
    /// The open ports it was about.
    pub ports: Vec<u16>,
    /// `None` if the script did not exit by itself, or did not start.
    pub exit_code: Option<i32>,
    pub timed_out: bool,
    pub duration_ms: u64,
    pub stdout: String,
    pub stderr: String,
    /// What went wrong, if anything did.
    pub error: Option<String>,
    /// What each NSE script reported. Only set if RustScan's own Nmap call
    /// ran, with JSON output.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub nse: Option<Vec<NseResult>>,
    /// What the templates of `--nuclei` found.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub nuclei: Option<Vec<NucleiFinding>>,
}

impl ScriptResult {
    /// Adds the results from the XML that Nmap wrote about the host `ip`.
    fn read_nmap_xml(&mut self, xml: &XmlOutput, ip: IpAddr) {
        let scan = match xml {
            XmlOutput::Stdout => nmap_xml::parse_scan(&self.stdout),
            // If Nmap failed, the file can be from an earlier scan.
            XmlOutput::File(_) if self.error.is_some() => Ok(NmapScan::default()),
            XmlOutput::File(name) => fs::read(name)
                .map_err(Into::into)
                .and_then(|xml| nmap_xml::parse_scan(&String::from_utf8_lossy(&xml)))
                .map_err(|error| error.context(name.clone())),
        };
        let (results, problem) = match scan {
            Ok(scan) => {
                // Nmap looks up host names again, and some have many addresses.
                let other = scan.addresses.into_iter().find(|address| *address != ip);
                let problem = other.map(|other| match xml {
                    XmlOutput::Stdout => format!("Nmap scanned {other}, not {ip}"),
                    XmlOutput::File(name) => format!(
                        "{name} is about {other}, not {ip}. Put {{{{ip}}}} in the name to give \
                         each host its own file"
                    ),
                });
                (scan.results, problem)
            }
            Err(error) => (
                Vec::new(),
                Some(format!("Can't read the XML from Nmap: {error:#}")),
            ),
        };
        self.nse = Some(results);
        // If Nmap failed, that is the reason for a problem with its output.
        if self.error.is_none() {
            self.error = problem;
        }
    }
}

/// A host and the results of its scripts: one line of the JSON output.
#[derive(Debug, Serialize)]
struct HostReport<'h> {
    #[serde(flatten)]
    host: &'h Host,
    scripts: Vec<ScriptResult>,
}

/// Runs scripts on a fixed number of threads while the scan goes on.
///
/// Each thread takes one host at a time and runs its scripts one after
/// another, so a script can use what an earlier one left behind.
#[derive(Debug)]
pub struct ScriptRunner {
    hosts: Sender<Host>,
    threads: Vec<JoinHandle<()>>,
}

impl ScriptRunner {
    pub fn start(scripts: Vec<ScriptFile>, options: RunnerOptions) -> Self {
        let (sender, receiver) = mpsc::channel();
        let receiver = Arc::new(Mutex::new(receiver));
        let scripts = Arc::new(scripts);

        let threads = (0..options.parallel.max(1))
            .map(|_| {
                let receiver = Arc::clone(&receiver);
                let scripts = Arc::clone(&scripts);
                let options = options.clone();
                thread::spawn(move || {
                    while let Some(host) = next_host(&receiver) {
                        run_on_host(&scripts, &host, &options);
                    }
                })
            })
            .collect();

        Self {
            hosts: sender,
            threads,
        }
    }

    /// Queues a host. Returns at once.
    pub fn submit(&self, host: Host) {
        self.hosts.send(host).expect("script threads are running");
    }

    /// Waits until the scripts have run on every queued host.
    pub fn finish(self) {
        drop(self.hosts);
        for thread in self.threads {
            thread.join().expect("script threads do not panic");
        }
    }
}

/// A step of [`run_scripts`].
#[derive(Debug)]
pub enum ScriptEvent {
    /// This command line runs now.
    Started(String),
    /// It ended, or could not start.
    Finished(ScriptResult),
}

/// Runs `scripts` on `host` one after another, like a [`ScriptRunner`] does,
/// but hands over the results instead of printing them.
///
/// Once `stop` is set, the script that is running is stopped and the others
/// are left out. The scripts can't use the terminal, so that the caller can.
pub fn run_scripts(
    scripts: &[ScriptFile],
    host: &Host,
    timeout: Option<Duration>,
    stop: &AtomicBool,
    mut on_event: impl FnMut(ScriptEvent),
) {
    for (script, command) in commands_on(scripts, host) {
        if stop.load(Ordering::Relaxed) {
            return;
        }
        if let Ok(command) = &command {
            on_event(ScriptEvent::Started(command.line.clone()));
        }
        let result = run_script(script, command, timeout, Some(stop));
        on_event(ScriptEvent::Finished(result));
    }
}

fn next_host(hosts: &Mutex<Receiver<Host>>) -> Option<Host> {
    hosts.lock().unwrap().recv().ok()
}

/// The commands that `scripts` run on `host`.
fn commands_on<'s>(
    scripts: &'s [ScriptFile],
    host: &Host,
) -> Vec<(&'s ScriptFile, anyhow::Result<ScriptCommand>)> {
    let mut runs = Vec::new();
    // A host that was stopped at the open-port limit has ports a firewall
    // probably made up: no script runs on it.
    if host.stopped {
        return runs;
    }
    for script in scripts {
        match commands_for(script, host) {
            Ok(commands) => runs.extend(commands.into_iter().map(|command| (script, Ok(command)))),
            Err(error) => runs.push((script, Err(error))),
        }
    }
    runs
}

fn run_on_host(scripts: &[ScriptFile], host: &Host, options: &RunnerOptions) {
    let runs = commands_on(scripts, host);
    let nuclei = || {
        options
            .nuclei
            .as_ref()
            .filter(|_| !host.stopped)
            .map(|nuclei| nuclei.run(host))
    };

    if options.output == ScriptsOutput::Json {
        let mut scripts: Vec<_> = runs
            .into_iter()
            .map(|(script, command)| {
                let xml = command.as_ref().ok().and_then(|run| run.xml.clone());
                let mut result = run_script(script, command, options.timeout, None);
                if let Some(xml) = xml {
                    result.read_nmap_xml(&xml, host.ip);
                }
                result
            })
            .collect();
        scripts.extend(nuclei());
        let json = serde_json::to_string(&HostReport { host, scripts })
            .expect("reports have only text keys");
        println_safe(format_args!("{json}"));
        return;
    }

    if host.stopped {
        detail!(
            format!(
                "No scripts run on {}: the scan stopped there after too many open ports.",
                host.ip
            ),
            false,
            options.accessible
        );
        return;
    }

    let message = if runs.is_empty() && options.nuclei.is_none() {
        format!("No script runs on the open ports of {}", host.ip)
    } else {
        format!("Starting Script(s) on {}", host.ip)
    };
    detail!(message, false, options.accessible);

    for (script, command) in runs {
        if let Ok(command) = &command {
            output!(
                format!("Running script \"{}\" on ip {}\nDepending on the complexity of the script, results may take some time to appear.", command.line, host.ip),
                false,
                options.accessible
            );
        }
        let result = run_script(script, command, options.timeout, None);
        print_result(&result, host, options);
    }
    if let Some(result) = nuclei() {
        print_result(&result, host, options);
    }
}

fn run_script(
    script: &ScriptFile,
    command: anyhow::Result<ScriptCommand>,
    default_timeout: Option<Duration>,
    stop: Option<&AtomicBool>,
) -> ScriptResult {
    let mut result = ScriptResult {
        script: script.name(),
        ..ScriptResult::default()
    };
    let command = match command {
        Ok(command) => command,
        Err(error) => {
            result.error = Some(error.to_string());
            return result;
        }
    };
    let limit = match script.timeout {
        Some(0) => None,
        Some(seconds) => Some(Duration::from_secs(seconds)),
        None => default_timeout,
    };
    debug!("Running {command:?} with limit {limit:?}");

    let start = Instant::now();
    let was_stopped = || stop.is_some_and(|stop| stop.load(Ordering::Relaxed));
    match process::run(&command.line, process::Limits { time: limit, stop }) {
        Ok(outcome) => {
            result.stdout = String::from_utf8_lossy(&outcome.stdout).into_owned();
            result.stderr = String::from_utf8_lossy(&outcome.stderr).into_owned();
            result.timed_out = outcome.status.is_none() && !was_stopped();
            result.exit_code = outcome.status.and_then(|status| status.code());
            result.error = match outcome.status {
                Some(status) => describe_failure(status),
                None if was_stopped() => Some("Stopped".to_owned()),
                None => Some(format!(
                    "Stopped after {} seconds",
                    limit.unwrap_or_default().as_secs()
                )),
            };
        }
        Err(error) => result.error = Some(format!("Could not start: {error}")),
    }
    result.duration_ms = u64::try_from(start.elapsed().as_millis()).unwrap_or(u64::MAX);
    result.command = command.line;
    result.ports = command.ports;
    result
}

fn describe_failure(status: ExitStatus) -> Option<String> {
    if status.success() {
        return None;
    }
    Some(match status.code() {
        Some(code) => format!("Exit code = {code}"),
        // Names the signal on Unix.
        None => status.to_string(),
    })
}

fn print_result(result: &ScriptResult, host: &Host, options: &RunnerOptions) {
    let accessible = options.accessible;
    if !result.stdout.is_empty() {
        // Several scripts may be running, so the last command printed does not
        // have to be the one this comes from.
        let title = if options.parallel > 1 {
            format!("Output of {} on {}:\n", result.script, host.ip)
        } else {
            String::new()
        };
        detail!(format!("{title}{}", result.stdout), false, accessible);
    }
    if let Some(error) = &result.error {
        warning!(
            format!(
                "Error in {} on {}: {}",
                result.script,
                host.ip,
                with_stderr(error, &result.stderr)
            ),
            false,
            accessible
        );
    }
}

/// Adds the script's stderr, trimmed and bounded, to `error`: a bare exit code
/// never explains the failure.
fn with_stderr(error: &str, stderr: &str) -> String {
    const MAX_STDERR_CHARS: usize = 500;

    let stderr = stderr.trim();
    if stderr.is_empty() {
        return error.to_owned();
    }
    let mut shown: String = stderr.chars().take(MAX_STDERR_CHARS).collect();
    if stderr.chars().count() > MAX_STDERR_CHARS {
        shown.push('…');
    }
    format!("{error}: {shown}")
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn stderr_is_added_trimmed_and_bounded() {
        assert_eq!(with_stderr("Exit code = 2", " \n"), "Exit code = 2");
        assert_eq!(
            with_stderr("Exit code = 2", "python: can't open file 'x.py'\n"),
            "Exit code = 2: python: can't open file 'x.py'"
        );

        let long = with_stderr("Exit code = 1", &"é".repeat(600));
        assert!(long.ends_with('…'));
        assert_eq!(long.chars().count(), "Exit code = 1: ".len() + 500 + 1);
    }

    #[test]
    fn report_has_the_host_and_its_results() {
        let host = Host {
            ip: "192.0.2.1".parse().unwrap(),
            hostname: Some("example.com".to_owned()),
            open_ports: vec![80, 443],
            closed_ports: None,
            stopped: false,
        };
        let result = ScriptResult {
            script: "a.py".to_owned(),
            command: "python3 a.py".to_owned(),
            ports: vec![80],
            exit_code: Some(0),
            timed_out: false,
            duration_ms: 12,
            stdout: "\"hi\"\n".to_owned(),
            stderr: String::new(),
            error: None,
            nse: None,
            nuclei: None,
        };
        let report = HostReport {
            host: &host,
            scripts: vec![result],
        };

        assert_eq!(
            serde_json::to_string(&report).unwrap(),
            r#"{"ip":"192.0.2.1","hostname":"example.com","open_ports":[80,443],"scripts":[{"script":"a.py","command":"python3 a.py","ports":[80],"exit_code":0,"timed_out":false,"duration_ms":12,"stdout":"\"hi\"\n","stderr":"","error":null}]}"#
        );
    }

    #[test]
    fn stopping_ends_the_running_script_and_leaves_out_the_others() {
        let wait = if cfg!(windows) {
            "ping -n 60 127.0.0.1"
        } else {
            "sleep 60"
        };
        let script = ScriptFile {
            call_format: Some(wait.to_owned()),
            ..ScriptFile::default()
        };
        let host = Host {
            ip: "192.0.2.1".parse().unwrap(),
            hostname: None,
            open_ports: vec![80],
            closed_ports: None,
            stopped: false,
        };
        let stop = AtomicBool::new(false);
        let mut results = Vec::new();

        let scripts = [script.clone(), script];
        run_scripts(&scripts, &host, None, &stop, |event| match event {
            ScriptEvent::Started(command) => {
                assert_eq!(command, wait);
                stop.store(true, Ordering::Relaxed);
            }
            ScriptEvent::Finished(result) => results.push(result),
        });

        assert_eq!(results.len(), 1);
        assert_eq!(results[0].error.as_deref(), Some("Stopped"));
        assert!(!results[0].timed_out);
        assert!(results[0].duration_ms < 30_000);
    }

    fn nmap_result(stdout: &str, error: Option<&str>, ip: &str) -> ScriptResult {
        let mut result = ScriptResult {
            stdout: stdout.to_owned(),
            error: error.map(ToOwned::to_owned),
            ..ScriptResult::default()
        };
        result.read_nmap_xml(&XmlOutput::Stdout, ip.parse().unwrap());
        result
    }

    #[test]
    fn nmap_results_are_read_from_the_file_of_the_user() {
        let read = |name: &str, error: Option<&str>, ip: &str| {
            let mut result = ScriptResult {
                stdout: "Nmap done".to_owned(),
                error: error.map(ToOwned::to_owned),
                ..ScriptResult::default()
            };
            result.read_nmap_xml(&XmlOutput::File(name.to_owned()), ip.parse().unwrap());
            (result.nse.unwrap().len(), result.error)
        };
        let file = "fixtures/nse/scan.xml";

        assert_eq!(read(file, None, "127.0.0.1"), (6, None));
        // What is in the file is not from this run.
        let failed = Some("Exit code = 1".to_owned());
        assert_eq!(
            read(file, failed.as_deref(), "127.0.0.1"),
            (0, failed.clone())
        );

        let (_, error) = read(file, None, "192.0.2.1");
        let expected = "fixtures/nse/scan.xml is about 127.0.0.1, not 192.0.2.1. Put {{ip}} in";
        assert!(error.as_ref().unwrap().starts_with(expected), "{:?}", error);
        let (_, error) = read("fixtures/none.xml", None, "127.0.0.1");
        let expected = "Can't read the XML from Nmap: fixtures/none.xml: ";
        assert!(error.as_ref().unwrap().starts_with(expected), "{:?}", error);
    }

    #[test]
    fn nmap_results_are_added() {
        let scan = include_str!("../../fixtures/nse/scan.xml");

        let result = nmap_result(scan, None, "127.0.0.1");
        assert_eq!(result.error, None);
        assert_eq!(result.nse.as_ref().unwrap().len(), 6);
        let json = serde_json::to_value(&result).unwrap();
        assert_eq!(
            json["nse"][0],
            serde_json::json!({
                "id": "test-before", "port": null, "protocol": null,
                "output": "before", "elements": null
            })
        );

        let result = nmap_result(scan, None, "192.0.2.1");
        assert_eq!(
            result.error.unwrap(),
            "Nmap scanned 127.0.0.1, not 192.0.2.1"
        );
    }

    #[test]
    fn output_of_nmap_that_is_not_xml_is_an_error() {
        let result = nmap_result("", None, "127.0.0.1");
        assert_eq!(result.nse, Some(Vec::new()));
        assert!(result.error.unwrap().starts_with("Can't read the XML"));

        let result = nmap_result("", Some("Exit code = 1"), "127.0.0.1");
        assert_eq!(result.error.unwrap(), "Exit code = 1");
    }
}
