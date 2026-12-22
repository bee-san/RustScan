//! Runs the selected scripts on hosts as soon as their scan is done.

use super::command::{commands_for, ScriptCommand};
use super::{process, Host, ScriptFile};
use crate::input::ScriptsOutput;
use crate::tui::println_safe;
use crate::{detail, output, warning};
use log::debug;
use serde_derive::Serialize;
use std::convert::TryFrom;
use std::process::ExitStatus;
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

fn next_host(hosts: &Mutex<Receiver<Host>>) -> Option<Host> {
    hosts.lock().unwrap().recv().ok()
}

fn run_on_host(scripts: &[ScriptFile], host: &Host, options: &RunnerOptions) {
    let mut runs = Vec::new();
    for script in scripts {
        match commands_for(script, host) {
            Ok(commands) => runs.extend(commands.into_iter().map(|command| (script, Ok(command)))),
            Err(error) => runs.push((script, Err(error))),
        }
    }

    if options.output == ScriptsOutput::Json {
        let scripts = runs
            .into_iter()
            .map(|(script, command)| run_script(script, command, options.timeout))
            .collect();
        let json = serde_json::to_string(&HostReport { host, scripts })
            .expect("reports have only text keys");
        println_safe(format_args!("{json}"));
        return;
    }

    let message = if runs.is_empty() {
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
        let result = run_script(script, command, options.timeout);
        print_result(&result, host, options);
    }
}

fn run_script(
    script: &ScriptFile,
    command: anyhow::Result<ScriptCommand>,
    default_timeout: Option<Duration>,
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
    match process::run(&command.line, limit) {
        Ok(outcome) => {
            result.stdout = String::from_utf8_lossy(&outcome.stdout).into_owned();
            result.stderr = String::from_utf8_lossy(&outcome.stderr).into_owned();
            result.timed_out = outcome.status.is_none();
            result.exit_code = outcome.status.and_then(|status| status.code());
            result.error = match outcome.status {
                Some(status) => describe_failure(status),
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
}
