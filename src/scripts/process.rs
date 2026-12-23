//! Runs a command line through the system's shell, with an optional time limit.

use std::io::{self, Read};
use std::process::{Child, Command, ExitStatus, Stdio};
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::mpsc::{self, Receiver, RecvTimeoutError, Sender};
use std::sync::{Arc, Mutex};
use std::thread;
use std::time::{Duration, Instant};

/// How long to wait for the last output of a command that was stopped.
const GRACE: Duration = Duration::from_secs(1);

/// How often to check whether to stop a command.
const CHECK_INTERVAL: Duration = Duration::from_millis(50);

/// When to stop a command that is still running.
#[derive(Debug, Clone, Copy, Default)]
pub struct Limits<'s> {
    pub time: Option<Duration>,
    /// Another thread sets this to stop the command. Such a command can't use
    /// the terminal, and Ctrl+C there does not reach it.
    pub stop: Option<&'s AtomicBool>,
}

/// The [`Limits`] of a command that has started.
#[derive(Clone, Copy)]
struct Until<'s> {
    deadline: Option<Instant>,
    stop: Option<&'s AtomicBool>,
}

impl Until<'_> {
    fn is_over(self) -> bool {
        self.deadline
            .is_some_and(|deadline| Instant::now() >= deadline)
            || self.stop.is_some_and(|stop| stop.load(Ordering::Relaxed))
    }

    /// How long to wait before the next look at [`Self::is_over`], or `None`
    /// if there is no limit.
    fn next_check(self) -> Option<Duration> {
        let left = self
            .deadline
            .map(|deadline| deadline.saturating_duration_since(Instant::now()));
        match self.stop {
            Some(_) => Some(left.map_or(CHECK_INTERVAL, |left| left.min(CHECK_INTERVAL))),
            None => left,
        }
    }
}

/// What a command did.
#[derive(Debug)]
pub struct Outcome {
    /// How the command ended, or `None` if it was stopped.
    pub status: Option<ExitStatus>,
    pub stdout: Vec<u8>,
    pub stderr: Vec<u8>,
}

/// The shell command that runs `line`.
#[cfg(not(windows))]
fn shell(line: &str) -> Command {
    let mut command = Command::new("sh");
    command.args(["-c", line]);
    command
}

/// The shell command that runs `line`.
///
/// `cmd.exe` does not split its command line like other programs do, so the
/// quoting that `Command::arg` adds would reach the script. `/s` makes it
/// remove just the outer quotes and take the rest as it is.
#[cfg(windows)]
fn shell(line: &str) -> Command {
    use std::os::windows::process::CommandExt;

    let mut command = Command::new("cmd.exe");
    command.raw_arg(format!("/d /s /c \"{line}\""));
    command
}

/// Keeps `command` away from the terminal. Nmap reads keys from there even if it
/// has no input, and puts the terminal back to how it was when Nmap started.
#[cfg(unix)]
pub fn detach(command: &mut Command) {
    use std::os::unix::process::CommandExt;

    let start_session = || {
        // SAFETY: `setsid` takes nothing and may be called after a fork.
        unsafe { libc::setsid() };
        Ok(())
    };
    // SAFETY: the function only makes that call.
    unsafe { command.pre_exec(start_session) };
}

#[cfg(windows)]
pub fn detach(command: &mut Command) {
    use std::os::windows::process::CommandExt;

    /// Gives the command a console of its own that is not shown.
    const CREATE_NO_WINDOW: u32 = 0x0800_0000;
    command.creation_flags(CREATE_NO_WINDOW);
}

/// Runs `line` and collects its output. A command that is still running when it
/// reaches one of the `limits` is stopped, along with everything it started.
///
/// # Errors
///
/// Returns an error if the shell can't be started.
pub fn run(line: &str, limits: Limits) -> io::Result<Outcome> {
    let mut command = shell(line);
    command
        .stdin(Stdio::null())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped());
    if limits.stop.is_some() {
        detach(&mut command);
    }
    let mut child = command.spawn()?;
    let until = Until {
        deadline: limits
            .time
            .and_then(|limit| Instant::now().checked_add(limit)),
        stop: limits.stop,
    };

    // Both streams have to be read at the same time, or a command that fills
    // up the other one would block.
    let (closed_sender, closed) = mpsc::channel();
    let stdout = collect(child.stdout.take(), closed_sender.clone());
    let stderr = collect(child.stderr.take(), closed_sender);

    let status = if wait_until_closed(&closed, until) {
        wait_for_exit(&mut child, until)?
    } else {
        None
    };
    if status.is_none() {
        kill_tree(&mut child);
        child.wait()?;
        // Something that got away may keep the streams open for ever.
        let grace = Until {
            deadline: Some(Instant::now() + GRACE),
            stop: None,
        };
        wait_until_closed(&closed, grace);
    }

    Ok(Outcome {
        status,
        stdout: take(&stdout),
        stderr: take(&stderr),
    })
}

/// Reads `stream` to its end on a thread of its own, then drops `closed`.
fn collect(stream: Option<impl Read + Send + 'static>, closed: Sender<()>) -> Arc<Mutex<Vec<u8>>> {
    let output = Arc::new(Mutex::new(Vec::new()));
    let shared = Arc::clone(&output);

    thread::spawn(move || {
        let mut chunk = [0; 8192];
        if let Some(mut stream) = stream {
            loop {
                match stream.read(&mut chunk) {
                    Ok(0) => break,
                    Ok(size) => shared.lock().unwrap().extend_from_slice(&chunk[..size]),
                    Err(error) if error.kind() == io::ErrorKind::Interrupted => {}
                    Err(_) => break,
                }
            }
        }
        drop(closed);
    });

    output
}

fn take(output: &Mutex<Vec<u8>>) -> Vec<u8> {
    std::mem::take(&mut *output.lock().unwrap())
}

/// Waits until both output streams are closed. Returns `false` if the time is
/// over first.
fn wait_until_closed(closed: &Receiver<()>, until: Until) -> bool {
    // Nothing is ever sent: the channel disconnects when both threads are done.
    loop {
        let Some(wait) = until.next_check() else {
            let _ = closed.recv();
            return true;
        };
        if closed.recv_timeout(wait) != Err(RecvTimeoutError::Timeout) {
            return true;
        }
        if until.is_over() {
            return false;
        }
    }
}

/// Waits for `child` to exit. Returns `None` if the time is over first.
fn wait_for_exit(child: &mut Child, until: Until) -> io::Result<Option<ExitStatus>> {
    if until.next_check().is_none() {
        return child.wait().map(Some);
    }
    // It closed its output, so it is about to exit, if it has not already.
    loop {
        if let Some(status) = child.try_wait()? {
            return Ok(Some(status));
        }
        if until.is_over() {
            return Ok(None);
        }
        thread::sleep(Duration::from_millis(10));
    }
}

/// Stops `child` and everything it started. The shell is often only the parent
/// of the program that takes so long.
#[cfg(unix)]
fn kill_tree(child: &mut Child) {
    let processes = running_processes();
    let mut family = vec![child.id() as libc::pid_t];
    let mut next = 0;
    while let Some(&parent) = family.get(next) {
        let children = processes.iter().filter(|(_, ppid)| *ppid == parent);
        family.extend(children.map(|(pid, _)| *pid));
        next += 1;
    }

    for pid in family {
        // SAFETY: `kill` only takes numbers. At worst the process is gone.
        unsafe { libc::kill(pid, libc::SIGKILL) };
    }
}

#[cfg(windows)]
fn kill_tree(child: &mut Child) {
    let _ = Command::new("taskkill")
        .args(["/T", "/F", "/PID", &child.id().to_string()])
        .stdin(Stdio::null())
        .stdout(Stdio::null())
        .stderr(Stdio::null())
        .status();
    // In case `taskkill` is missing.
    let _ = child.kill();
}

/// The ids of all running processes and their parents.
#[cfg(any(target_os = "linux", target_os = "android"))]
fn running_processes() -> Vec<(libc::pid_t, libc::pid_t)> {
    let Ok(entries) = std::fs::read_dir("/proc") else {
        return Vec::new();
    };
    entries
        .flatten()
        .filter_map(|entry| {
            let pid = entry.file_name().to_str()?.parse().ok()?;
            let stat = std::fs::read_to_string(entry.path().join("stat")).ok()?;
            // `pid (name) state ppid ...`, where the name can contain anything.
            let (_, after_name) = stat.rsplit_once(')')?;
            let ppid = after_name.split_whitespace().nth(1)?.parse().ok()?;
            Some((pid, ppid))
        })
        .collect()
}

/// The ids of all running processes and their parents.
#[cfg(all(unix, not(any(target_os = "linux", target_os = "android"))))]
fn running_processes() -> Vec<(libc::pid_t, libc::pid_t)> {
    let Ok(output) = Command::new("ps").args(["-A", "-o", "pid=,ppid="]).output() else {
        return Vec::new();
    };
    String::from_utf8_lossy(&output.stdout)
        .lines()
        .filter_map(|line| {
            let mut ids = line.split_whitespace();
            Some((ids.next()?.parse().ok()?, ids.next()?.parse().ok()?))
        })
        .collect()
}
