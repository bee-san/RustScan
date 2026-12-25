//! Reads the targets that are piped into RustScan.

use std::io::{self, stdin, BufRead, BufReader, IsTerminal, Read};
use std::sync::mpsc::{channel, RecvTimeoutError};
use std::thread;
use std::time::Duration;

/// When to say what RustScan is waiting for.
const NOTICE_AFTER: Duration = Duration::from_secs(3);
/// When to give up if nothing at all arrives.
const GIVE_UP_AFTER: Duration = Duration::from_secs(60);

/// Whether a pipe or a file was given to this program as its input.
///
/// This is not the case for a terminal, and neither for the null device, which
/// is what programs without any input usually get.
pub fn is_piped() -> bool {
    !stdin().is_terminal() && is_pipe_or_file()
}

#[cfg(unix)]
fn is_pipe_or_file() -> bool {
    use std::fs::File;
    use std::os::fd::AsFd;
    use std::os::unix::fs::FileTypeExt;

    let file_type = stdin()
        .as_fd()
        .try_clone_to_owned()
        .and_then(|stdin| File::from(stdin).metadata())
        .map(|metadata| metadata.file_type());
    // Some programs connect the ones they start through sockets.
    file_type.is_ok_and(|t| t.is_fifo() || t.is_file() || t.is_socket())
}

#[cfg(windows)]
fn is_pipe_or_file() -> bool {
    use std::os::windows::io::AsRawHandle;
    use windows_sys::Win32::Storage::FileSystem::{GetFileType, FILE_TYPE_DISK, FILE_TYPE_PIPE};

    // SAFETY: this accepts any handle, also one that is not valid.
    let file_type = unsafe { GetFileType(stdin().as_raw_handle()) };
    file_type == FILE_TYPE_PIPE || file_type == FILE_TYPE_DISK
}

/// Reads stdin to its end, which the user has asked for with `-a -`.
///
/// # Errors
///
/// Returns an error if stdin can't be read.
pub fn read() -> Result<String, String> {
    if stdin().is_terminal() {
        let end = if cfg!(windows) {
            "Ctrl+Z and Enter"
        } else {
            "Ctrl+D"
        };
        eprintln!("Enter the targets, one per line. End with {end} on a line of its own.");
    }
    read_all(stdin().lock())
}

/// Reads stdin to its end, which the user has not asked for.
///
/// A program that starts RustScan can leave a pipe open without ever writing
/// to it. This can't be told from a program that is slow to write, so it only
/// waits for a limited time until the first bytes arrive.
///
/// # Errors
///
/// Returns an error if stdin can't be read, or if nothing arrives.
pub fn read_if_used() -> Result<String, String> {
    // The thread needs a reader of its own, because the lock can't be sent.
    read_with_limits(BufReader::new(stdin()), NOTICE_AFTER, GIVE_UP_AFTER)
}

fn read_with_limits(
    mut input: impl BufRead + Send + 'static,
    notice_after: Duration,
    give_up_after: Duration,
) -> Result<String, String> {
    let (sender, receiver) = channel();
    // If nothing arrives, this thread waits until the program ends.
    thread::spawn(move || {
        // Returns as soon as there is something, or at the end. An error comes
        // back when reading.
        let _ = input.fill_buf();
        let _ = sender.send(None);
        let _ = sender.send(Some(read_all(input)));
    });

    let mut first = receiver.recv_timeout(notice_after);
    if first == Err(RecvTimeoutError::Timeout) {
        eprintln!("Waiting for targets on stdin. To name them instead, use --addresses.");
        first = receiver.recv_timeout(give_up_after.saturating_sub(notice_after));
    }
    if first == Err(RecvTimeoutError::Timeout) {
        return Err(format!(
            "no targets arrived on stdin within {} seconds. Name them with --addresses, \
             or use '-a -' to wait for as long as it takes.",
            give_up_after.as_secs()
        ));
    }
    receiver
        .iter()
        .flatten()
        .next()
        .unwrap_or_else(|| Err("could not read the targets from stdin".to_owned()))
}

/// Text that is not valid UTF-8 can't be a target, but the other lines can.
fn read_all(mut input: impl Read) -> Result<String, String> {
    let mut bytes = Vec::new();
    input
        .read_to_end(&mut bytes)
        .map_err(|e: io::Error| format!("could not read the targets from stdin: {e}"))?;
    Ok(String::from_utf8_lossy(&bytes).into_owned())
}

#[cfg(test)]
mod tests {
    use super::*;

    /// Input that has nothing for a while, and then ends.
    struct Quiet(Duration);

    impl Read for Quiet {
        fn read(&mut self, _: &mut [u8]) -> io::Result<usize> {
            thread::sleep(self.0);
            Ok(0)
        }
    }

    const SHORT: Duration = Duration::from_millis(20);
    const LONG: Duration = Duration::from_secs(60);

    #[test]
    fn everything_is_read() {
        let input = BufReader::with_capacity(4, &b"192.0.2.1\n\xff\nexample.com"[..]);
        assert_eq!(
            read_with_limits(input, LONG, LONG).unwrap(),
            "192.0.2.1\n\u{fffd}\nexample.com"
        );
        assert_eq!(read_with_limits(io::empty(), LONG, LONG).unwrap(), "");
    }

    #[test]
    fn a_pipe_that_nobody_uses_is_given_up() {
        let quiet = BufReader::new(Quiet(LONG));
        let error = read_with_limits(quiet, SHORT, SHORT * 2).unwrap_err();
        assert!(error.contains("no targets arrived"), "{}", error);

        let slow = BufReader::new(Quiet(SHORT * 5));
        assert_eq!(read_with_limits(slow, SHORT, LONG).unwrap(), "");
    }
}
