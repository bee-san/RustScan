//! The connect scan with adaptive timing, see [`Timing`].

use super::errors::{diagnostic_error, is_descriptor_exhaustion, TOO_MANY_FILES};
use super::timing::{Probe, Timing};
use super::{shutdown_both, timed_out, PortStatus, ScanResults, Scanner, WORK_PER_TURN};

use futures::stream::{FuturesUnordered, StreamExt};
use log::debug;
use std::collections::VecDeque;
use std::future::poll_fn;
use std::io;
use std::net::SocketAddr;
use std::pin::pin;
use std::sync::{Mutex, MutexGuard, PoisonError};
use std::task::Poll;
use std::time::Duration;
use tokio::net::TcpStream;
use tokio::time::{timeout_at, Instant};

/// How one try to connect to a port ended.
struct Attempt {
    socket: SocketAddr,
    probe: Probe,
    elapsed: Duration,
    result: io::Result<()>,
}

impl Scanner {
    /// Like `scan_sockets`, but lets `timing` choose the batch size, the
    /// timeouts and the number of tries.
    pub(super) async fn scan_adaptively(
        &self,
        mut sockets: impl Iterator<Item = SocketAddr>,
        timing: &Mutex<Timing>,
        results: &mut ScanResults<'_>,
    ) {
        let mut attempts = FuturesUnordered::new();
        // These go first, so there are never more of them than the batch size.
        let mut retries = VecDeque::new();
        let mut work = 0;

        loop {
            let mut next = None;
            if attempts.len() < lock(timing).batch_size() {
                next = retries.pop_front().or_else(|| {
                    let socket = sockets.next()?;
                    Some((socket, lock(timing).start()))
                });
            }
            let started = next.is_some();
            if let Some((socket, probe)) = next {
                attempts.push(attempt(socket, probe, timing));
            }

            // Poll once without waiting; this starts the new connection.
            let mut finished = match poll_fn(|cx| Poll::Ready(attempts.poll_next_unpin(cx))).await {
                Poll::Ready(None) => return,
                Poll::Ready(attempt) => attempt,
                Poll::Pending => None,
            };
            if started || finished.is_some() {
                work += 1;
            } else {
                finished = attempts.next().await;
                work = 0;
            }

            if let Some(attempt) = finished {
                let in_flight = attempts.len();
                let retry = {
                    let mut timing = lock(timing);
                    next_try(&mut timing, &attempt, in_flight)
                };
                if let Some(probe) = retry {
                    retries.push_back((attempt.socket, probe));
                } else if self.record_attempt(attempt, results) {
                    return;
                }
            }

            if work >= WORK_PER_TURN {
                tokio::task::yield_now().await;
                work = 0;
            }
        }
    }

    /// Returns whether the scan can stop.
    fn record_attempt(&self, attempt: Attempt, results: &mut ScanResults<'_>) -> bool {
        let socket = attempt.socket;
        let result = match attempt.result {
            Ok(()) => {
                self.fmt_ports(socket);
                Ok(PortStatus::Open(socket))
            }
            Err(e) if self.report_closed && e.kind() == io::ErrorKind::ConnectionRefused => {
                self.fmt_closed_port(socket);
                Ok(PortStatus::Closed(socket))
            }
            Err(e) => {
                let debugging = log::log_enabled!(log::Level::Debug);
                Err(diagnostic_error(e, socket.ip(), debugging))
            }
        };
        results.record(socket.ip(), result)
    }
}

/// Tells `timing` how a try ended. Returns the next try if there is one.
fn next_try(timing: &mut Timing, attempt: &Attempt, in_flight: usize) -> Option<Probe> {
    let &Attempt { probe, elapsed, .. } = attempt;
    let ip = attempt.socket.ip();
    match &attempt.result {
        Err(e) if is_descriptor_exhaustion(e) => {
            // Waiting only helps if this scan has the files open.
            assert!(in_flight > 0, "{}", TOO_MANY_FILES);
            timing.out_of_files(in_flight);
            Some(probe)
        }
        Err(e) if e.kind() == io::ErrorKind::TimedOut => timing.unanswered(ip, probe, elapsed),
        Err(e) if e.kind() != io::ErrorKind::ConnectionRefused => timing.failed(probe, elapsed),
        Ok(()) | Err(_) => {
            timing.answered(ip, probe, elapsed);
            None
        }
    }
}

/// Connects to `socket` and closes the connection again, unless `timing` says
/// that it takes too long.
async fn attempt(socket: SocketAddr, probe: Probe, timing: &Mutex<Timing>) -> Attempt {
    let started = Instant::now();
    let mut connect = pin!(TcpStream::connect(socket));
    let result = loop {
        let check = lock(timing).next_check(socket.ip(), &probe, started.elapsed());
        let Some(check) = check else {
            break Err(timed_out());
        };
        if let Ok(result) = timeout_at(started + check, connect.as_mut()).await {
            break result;
        }
    };
    let elapsed = started.elapsed();

    let result = result.map(|stream| {
        if let Err(e) = shutdown_both(stream) {
            debug!("Shutdown stream error {e}");
        }
    });
    Attempt {
        socket,
        probe,
        elapsed,
        result,
    }
}

/// Only the scan itself uses the lock, so it is always free. It is there
/// because the future of the scan has to be `Send`.
fn lock(timing: &Mutex<Timing>) -> MutexGuard<'_, Timing> {
    timing.lock().unwrap_or_else(PoisonError::into_inner)
}
