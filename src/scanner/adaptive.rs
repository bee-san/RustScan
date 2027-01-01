//! The connect scan with adaptive timing, see [`Timing`].

use super::errors::{diagnostic_error, is_descriptor_exhaustion, TOO_MANY_FILES};
use super::in_flight::InFlight;
use super::timing::{Probe, Timing};
use super::{
    refuse_own_connection, shutdown_both, timed_out, Next, PortStatus, ScanResults, Scanner,
    WORK_PER_TURN,
};

use futures::stream::{FuturesUnordered, StreamExt};
use log::debug;
use std::collections::{HashMap, VecDeque};
use std::future::{poll_fn, Future};
use std::io;
use std::net::{IpAddr, SocketAddr};
use std::pin::{pin, Pin};
use std::sync::{Mutex, MutexGuard, PoisonError};
use std::task::Poll;
use std::time::Duration;
use tokio::net::TcpStream;
use tokio::time::{sleep_until, timeout_at, Instant};

/// A port that is being scanned.
#[derive(Clone, Copy)]
struct Port {
    socket: SocketAddr,
    probe: Probe,
}

/// How one try to connect to a port ended.
struct Attempt {
    port: Port,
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
        // The probe of each port that is in flight, for `timing` when a host
        // is stopped before its ports could be judged.
        let mut probes: HashMap<SocketAddr, Probe> = HashMap::new();
        // Ports between two tries, and when the next one can start.
        let mut paused: VecDeque<(Instant, Port)> = VecDeque::new();
        // Ports whose next try can start.
        let mut ready = VecDeque::new();
        let mut work = 0;

        loop {
            let now = Instant::now();
            while let Some(&(start, port)) = paused.front() {
                if start > now {
                    break;
                }
                paused.pop_front();
                if lock(timing).is_urgent(&port.probe) {
                    ready.push_front(port);
                } else {
                    ready.push_back(port);
                }
            }

            let has_room = attempts.len() < lock(timing).batch_size();
            let mut next = None;
            if has_room && (ready.is_empty() || lock(timing).wants_new_ports()) {
                // A host that reached its open-port limit is not scanned any
                // more.
                next = sockets
                    .find(|socket| !results.is_stopped(socket.ip()))
                    .map(|socket| Port {
                        socket,
                        probe: lock(timing).start(),
                    });
            }
            if has_room && next.is_none() {
                next = ready.pop_front();
            }
            if let Some(port) = next {
                probes.insert(port.socket, port.probe);
            }
            let started = next.is_some();
            attempts
                .extend(next.map(|port| InFlight::new(port.socket.ip(), attempt(port, timing))));

            // Poll once without waiting; this starts the new connection.
            let mut finished = match poll_fn(|cx| Poll::Ready(attempts.poll_next_unpin(cx))).await {
                Poll::Ready(attempt) => attempt,
                Poll::Pending => None,
            };
            if started || finished.is_some() {
                work += 1;
            } else {
                // Nothing to do until a try ends or the next one can start.
                let start = paused.front().map(|&(start, _)| start);
                finished = match start.filter(|_| has_room) {
                    None if attempts.is_empty() => return,
                    None => attempts.next().await,
                    Some(start) if attempts.is_empty() => {
                        sleep_until(start).await;
                        None
                    }
                    Some(start) => timeout_at(start, attempts.next()).await.ok().flatten(),
                };
                work = 0;
            }

            // `None` is a try that was dropped: its host reached the limit.
            if let Some(Some((_, attempt))) = finished {
                probes.remove(&attempt.port.socket);
                let next = next_try(&mut lock(timing), &attempt, attempts.len());
                if let Some((pause, probe)) = next {
                    let socket = attempt.port.socket;
                    paused.push_back((Instant::now() + pause, Port { socket, probe }));
                } else {
                    match self.record_attempt(attempt, results) {
                        Next::CarryOn => {}
                        Next::StopHost(ip) => stop_host(
                            ip,
                            &mut attempts,
                            &mut paused,
                            &mut ready,
                            &mut probes,
                            timing,
                        ),
                        Next::StopScan => return,
                    }
                }
            }

            if work >= WORK_PER_TURN {
                tokio::task::yield_now().await;
                work = 0;
            }
        }
    }

    /// Returns what the scan does next once the attempt is recorded.
    fn record_attempt(&self, attempt: Attempt, results: &mut ScanResults<'_>) -> Next {
        let socket = attempt.port.socket;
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

/// Drops everything that is still to be tried on `ip`, for a host that
/// reached its open-port limit: the connections in flight and the tries that
/// are waiting for their next one. `timing` hears of them, so that the round
/// they were part of can end.
fn stop_host<T: Future>(
    ip: IpAddr,
    attempts: &mut FuturesUnordered<InFlight<T>>,
    paused: &mut VecDeque<(Instant, Port)>,
    ready: &mut VecDeque<Port>,
    probes: &mut HashMap<SocketAddr, Probe>,
    timing: &Mutex<Timing>,
) {
    let mut timing = lock(timing);
    for scan in Pin::new(attempts).iter_pin_mut() {
        if scan.ip() == ip {
            scan.cancel();
        }
    }
    probes.retain(|socket, probe| {
        let is_ours = socket.ip() == ip;
        if is_ours {
            timing.cancelled(probe);
        }
        !is_ours
    });
    paused.retain(|(_, port)| {
        let is_ours = port.socket.ip() == ip;
        if is_ours {
            timing.cancelled(&port.probe);
        }
        !is_ours
    });
    ready.retain(|port| {
        let is_ours = port.socket.ip() == ip;
        if is_ours {
            timing.cancelled(&port.probe);
        }
        !is_ours
    });
}

/// Tells `timing` how a try ended. Returns the next try if there is one, and
/// how long to wait before it.
fn next_try(timing: &mut Timing, attempt: &Attempt, in_flight: usize) -> Option<(Duration, Probe)> {
    let Port { socket, probe } = attempt.port;
    let (ip, elapsed) = (socket.ip(), attempt.elapsed);
    let next = match &attempt.result {
        Err(e) if is_descriptor_exhaustion(e) => {
            // Waiting only helps if this scan has the files open.
            assert!(in_flight > 0, "{}", TOO_MANY_FILES);
            timing.out_of_files(in_flight);
            return Some((Duration::ZERO, probe));
        }
        Err(e) if e.kind() == io::ErrorKind::TimedOut => timing.unanswered(ip, probe, elapsed),
        Err(e) if e.kind() != io::ErrorKind::ConnectionRefused => timing.failed(probe, elapsed),
        Ok(()) | Err(_) => {
            timing.answered(ip, probe, elapsed);
            None
        }
    }?;
    Some((timing.pause(ip, &next, elapsed), next))
}

/// Connects to `port` and closes the connection again, unless `timing` says
/// that it takes too long.
async fn attempt(port: Port, timing: &Mutex<Timing>) -> Attempt {
    let Port { socket, probe } = port;
    let started = Instant::now();
    let mut connect = pin!(TcpStream::connect(socket));
    let result = loop {
        let check = lock(timing).next_check(socket.ip(), &probe, started.elapsed());
        let Some(check) = check else {
            break Err(timed_out());
        };
        if let Ok(result) = timeout_at(started + check, connect.as_mut()).await {
            break result.and_then(refuse_own_connection);
        }
    };
    let elapsed = started.elapsed();

    let result = result.map(|stream| {
        if let Err(e) = shutdown_both(stream) {
            debug!("Shutdown stream error {e}");
        }
    });
    Attempt {
        port,
        elapsed,
        result,
    }
}

/// Only the scan itself uses the lock, so it is always free. It is there
/// because the future of the scan has to be `Send`.
fn lock(timing: &Mutex<Timing>) -> MutexGuard<'_, Timing> {
    timing.lock().unwrap_or_else(PoisonError::into_inner)
}
