//! Core functionality for actual scanning behaviour.
use crate::generated::get_parsed_data;
use crate::port_strategy::PortStrategy;
use crate::tui::{colors_enabled, println_safe};
use log::{debug, error};

mod socket_iterator;
use socket_iterator::{GroupedSocketIterator, SocketIterator};

mod host_tracker;
pub use host_tracker::HostScan;
use host_tracker::HostTracker;

mod errors;
pub(crate) use errors::is_descriptor_exhaustion;
use errors::{diagnostic_error, ScanErrors, TOO_MANY_FILES};

mod adaptive;
mod in_flight;
use in_flight::InFlight;
mod timing;
use timing::Timing;

mod proxy;
pub use proxy::{Proxy, ProxyUrl};

#[cfg_attr(not(target_os = "linux"), path = "syn_unsupported.rs")]
mod syn;
pub use syn::check_syn_scan;
#[cfg(target_os = "linux")]
mod packet_ring;

use colored::Colorize;
use futures::stream::{FuturesUnordered, StreamExt};
use itertools::iproduct;
use std::collections::BTreeMap;
use std::future::{poll_fn, Future};
use std::pin::Pin;
use std::task::Poll;
use std::{
    collections::{HashMap, HashSet},
    io,
    net::{IpAddr, Ipv4Addr, Ipv6Addr, Shutdown, SocketAddr},
    num::{NonZeroU8, NonZeroUsize},
    sync::{Arc, Mutex},
    time::Duration,
};
use tokio::io::Interest;
use tokio::net::{TcpStream, UdpSocket};
use tokio::time::{sleep, timeout};

/// How many sockets the scan starts or finishes (counted together) between
/// two polls of the runtime's I/O driver; see `Scanner::scan_sockets`.
///
/// Every round ends with a non-blocking poll of the OS selector, so this
/// keeps the overhead far below 1% while bounding the time between two
/// polls to about a millisecond on Linux.
const WORK_PER_TURN: usize = 128;

/// The ports that a scan scans, in order, without the ports in `exclude_ports`.
pub fn ports_for(strategy: &PortStrategy, exclude_ports: &[u16]) -> Vec<u16> {
    filter_excluded_ports(strategy.order(), exclude_ports)
}

/// Keeps the generated order, including duplicate ports, while removing exclusions.
// Keep the bitmap out of the async polling frame, which runs on every wake.
#[inline(never)]
fn filter_excluded_ports(mut ports: Vec<u16>, excluded: &[u16]) -> Vec<u16> {
    if excluded.is_empty() {
        return ports;
    }

    // Bitmap setup costs more than membership checks on short port lists.
    if ports.len() < 64 {
        ports.retain(|port| !excluded.contains(port));
        return ports;
    }

    // The complete u16 port space fits in an 8 KiB bitmap.
    let mut excluded_bits = [0_u64; 1024];
    for &port in excluded {
        excluded_bits[usize::from(port) / 64] |= 1 << (port % 64);
    }
    ports.retain(|&port| excluded_bits[usize::from(port) / 64] & (1 << (port % 64)) == 0);
    ports
}

/// UDP payload lookup: port -> payload bytes
///
/// `get_parsed_data()` returns a `&'static BTreeMap<...>`, so we can store
/// references to the payload bytes without cloning them.
#[doc(hidden)]
pub type UdpPayloadLookup = HashMap<u16, &'static [u8]>;

#[doc(hidden)]
pub fn build_udp_payload_lookup(udp_map: &'static BTreeMap<Vec<u16>, Vec<u8>>) -> UdpPayloadLookup {
    let mut lookup: UdpPayloadLookup = HashMap::new();

    for (ports, payload_vec) in udp_map.iter() {
        let payload: &'static [u8] = payload_vec.as_slice();
        for &port in ports.iter() {
            // Preserve existing behavior: if duplicates exist, last insert wins.
            lookup.insert(port, payload);
        }
    }

    lookup
}

/// The class for the scanner
/// IP is data type IpAddr and is the IP address
/// start & end is where the port scan starts and ends
/// batch_size is how many ports at a time should be scanned
/// Timeout is the time RustScan should wait before declaring a port closed. As datatype Duration.
/// greppable is whether or not RustScan should print things, or wait until the end to print only the ip and open ports.
///
/// # Runtime
///
/// The futures returned by [`Scanner::run`] and [`Scanner::run_with_status`]
/// use Tokio sockets and timers, so they must be polled from within a
/// [Tokio](https://docs.rs/tokio) runtime that has both the I/O and the time
/// drivers enabled (for example `#[tokio::main]`, or a runtime built with
/// `enable_all()`). Polling them from another executor panics.
///
/// The scan never spawns tasks: every socket is driven from the one future
/// you await, so a current-thread runtime is enough (it is what the
/// `rustscan` binary uses), and the future is `Send` if you prefer to spawn
/// it on a multi-threaded runtime.
#[cfg(not(tarpaulin_include))]
#[derive(Debug)]
pub struct Scanner {
    ips: Vec<IpAddr>,
    batch_size: usize,
    timeout: Duration,
    tries: NonZeroU8,
    greppable: bool,
    port_strategy: PortStrategy,
    accessible: bool,
    exclude_ports: Vec<u16>,
    udp: bool,
    print_open_ports: bool,
    report_closed: bool,
    interval: Duration,
    host_group: usize,
    stop_after: Option<NonZeroUsize>,
    max_open_ports_per_host: Option<NonZeroUsize>,
    proxy: Option<Proxy>,
    syn: bool,
    adaptive: bool,
}

/// What a scan has found so far.
struct ScanResults<'c> {
    found_sockets: Vec<PortStatus>,
    open_ports: usize,
    stop_after: Option<NonZeroUsize>,
    /// Only there with `Scanner::with_max_open_ports_per_host`.
    host_limit: Option<HostLimit>,
    errors: ScanErrors,
    /// Only there if somebody wants to know when a host is done.
    hosts: Option<HostTracker<'c>>,
    on_event: Option<EventCallback<'c>>,
}

/// Open ports counted for each host, to stop a host at the limit the user
/// asked for: a firewall that answers on every port looks like this.
struct HostLimit {
    limit: NonZeroUsize,
    /// Open ports found so far, for the hosts that are still scanned.
    open: HashMap<IpAddr, usize>,
    /// The hosts that reached the limit and are not scanned any more.
    stopped: HashSet<IpAddr>,
}

impl HostLimit {
    fn new(limit: NonZeroUsize) -> Self {
        Self {
            limit,
            open: HashMap::new(),
            stopped: HashSet::new(),
        }
    }

    fn is_stopped(&self, ip: IpAddr) -> bool {
        self.stopped.contains(&ip)
    }

    /// Counts a port of `ip` that answered open. Returns how many open ports
    /// the host has when it reaches the limit, which stops it.
    fn record_open(&mut self, ip: IpAddr) -> Option<usize> {
        let count = {
            let count = self.open.entry(ip).or_insert(0);
            *count += 1;
            *count
        };
        if count < self.limit.get() {
            return None;
        }
        self.open.remove(&ip);
        self.stopped.insert(ip);
        Some(count)
    }
}

/// What the scan has to do after [`ScanResults::record`].
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Next {
    /// Carry on: the port is just another result.
    CarryOn,
    /// The host reached the open-port limit: start no more of its ports and
    /// drop the connections that are on their way to it.
    StopHost(IpAddr),
    /// `--stop-after` is reached: end the whole scan.
    StopScan,
}

impl ScanResults<'_> {
    fn new(
        stop_after: Option<NonZeroUsize>,
        max_open_ports_per_host: Option<NonZeroUsize>,
        errors: ScanErrors,
    ) -> Self {
        Self {
            found_sockets: Vec::new(),
            open_ports: 0,
            stop_after,
            host_limit: max_open_ports_per_host.map(HostLimit::new),
            errors,
            hosts: None,
            on_event: None,
        }
    }

    /// Takes the number of ports that the scan is about to try on each host.
    fn start(&mut self, ports_per_host: usize) {
        if let Some(on_event) = &mut self.on_event {
            on_event(ScanEvent::Started { ports_per_host });
        }
    }

    /// Whether `ip` reached its open-port limit, so no more of its ports are
    /// scanned and its results are ignored.
    fn is_stopped(&self, ip: IpAddr) -> bool {
        self.host_limit
            .as_ref()
            .is_some_and(|limit| limit.is_stopped(ip))
    }

    /// Records the outcome of one socket. Returns what the scan has to do
    /// next: carry on, stop this host, or stop the whole scan.
    fn record(&mut self, ip: IpAddr, result: io::Result<PortStatus>) -> Next {
        // The ports of a host that was stopped are done, also the ones that
        // were in flight: nothing is found on a host that lies.
        if self.is_stopped(ip) {
            return Next::CarryOn;
        }
        if let Some(hosts) = &mut self.hosts {
            hosts.record(ip, &result);
        }
        if let Some(on_event) = &mut self.on_event {
            let status = result.as_ref().ok().copied();
            on_event(ScanEvent::Scanned { ip, status });
        }
        let mut stopped_after = None;
        match result {
            Ok(status) => {
                self.found_sockets.push(status);
                if matches!(status, PortStatus::Open(_)) {
                    self.open_ports += 1;
                    let limit = self.host_limit.as_mut();
                    stopped_after = limit.and_then(|limit| limit.record_open(ip));
                }
            }
            Err(error) => {
                self.errors.record(error);
            }
        }
        if let Some(open_ports) = stopped_after {
            if let Some(hosts) = &mut self.hosts {
                hosts.stop_host(ip);
            }
            if let Some(on_event) = &mut self.on_event {
                on_event(ScanEvent::HostStopped { ip, open_ports });
            }
            // `--stop-after` can be reached by the same port.
            return if self.found_enough() {
                Next::StopScan
            } else {
                Next::StopHost(ip)
            };
        }
        if self.found_enough() {
            Next::StopScan
        } else {
            Next::CarryOn
        }
    }

    /// Whether the scan has found the number of open ports asked for with
    /// [`Scanner::with_stop_after`]. Never true without it.
    fn found_enough(&self) -> bool {
        self.stop_after
            .is_some_and(|count| self.open_ports >= count.get())
    }

    /// Reports the hosts that are left, and returns what was found.
    fn finish(mut self) -> Vec<PortStatus> {
        if let Some(hosts) = self.hosts.take() {
            hosts.finish();
        }
        debug!(
            "Typical socket connection errors {:?}",
            self.errors.messages()
        );
        debug!("Sockets found: {:?}", self.found_sockets);
        self.found_sockets
    }
}

/// The outcome for a single socket, as returned by [`Scanner::run_with_status`].
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum PortStatus {
    /// The TCP connection succeeded, or the UDP target answered.
    Open(SocketAddr),
    /// The target actively refused the TCP connection (for example with a
    /// RST). Only reported when [`Scanner::with_closed_ports`] is enabled.
    Closed(SocketAddr),
}

/// How a [`Scanner`] finds out whether a port is open.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ScanMethod {
    /// Opens a TCP connection.
    Connect,
    /// Sends the first packet of a TCP connection.
    Syn,
    /// Asks a SOCKS5 proxy to open a TCP connection.
    Proxy,
    /// Sends a UDP packet and waits for an answer.
    Udp,
}

/// A step of a running scan, for [`Scanner::run_with_events`].
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[non_exhaustive]
pub enum ScanEvent {
    /// The scan starts, with this many ports to scan on each host.
    Started { ports_per_host: usize },
    /// One port of the host `ip` is done. `status` is `None` if the port gave
    /// no answer, or is closed and the scanner does not report closed ports.
    Scanned {
        ip: IpAddr,
        status: Option<PortStatus>,
    },
    /// The host `ip` reached the open-port limit of
    /// [`Scanner::with_max_open_ports_per_host`]. No more of its ports are
    /// scanned, and `open_ports` of them were found. A host that answers on
    /// every port gets here, probably because of a firewall.
    HostStopped { ip: IpAddr, open_ports: usize },
}

type HostCallback<'c> = &'c mut (dyn FnMut(HostScan) + Send);
type EventCallback<'c> = &'c mut (dyn FnMut(ScanEvent) + Send);

// Allowing too many arguments for clippy.
#[allow(clippy::too_many_arguments)]
impl Scanner {
    pub fn new(
        ips: &[IpAddr],
        batch_size: usize,
        timeout: Duration,
        tries: u8,
        greppable: bool,
        port_strategy: PortStrategy,
        accessible: bool,
        exclude_ports: Vec<u16>,
        udp: bool,
    ) -> Self {
        Self {
            batch_size,
            timeout,
            tries: NonZeroU8::new(std::cmp::max(tries, 1)).unwrap(),
            greppable,
            port_strategy,
            ips: ips.iter().map(ToOwned::to_owned).collect(),
            accessible,
            exclude_ports,
            udp,
            print_open_ports: false,
            report_closed: false,
            interval: Duration::ZERO,
            host_group: 0,
            stop_after: None,
            max_open_ports_per_host: None,
            proxy: None,
            syn: false,
            adaptive: false,
        }
    }

    /// Enables the CLI's incremental open-port output.
    ///
    /// Library callers are quiet by default and can inspect the sockets returned by [`Self::run`].
    #[must_use]
    pub fn with_open_port_output(mut self) -> Self {
        self.print_open_ports = true;
        self
    }

    /// Also reports TCP ports that actively refuse the connection, as
    /// [`PortStatus::Closed`] from [`Self::run_with_status`].
    ///
    /// Ports that time out are still treated as filtered and are not reported.
    /// UDP scans never report closed ports.
    #[must_use]
    pub fn with_closed_ports(mut self) -> Self {
        self.report_closed = true;
        self
    }

    /// Waits `interval` after scanning one port (on every address) before
    /// scanning the next port, for slow, low-noise scans.
    ///
    /// Within a port, up to `batch_size` addresses are still scanned
    /// concurrently. A zero interval (the default) scans all sockets in
    /// batches without any delay.
    #[must_use]
    pub fn with_interval(mut self, interval: Duration) -> Self {
        self.interval = interval;
        self
    }

    /// Scans `hosts` addresses at a time instead of all of them together, so
    /// that the first ones are done long before the last ones. Zero (the
    /// default) scans all of them together.
    ///
    /// The scan takes as long either way, but with fewer hosts to spread the
    /// batch over, each one gets more connections at the same time.
    #[must_use]
    pub fn with_host_group(mut self, hosts: usize) -> Self {
        self.host_group = hosts;
        self
    }

    /// Ends the scan as soon as `count` open ports have been found, counted
    /// over all addresses. Connection attempts still in flight are dropped.
    #[must_use]
    pub fn with_stop_after(mut self, count: NonZeroUsize) -> Self {
        self.stop_after = Some(count);
        self
    }

    /// Stops scanning a host once `count` of its ports were found open: no
    /// more ports of that host are started, the connections on their way to
    /// it are dropped, and the other hosts go on. The results of those
    /// `count` ports are kept and no others for that host.
    ///
    /// A host that answers on every port, probably because of a firewall,
    /// would otherwise be scanned to the end and fill the results. Closed
    /// ports do not count.
    #[must_use]
    pub fn with_max_open_ports_per_host(mut self, count: NonZeroUsize) -> Self {
        self.max_open_ports_per_host = Some(count);
        self
    }

    /// Connects to the targets through a SOCKS5 proxy instead of directly.
    ///
    /// The timeout then covers connecting to the proxy as well. UDP scans
    /// don't use the proxy.
    #[must_use]
    pub fn with_proxy(mut self, proxy: Proxy) -> Self {
        self.proxy = Some(proxy);
        self
    }

    /// Scans TCP ports with SYN probes (a "half-open" scan) instead of
    /// connecting to them. UDP scans and scans through a proxy ignore this.
    ///
    /// This needs Linux and permission to open raw sockets. The scanner runs
    /// a connect scan when they are not available; call [`check_syn_scan`]
    /// first to find out. A SYN scan uses no file descriptor per port, so
    /// `batch_size` need not stay below the open file limit.
    #[must_use]
    pub fn with_syn_scan(mut self) -> Self {
        self.syn = true;
        self
    }

    /// Adjusts the timing to the answers of the targets.
    ///
    /// The timeout given to [`Self::new`] is then the longest one, and a host
    /// that answers quickly gets a shorter one. `batch_size` is the largest
    /// batch size, which is lowered if many answers are lost or if the system
    /// runs out of file descriptors. Ports that don't answer within a
    /// shorter timeout are tried at least twice.
    ///
    /// UDP scans and scans through a proxy ignore this, and on Windows so do
    /// scans that report closed ports.
    #[must_use]
    pub fn with_adaptive_timing(mut self) -> Self {
        self.adaptive = true;
        self
    }

    /// How this scanner scans.
    pub fn method(&self) -> ScanMethod {
        if self.udp {
            ScanMethod::Udp
        } else if self.proxy.is_some() {
            ScanMethod::Proxy
        } else if self.syn {
            ScanMethod::Syn
        } else {
            ScanMethod::Connect
        }
    }

    /// The ports that are scanned on each address. A random order is another
    /// one each time.
    pub fn ports(&self) -> Vec<u16> {
        ports_for(&self.port_strategy, &self.exclude_ports)
    }

    /// Runs scan_range with chunk sizes
    /// If you want to run RustScan normally, this is the entry point used
    /// Returns all open sockets.
    pub async fn run(&self) -> Vec<SocketAddr> {
        self.run_with_status()
            .await
            .into_iter()
            .filter_map(|status| match status {
                PortStatus::Open(socket) => Some(socket),
                PortStatus::Closed(_) => None,
            })
            .collect()
    }

    /// Like [`Self::run`], but returns the status of every socket that gave a
    /// definitive answer: open sockets, plus closed sockets when
    /// [`Self::with_closed_ports`] is enabled.
    pub async fn run_with_status(&self) -> Vec<PortStatus> {
        self.run_unconstrained(None, None).await
    }

    /// Like [`Self::run_with_status`], and also calls `on_host_done` as soon as
    /// the last port of a host has been scanned, while the scan of other hosts
    /// goes on. Hosts without any result are left out.
    ///
    /// The scan waits for `on_host_done`, so it should return quickly.
    pub async fn run_with_hosts(
        &self,
        on_host_done: &mut (dyn FnMut(HostScan) + Send),
    ) -> Vec<PortStatus> {
        self.run_unconstrained(Some(on_host_done), None).await
    }

    /// Like [`Self::run_with_status`], and also calls `on_event` for every port
    /// as soon as it is scanned, to show the progress of the scan.
    ///
    /// The scan waits for `on_event`, so it should return quickly. To end the
    /// scan early, drop the future.
    pub async fn run_with_events(
        &self,
        on_event: &mut (dyn FnMut(ScanEvent) + Send),
    ) -> Vec<PortStatus> {
        self.run_unconstrained(None, Some(on_event)).await
    }

    /// Does what [`Self::run_with_hosts`] and [`Self::run_with_events`] do in
    /// one scan.
    pub async fn run_with_hosts_and_events(
        &self,
        on_host_done: &mut (dyn FnMut(HostScan) + Send),
        on_event: &mut (dyn FnMut(ScanEvent) + Send),
    ) -> Vec<PortStatus> {
        self.run_unconstrained(Some(on_host_done), Some(on_event))
            .await
    }

    async fn run_unconstrained<'c>(
        &self,
        on_host_done: Option<HostCallback<'c>>,
        on_event: Option<EventCallback<'c>>,
    ) -> Vec<PortStatus> {
        // Every in-flight socket is polled from this single future through a
        // `FuturesUnordered`. Under Tokio's cooperative budget the future
        // would be forced to yield after ~128 sockets made progress, and the
        // `FuturesUnordered` would then re-poll every other ready socket just
        // to have it return `Pending` again. Opt out; `scan_sockets` yields to
        // the runtime by itself, in rounds of `WORK_PER_TURN` sockets.
        tokio::task::unconstrained(self.scan(on_host_done, on_event)).await
    }

    async fn scan<'c>(
        &self,
        on_host_done: Option<HostCallback<'c>>,
        on_event: Option<EventCallback<'c>>,
    ) -> Vec<PortStatus> {
        let ports = self.ports();
        let errors = ScanErrors::new(log::log_enabled!(log::Level::Debug), self.ips.len() * 1000);
        let mut results = ScanResults::new(self.stop_after, self.max_open_ports_per_host, errors);
        results.hosts = on_host_done.map(|callback| HostTracker::new(ports.len(), callback));
        results.on_event = on_event;

        // Build UDP payload lookup once (only if we are scanning UDP).
        // This avoids cloning a big map into every spawned future and turns
        // payload selection from O(n) to O(1).
        let udp_payloads: Option<Arc<UdpPayloadLookup>> = if self.udp {
            Some(Arc::new(build_udp_payload_lookup(get_parsed_data())))
        } else {
            None
        };

        debug!("Start scanning sockets. \nBatch size {}\nNumber of ip-s {}\nNumber of ports {}\nTargets all together {}\nInterval between ports {:?}",
            self.batch_size,
            self.ips.len(),
            ports.len(),
            (self.ips.len() * ports.len()),
            self.interval);

        // SYN probes cannot be sent through a proxy, and must not bypass it.
        if self.syn && !self.udp && self.proxy.is_none() {
            // Boxed, to keep the future of the other scans small.
            match Box::pin(self.syn_scan(&ports, &mut results)).await {
                Ok(()) => return results.finish(),
                Err(e) => error!("No SYN scan possible, running a connect scan instead: {e}"),
            }
        }

        results.start(ports.len());

        // Windows takes about a second to report a closed port, which is far
        // longer than an open port needs to answer.
        let is_too_early = cfg!(windows) && self.report_closed;
        let timing = (self.adaptive && !self.udp && self.proxy.is_none() && !is_too_early)
            .then(|| Mutex::new(self.timing()));
        let groups = self.host_groups(&self.ips);

        if self.interval.is_zero() {
            // The next group starts while the last sockets of the one before
            // are still in flight, so the batch stays full.
            let sockets = GroupedSocketIterator::new(groups, &ports);
            self.scan_batches(sockets, &udp_payloads, timing.as_ref(), &mut results)
                .await;
        } else {
            // Scan one port (on every address of the group) at a time and wait
            // `interval` before moving on to the next port.
            for (i, (ips, port)) in iproduct!(groups, &ports).enumerate() {
                if i > 0 {
                    sleep(self.interval).await;
                }
                let sockets = SocketIterator::new(ips, std::slice::from_ref(port));
                self.scan_batches(sockets, &udp_payloads, timing.as_ref(), &mut results)
                    .await;
                if results.found_enough() {
                    break;
                }
            }
        }

        results.finish()
    }

    /// Splits `ips` into the groups that are scanned one after another.
    fn host_groups<'i>(&self, ips: &'i [IpAddr]) -> std::slice::Chunks<'i, IpAddr> {
        ips.chunks(match self.host_group {
            0 => ips.len().max(1),
            hosts => hosts,
        })
    }

    fn timing(&self) -> Timing {
        Timing::new(
            self.batch_size,
            self.timeout,
            self.tries.get(),
            self.adaptive,
        )
    }

    async fn scan_batches(
        &self,
        sockets: impl Iterator<Item = SocketAddr>,
        udp_payloads: &Option<Arc<UdpPayloadLookup>>,
        timing: Option<&Mutex<Timing>>,
        results: &mut ScanResults<'_>,
    ) {
        match timing {
            // Boxed, to keep the future of the other scans small.
            Some(timing) => Box::pin(self.scan_adaptively(sockets, timing, results)).await,
            None => self.scan_sockets(sockets, udp_payloads, results).await,
        }
    }

    /// Scans every socket yielded by `sockets`, keeping at most `batch_size`
    /// connection attempts in flight.
    ///
    /// Starts sockets and handles finished ones in rounds of at most
    /// [`WORK_PER_TURN`] of either, and lets the runtime poll for I/O and fire
    /// timers between rounds. One poll of the scan future otherwise lasts
    /// until no socket is ready, which can take long: starting a whole large
    /// batch at once, or a run of UDP probes that all finish straight away.
    /// Sockets that finish in the meantime are only noticed once the poll
    /// ends, so their results come late, and if the poll outlasts the timeout
    /// their timers fire before their answers are seen.
    ///
    /// Returns early once [`Self::with_stop_after`]'s count is reached, and
    /// drops the connections to a host that reaches
    /// [`Self::with_max_open_ports_per_host`]'s count, whose scans in flight
    /// then answer `None`.
    async fn scan_sockets(
        &self,
        mut sockets: impl Iterator<Item = SocketAddr>,
        udp_payloads: &Option<Arc<UdpPayloadLookup>>,
        results: &mut ScanResults<'_>,
    ) {
        let mut ftrs = FuturesUnordered::new();

        loop {
            let mut work = 0;
            while work < WORK_PER_TURN {
                let mut started = false;
                if ftrs.len() < self.batch_size {
                    // A host that reached its open-port limit is not scanned
                    // any more.
                    for socket in sockets.by_ref() {
                        if results.is_stopped(socket.ip()) {
                            continue;
                        }
                        let ip = socket.ip();
                        let scan = self.scan_socket(socket, udp_payloads.clone());
                        ftrs.push(InFlight::new(ip, scan));
                        started = true;
                        work += 1;
                        break;
                    }
                }

                // Poll once without waiting; this starts the new socket.
                match poll_fn(|cx| Poll::Ready(ftrs.poll_next_unpin(cx))).await {
                    Poll::Ready(Some(outcome)) => {
                        work += 1;
                        if let Some((ip, result)) = outcome {
                            match results.record(ip, result) {
                                Next::CarryOn => {}
                                Next::StopHost(ip) => cancel_host(&mut ftrs, ip),
                                Next::StopScan => return,
                            }
                        }
                    }
                    // Nothing in flight and nothing left to start.
                    Poll::Ready(None) => return,
                    // Nothing has finished; keep starting sockets while there is room.
                    Poll::Pending if started => {}
                    Poll::Pending => break,
                }
            }

            if work >= WORK_PER_TURN {
                tokio::task::yield_now().await;
            } else {
                // The batch is full (or complete) and every socket in it is
                // waiting on the network.
                match ftrs.next().await {
                    Some(outcome) => {
                        if let Some((ip, result)) = outcome {
                            match results.record(ip, result) {
                                Next::CarryOn => {}
                                Next::StopHost(ip) => cancel_host(&mut ftrs, ip),
                                Next::StopScan => return,
                            }
                        }
                    }
                    None => return,
                }
            }
        }
    }

    /// Given a socket, scan it self.tries times.
    /// Turns the address into a SocketAddr
    /// Deals with the `<result>` type
    /// Panics if the OS reports descriptor exhaustion.
    /// Other failures retain their I/O error, with target context for debug diagnostics.
    /// If no errors occur, it returns the port number in Result to signify the port is open.
    /// This function mainly deals with the logic of Results handling.
    /// # Example
    ///
    /// ```compile_fail
    /// scanner.scan_socket(socket)
    /// ```
    ///
    /// Note: `self` must contain `self.ip`.
    async fn scan_socket(
        &self,
        socket: SocketAddr,
        udp_payloads: Option<Arc<UdpPayloadLookup>>,
    ) -> io::Result<PortStatus> {
        if self.udp {
            return self.scan_udp_socket(socket, udp_payloads).await;
        }

        let tries = self.tries.get();
        for nr_try in 1..=tries {
            match self.connect(socket).await {
                Ok(tcp_stream) => {
                    debug!("Connection was successful, shutting down stream {}", socket);
                    if let Err(e) = shutdown_both(tcp_stream) {
                        debug!("Shutdown stream error {}", e);
                    }
                    self.fmt_ports(socket);

                    debug!("Return Ok after {nr_try} tries");
                    return Ok(PortStatus::Open(socket));
                }
                Err(e) => {
                    // A refused connection is a definitive answer, so there is
                    // no point in retrying it.
                    if self.report_closed && e.kind() == io::ErrorKind::ConnectionRefused {
                        self.fmt_closed_port(socket);
                        return Ok(PortStatus::Closed(socket));
                    }

                    assert!(!is_descriptor_exhaustion(&e), "{}", TOO_MANY_FILES);

                    if nr_try == tries {
                        return Err(diagnostic_error(
                            e,
                            socket.ip(),
                            log::log_enabled!(log::Level::Debug),
                        ));
                    }
                }
            };
        }
        unreachable!();
    }

    async fn scan_udp_socket(
        &self,
        socket: SocketAddr,
        udp_payloads: Option<Arc<UdpPayloadLookup>>,
    ) -> io::Result<PortStatus> {
        let payload: &[u8] = udp_payloads
            .as_ref()
            .and_then(|m| m.get(&socket.port()).copied())
            .unwrap_or(b"");

        let tries = self.tries.get();
        for _ in 1..=tries {
            match self.udp_scan(socket, payload, self.timeout).await {
                Ok(true) => return Ok(PortStatus::Open(socket)),
                Ok(false) => continue,
                Err(e) => return Err(e),
            }
        }

        Err(io::Error::other(format!(
            "UDP scan timed-out for all tries on socket {socket}"
        )))
    }

    /// Performs the connection to the socket with timeout
    /// # Example
    ///
    /// ```compile_fail
    /// # use std::net::{IpAddr, Ipv6Addr, SocketAddr};
    /// let port: u16 = 80;
    /// // ip is an IpAddr type
    /// let ip = IpAddr::V6(Ipv6Addr::new(0, 0, 0, 0, 0, 0, 0, 1));
    /// let socket = SocketAddr::new(ip, port);
    /// scanner.connect(socket);
    /// // returns Result which is either Ok(stream) for port is open, or Er for port is closed.
    /// // Timeout occurs after self.timeout seconds
    /// ```
    ///
    async fn connect(&self, socket: SocketAddr) -> io::Result<TcpStream> {
        let connect = async {
            match &self.proxy {
                // Boxed to keep the state of direct connections small.
                Some(proxy) => Box::pin(proxy.connect(socket)).await,
                None => TcpStream::connect(socket).await,
            }
        };
        timeout(self.timeout, connect)
            .await
            .unwrap_or_else(|_elapsed| Err(timed_out()))
            .and_then(refuse_own_connection)
    }

    /// Binds a non-blocking UDP socket on the unspecified address of the
    /// target's address family, so we can send and receive packets.
    fn udp_bind(socket: SocketAddr) -> io::Result<std::net::UdpSocket> {
        let local_addr = match socket {
            SocketAddr::V4(_) => SocketAddr::from((Ipv4Addr::UNSPECIFIED, 0)),
            SocketAddr::V6(_) => SocketAddr::from((Ipv6Addr::UNSPECIFIED, 0)),
        };

        let udp_socket = std::net::UdpSocket::bind(local_addr)?;
        udp_socket.set_nonblocking(true)?;
        Ok(udp_socket)
    }

    /// Performs a UDP scan on the specified socket with a payload and wait duration
    /// # Example
    ///
    /// ```compile_fail
    /// # use std::net::{IpAddr, Ipv6Addr, SocketAddr};
    /// # use std::time::Duration;
    /// let port: u16 = 123;
    /// // ip is an IpAddr type
    /// let ip = IpAddr::V6(Ipv6Addr::new(0, 0, 0, 0, 0, 0, 0, 1));
    /// let socket = SocketAddr::new(ip, port);
    /// let payload = vec![0, 1, 2, 3];
    /// let wait = Duration::from_secs(1);
    /// let result = scanner.udp_scan(socket, payload, wait).await;
    /// // returns Result which is either Ok(true) if response received, or Ok(false) if timed out.
    /// // Err is returned for other I/O errors.
    async fn udp_scan(
        &self,
        socket: SocketAddr,
        payload: &[u8],
        wait: Duration,
    ) -> io::Result<bool> {
        let udp_socket = match Self::udp_bind(socket) {
            Ok(udp_socket) => udp_socket,
            Err(e) => {
                debug!("Error binding UDP socket: {e:?}");
                return Err(e);
            }
        };
        let mut buf = [0u8; 1024];

        udp_socket.connect(socket)?;
        // The system can give the probe the scanned port of this computer as
        // its own port, if nothing else uses it. The probe then answers itself.
        let is_own_port = matches!(
            (udp_socket.local_addr(), udp_socket.peer_addr()),
            (Ok(own), Ok(peer)) if own == peer
        );

        // Send the probe and try the first receive straight away, as
        // async-std did. Tokio's readiness-based I/O would first wait for the
        // reactor to report the socket ready, costing every probe extra trips
        // through the event loop, while the probe can almost always be sent
        // immediately and, on the local host, the answer (often an ICMP "port
        // unreachable", seen as a refused connection) is usually already
        // there when the send returns. The socket is only registered with
        // Tokio when we really have to wait.
        let sent = match udp_socket.send(payload) {
            Ok(_) => true,
            Err(e) if e.kind() == io::ErrorKind::WouldBlock => false,
            Err(e) => return Err(e),
        };
        let early = if sent {
            udp_socket.recv(&mut buf)
        } else {
            Err(io::ErrorKind::WouldBlock.into())
        };

        let received = match early {
            Err(e) if e.kind() == io::ErrorKind::WouldBlock => {
                let udp_socket = UdpSocket::from_std(udp_socket)?;
                if !sent {
                    udp_socket.send(payload).await?;
                }
                match timeout(wait, recv_or_error(&udp_socket, &mut buf)).await {
                    Ok(received) => received,
                    // Nothing came back in time.
                    Err(_elapsed) => return Ok(false),
                }
            }
            early => early,
        };

        match received {
            Ok(_) if is_own_port => Err(io::ErrorKind::ConnectionRefused.into()),
            Ok(size) => {
                debug!("Received {size} bytes");
                self.fmt_ports(socket);
                Ok(true)
            }
            Err(e) if e.kind() == io::ErrorKind::TimedOut => Ok(false),
            Err(e) => Err(e),
        }
    }

    /// Formats and prints the port status
    fn fmt_ports(&self, socket: SocketAddr) {
        if self.print_open_ports && !self.greppable {
            if self.accessible || !colors_enabled() {
                println_safe(format_args!("Open {socket}"));
            } else {
                println_safe(format_args!("Open {}", socket.to_string().purple()));
            }
        }
    }

    /// Prints a closed port (CLI output only, never in greppable mode).
    fn fmt_closed_port(&self, socket: SocketAddr) {
        if self.print_open_ports && !self.greppable {
            if self.accessible || !colors_enabled() {
                println_safe(format_args!("Closed {socket}"));
            } else {
                println_safe(format_args!("Closed {}", socket.to_string().red()));
            }
        }
    }
}

/// Drops the scans in flight to `ip`, for a host that reached its open-port
/// limit. Each of them answers `None` on its next poll, and the connection it
/// was opening goes with it.
fn cancel_host<F: Future>(ftrs: &mut FuturesUnordered<InFlight<F>>, ip: IpAddr) {
    for scan in Pin::new(ftrs).iter_pin_mut() {
        if scan.ip() == ip {
            scan.cancel();
        }
    }
}

/// Reports a connection that reached itself as refused.
///
/// In a scan of this computer, the system can give a connection the scanned
/// port as its own port, which it only does if nothing listens there. The
/// connection then reaches itself and looks like an open port.
fn refuse_own_connection(stream: TcpStream) -> io::Result<TcpStream> {
    match (stream.local_addr(), stream.peer_addr()) {
        (Ok(own), Ok(peer)) if own == peer => Err(io::ErrorKind::ConnectionRefused.into()),
        // An error here means that the other side has closed the connection.
        _ => Ok(stream),
    }
}

/// Shuts down both halves of a connected stream before it is closed, as the
/// async-std implementation did (`TcpStream::shutdown(Shutdown::Both)`).
///
/// Tokio only offers an asynchronous write-side shutdown, so take the socket
/// back from the reactor and shut it down synchronously instead.
fn shutdown_both(stream: TcpStream) -> io::Result<()> {
    stream.into_std()?.shutdown(Shutdown::Both)
}

/// Waits for a datagram on a connected UDP socket, or for the error the
/// system queued for it: an ICMP "port unreachable" is reported as a refused
/// connection, which is how closed UDP ports are told apart from filtered
/// ones.
///
/// `UdpSocket::recv` alone does not do this on Linux: a queued ICMP error
/// only raises `EPOLLERR`, which Tokio does not count as readable, so `recv`
/// would sleep until the timeout. async-io treated `EPOLLERR` as readable.
async fn recv_or_error(socket: &UdpSocket, buf: &mut [u8]) -> io::Result<usize> {
    loop {
        let ready = socket.ready(Interest::READABLE | Interest::ERROR).await?;

        if ready.is_readable() {
            match socket.try_recv(buf) {
                // A spurious wake-up; wait again (unless the socket is closed
                // for reading, which would wake us up forever).
                Err(e) if e.kind() == io::ErrorKind::WouldBlock && !ready.is_read_closed() => {}
                received => return received,
            }
        }

        if ready.is_error() {
            // Take (and clear) the queued error. `WouldBlock` when there is
            // none makes Tokio clear the error readiness, so this cannot spin.
            let queued = socket.try_io(Interest::ERROR, || {
                socket
                    .take_error()?
                    .map_or_else(|| Err(io::ErrorKind::WouldBlock.into()), Ok)
            });
            match queued {
                Ok(error) => return Err(error),
                Err(e) if e.kind() == io::ErrorKind::WouldBlock => {}
                Err(e) => return Err(e),
            }
        }
    }
}

/// The error reported for a connection attempt that hit the timeout; the same
/// kind and message async-std's `io::timeout` used.
fn timed_out() -> io::Error {
    io::Error::new(io::ErrorKind::TimedOut, "future timed out")
}

#[cfg(test)]
mod tests {
    use super::*;

    use crate::input::{PortRanges, ScanOrder};
    use std::collections::HashSet;

    // These tests never open sockets: they only build a `Scanner` (and its
    // futures), run a scan that has no socket to scan, or inspect the payload
    // table generated by build.rs.

    fn test_scanner() -> Scanner {
        let addrs = vec!["127.0.0.1".parse::<IpAddr>().unwrap()];
        let strategy = PortStrategy::pick(&Some(PortRanges(vec![(1, 1)])), None, ScanOrder::Serial);
        Scanner::new(
            &addrs,
            1,
            Duration::from_millis(100),
            1,
            false,
            strategy,
            false,
            Vec::new(),
            false,
        )
    }

    #[test]
    fn port_exclusions_preserve_order_duplicates_and_boundaries() {
        let inputs = [
            Vec::new(),
            vec![65535, 0, 80, 443, 80, 65535, 1],
            (0..=65535).collect(),
            PortStrategy::pick(&Some(PortRanges(vec![(0, 1023)])), None, ScanOrder::Random).order(),
        ];
        let exclusions = [
            Vec::new(),
            vec![0],
            vec![0, 65535, 0, 443],
            (0..1024).collect(),
            (0..=65535).collect(),
        ];

        for ports in inputs {
            for excluded in &exclusions {
                let excluded_set: HashSet<_> = excluded.iter().copied().collect();
                let expected: Vec<u16> = ports
                    .iter()
                    .filter(|&port| !excluded_set.contains(port))
                    .copied()
                    .collect();
                assert_eq!(filter_excluded_ports(ports.clone(), excluded), expected);
            }
        }
    }

    #[test]
    fn library_scanner_is_quiet_by_default() {
        let scanner = test_scanner();

        assert!(!scanner.print_open_ports);
    }

    #[test]
    fn cli_can_enable_open_port_output() {
        let scanner = test_scanner().with_open_port_output();

        assert!(scanner.print_open_ports);
    }

    #[test]
    fn closed_ports_are_not_reported_by_default() {
        assert!(!test_scanner().report_closed);
    }

    #[test]
    fn closed_port_reporting_is_opt_in() {
        assert!(test_scanner().with_closed_ports().report_closed);
    }

    #[test]
    fn syn_scan_is_opt_in() {
        assert!(!test_scanner().syn);
        assert!(test_scanner().with_syn_scan().syn);
    }

    #[test]
    fn adaptive_timing_is_opt_in() {
        assert!(!test_scanner().adaptive);
        assert!(test_scanner().with_adaptive_timing().adaptive);
    }

    #[test]
    fn no_interval_by_default() {
        assert!(test_scanner().interval.is_zero());
    }

    #[test]
    fn with_interval_sets_the_delay_between_ports() {
        let scanner = test_scanner().with_interval(Duration::from_millis(250));

        assert_eq!(scanner.interval, Duration::from_millis(250));
    }

    #[test]
    fn stop_after_counts_open_ports_only() {
        let socket = SocketAddr::from(([127, 0, 0, 1], 80));
        let mut results = ScanResults::new(NonZeroUsize::new(2), None, ScanErrors::new(false, 0));
        let mut record = |result| results.record(socket.ip(), result);

        assert_eq!(record(Ok(PortStatus::Open(socket))), Next::CarryOn);
        assert_eq!(record(Ok(PortStatus::Closed(socket))), Next::CarryOn);
        assert_eq!(record(Err(timed_out())), Next::CarryOn);
        assert_eq!(record(Ok(PortStatus::Open(socket))), Next::StopScan);
    }

    #[test]
    fn scans_do_not_stop_early_by_default() {
        let socket = SocketAddr::from(([127, 0, 0, 1], 80));

        assert_eq!(test_scanner().stop_after, None);
        assert_eq!(test_scanner().max_open_ports_per_host, None);
        let mut results = ScanResults::new(None, None, ScanErrors::new(false, 0));
        for _ in 0..10 {
            assert_eq!(
                results.record(socket.ip(), Ok(PortStatus::Open(socket))),
                Next::CarryOn
            );
        }
    }

    #[test]
    fn a_host_is_stopped_when_it_reaches_the_open_port_limit() {
        let limit = NonZeroUsize::new(3);
        let stopped: IpAddr = "192.0.2.1".parse().unwrap();
        let other: IpAddr = "192.0.2.2".parse().unwrap();
        let open = |ip, port| Ok(PortStatus::Open(SocketAddr::new(ip, port)));
        let closed = |ip, port| Ok(PortStatus::Closed(SocketAddr::new(ip, port)));
        let mut results = ScanResults::new(None, limit, ScanErrors::new(false, 0));

        // Neither closed ports nor ports that gave no answer count.
        assert_eq!(results.record(stopped, open(stopped, 1)), Next::CarryOn);
        assert_eq!(results.record(stopped, closed(stopped, 2)), Next::CarryOn);
        assert_eq!(results.record(stopped, Err(timed_out())), Next::CarryOn);
        assert_eq!(results.record(stopped, open(stopped, 3)), Next::CarryOn);
        assert_eq!(
            results.record(stopped, open(stopped, 4)),
            Next::StopHost(stopped)
        );
        assert!(results.is_stopped(stopped));
        assert!(!results.is_stopped(other));

        // The ports of the stopped host that arrive late are dropped: they
        // neither count nor up the other host's count.
        assert_eq!(results.record(stopped, open(stopped, 5)), Next::CarryOn);
        assert_eq!(results.record(stopped, closed(stopped, 6)), Next::CarryOn);
        // The other host goes on, with its own count.
        for port in 1..=2 {
            assert_eq!(results.record(other, open(other, port)), Next::CarryOn);
        }
        assert_eq!(results.record(other, open(other, 3)), Next::StopHost(other));

        let found = results.finish();
        let open_ports: Vec<_> = found
            .iter()
            .filter(|status| matches!(status, PortStatus::Open(socket) if socket.ip() == stopped))
            .map(|status| match status {
                PortStatus::Open(socket) => socket.port(),
                PortStatus::Closed(_) => unreachable!(),
            })
            .collect();
        assert_eq!(open_ports, [1, 3, 4]);
        // The closed port of the stopped host stays: it was a real answer.
        assert!(found.contains(&PortStatus::Closed(SocketAddr::new(stopped, 2))));
        assert_eq!(found.len(), 7);
    }

    #[test]
    fn the_limit_stops_only_that_host_in_the_events() {
        let limit = NonZeroUsize::new(2);
        let stopped: IpAddr = "192.0.2.1".parse().unwrap();
        let other: IpAddr = "192.0.2.2".parse().unwrap();
        let events = std::sync::Mutex::new(Vec::new());
        let mut on_event = |event| events.lock().unwrap().push(event);
        let mut results = ScanResults::new(None, limit, ScanErrors::new(false, 0));
        results.on_event = Some(&mut on_event);
        results.start(3);

        for port in 1..=3 {
            results.record(
                stopped,
                Ok(PortStatus::Open(SocketAddr::new(stopped, port))),
            );
        }
        results.record(other, Ok(PortStatus::Open(SocketAddr::new(other, 1))));

        assert_eq!(
            *events.lock().unwrap(),
            [
                ScanEvent::Started { ports_per_host: 3 },
                ScanEvent::Scanned {
                    ip: stopped,
                    status: Some(PortStatus::Open(SocketAddr::new(stopped, 1))),
                },
                ScanEvent::Scanned {
                    ip: stopped,
                    status: Some(PortStatus::Open(SocketAddr::new(stopped, 2))),
                },
                ScanEvent::HostStopped {
                    ip: stopped,
                    open_ports: 2,
                },
                // The port that came late is not an event at all.
                ScanEvent::Scanned {
                    ip: other,
                    status: Some(PortStatus::Open(SocketAddr::new(other, 1))),
                },
            ]
        );
    }

    #[test]
    fn stop_after_ends_the_scan_when_the_limit_stops_the_host_too() {
        // Two open ports on the host with a limit of 2: both ends coincide.
        let limit = NonZeroUsize::new(2);
        let ip: IpAddr = "192.0.2.1".parse().unwrap();
        let mut results = ScanResults::new(NonZeroUsize::new(2), limit, ScanErrors::new(false, 0));

        assert_eq!(
            results.record(ip, Ok(PortStatus::Open(SocketAddr::new(ip, 1)))),
            Next::CarryOn
        );
        // `--stop-after` wins: the whole scan ends rather than just this host.
        assert_eq!(
            results.record(ip, Ok(PortStatus::Open(SocketAddr::new(ip, 2)))),
            Next::StopScan
        );
        assert!(results.is_stopped(ip));
    }

    #[test]
    fn the_limit_stops_a_host_at_once_with_a_limit_of_one() {
        let limit = NonZeroUsize::new(1);
        let ip: IpAddr = "192.0.2.1".parse().unwrap();
        let mut results = ScanResults::new(None, limit, ScanErrors::new(false, 0));

        assert_eq!(
            results.record(ip, Ok(PortStatus::Open(SocketAddr::new(ip, 80)))),
            Next::StopHost(ip)
        );
    }

    #[test]
    fn every_scanned_port_is_an_event() {
        let socket = SocketAddr::from(([127, 0, 0, 1], 80));
        let ip = socket.ip();
        let events = std::sync::Mutex::new(Vec::new());
        let mut on_event = |event| events.lock().unwrap().push(event);
        let mut results = ScanResults::new(None, None, ScanErrors::new(false, 0));
        results.on_event = Some(&mut on_event);

        results.start(2);
        results.record(ip, Ok(PortStatus::Open(socket)));
        results.record(ip, Err(timed_out()));

        assert_eq!(
            *events.lock().unwrap(),
            [
                ScanEvent::Started { ports_per_host: 2 },
                ScanEvent::Scanned {
                    ip,
                    status: Some(PortStatus::Open(socket)),
                },
                ScanEvent::Scanned { ip, status: None },
            ]
        );
    }

    /// Embedders may spawn the scan on a multi-threaded runtime, which needs
    /// `Send` futures. The futures are only created here, never polled, so
    /// no socket is opened.
    #[test]
    fn scan_futures_are_send() {
        fn assert_send<T: Send>(_: &T) {}

        let scanner = test_scanner();
        assert_send(&scanner.run());
        assert_send(&scanner.run_with_status());
        assert_send(&scanner.run_with_hosts(&mut |_| {}));
        assert_send(&test_scanner().with_adaptive_timing().run());
        assert_send(&scanner.run_with_events(&mut |_| {}));
    }

    /// Drives a scan on the same kind of runtime the CLI builds. Every port
    /// is excluded, so the scan has no socket to open and returns at once.
    #[test]
    fn scan_without_sockets_completes_on_a_current_thread_runtime() {
        let addrs = vec!["127.0.0.1".parse::<IpAddr>().unwrap()];
        let runtime = tokio::runtime::Builder::new_current_thread()
            .enable_io()
            .enable_time()
            .build()
            .unwrap();

        for interval in [Duration::ZERO, Duration::from_millis(10)] {
            let scanner = Scanner::new(
                &addrs,
                10,
                Duration::from_millis(100),
                1,
                true,
                PortStrategy::Manual(vec![1, 2]),
                true,
                vec![1, 2],
                false,
            )
            .with_interval(interval);

            assert!(runtime.block_on(scanner.run_with_status()).is_empty());
        }
    }

    #[test]
    #[cfg(target_os = "linux")]
    fn connections_to_themselves_are_refused() {
        let runtime = tokio::runtime::Builder::new_current_thread()
            .enable_io()
            .build()
            .unwrap();
        let result = runtime.block_on(async {
            let socket = tokio::net::TcpSocket::new_v4()?;
            socket.bind((Ipv4Addr::LOCALHOST, 0).into())?;
            let own_address = socket.local_addr()?;
            // Nothing listens there, but this connects.
            let stream = socket.connect(own_address).await?;
            assert_eq!(stream.peer_addr()?, own_address);
            refuse_own_connection(stream)
        });
        assert_eq!(result.unwrap_err().kind(), io::ErrorKind::ConnectionRefused);
    }

    #[test]
    fn timeouts_are_reported_as_timed_out_errors() {
        let error = timed_out();

        assert_eq!(error.kind(), io::ErrorKind::TimedOut);
        assert_eq!(error.to_string(), "future timed out");
    }

    /// Regression test for https://github.com/bee-san/RustScan/issues/933:
    /// the SNMP public-walk probe must be the exact 33-byte BER packet, with
    /// the literal `public` community string intact. The old hexdigits-only
    /// decoding mangled it into a 28-byte probe that agents never answered.
    #[test]
    fn udp_snmp_probe_bytes_match_nmap() {
        let payload = get_parsed_data()
            .iter()
            .find(|(ports, _)| ports.contains(&161))
            .map(|(_, payload)| payload)
            .expect("no UDP payload registered for port 161");
        let expected: Vec<u8> = vec![
            0x30, 0x1f, 0x02, 0x01, 0x00, 0x04, 0x06, b'p', b'u', b'b', b'l', b'i', b'c', 0xa1,
            0x12, 0x02, 0x01, 0x00, 0x02, 0x01, 0x00, 0x02, 0x01, 0x00, 0x30, 0x07, 0x30, 0x05,
            0x06, 0x01, 0x00, 0x05, 0x00,
        ];
        assert_eq!(*payload, expected);
    }

    /// The SSDP probe mixes `\xNN` escapes, `\"` escapes and literal text
    /// across two quoted segments: segments must decode and concatenate
    /// with no separators.
    #[test]
    fn udp_ssdp_probe_decodes_escapes_and_literal_text() {
        let payload = get_parsed_data()
            .iter()
            .find(|(ports, _)| ports.contains(&1900))
            .map(|(_, payload)| payload)
            .expect("no UDP payload registered for port 1900");
        let expected =
            b"M-SEARCH * HTTP/1.1\r\nHost: 239.255.255.250:1900\r\nMan: \"ssdp:discover\"\r\nMX: 5\r\nST: ssdp:all\r\n\r\n"
                .to_vec();
        assert_eq!(*payload, expected);
    }
}
