//! The `scan` tool: its arguments, the limits they are checked against, and the scan itself.
//!
//! The scan runs in-process through the library: [`Scanner`] with a [`PortStrategy`] picked
//! from the ports, and the scripting engine for hosts with open ports.

use std::collections::HashSet;
use std::convert::TryFrom;
use std::net::{IpAddr, SocketAddr};
use std::num::NonZeroUsize;
use std::sync::atomic::AtomicBool;
use std::time::{Duration, Instant};

use rustscan::address::{parse_targets, STDIN_TARGET};
use rustscan::cdn::CdnTable;
use rustscan::input::{parse_ports, parse_ranges, Opts, PortRanges, ScanOrder, ScriptsRequired};
use rustscan::port_strategy::PortStrategy;
use rustscan::scanner::{ports_for, HostScan, Scanner};
use rustscan::scripts::{
    init_scripts, run_scripts, Host, ScriptEvent, ScriptResult, SelectedScripts,
};
use rustscan::shard::Shard;
use schemars::JsonSchema;
use serde_derive::{Deserialize, Serialize};

/// Default `ports` when the caller doesn't pass one.
pub const DEFAULT_PORTS: &str = "1-1000";
/// Default `batch_size`, the same as the CLI's.
pub const DEFAULT_BATCH_SIZE: usize = 4500;
/// Largest `batch_size`.
pub const MAX_BATCH_SIZE: usize = 65_535;
/// Default `timeout_ms`, the same as the CLI's.
pub const DEFAULT_TIMEOUT_MS: u32 = 1500;
/// Largest `timeout_ms`: one minute per port.
pub const MAX_TIMEOUT_MS: u32 = 60_000;
/// Default `tries`.
pub const DEFAULT_TRIES: u8 = 1;
/// Largest `tries`.
pub const MAX_TRIES: u8 = 10;
/// Most addresses a scan may cover, after CIDR blocks and host names are resolved.
pub const MAX_HOSTS: usize = 256;
/// Most ports a scan may cover: the whole port space.
pub const MAX_PORTS: usize = 65_535;
/// Largest `max_open_ports_per_host`.
pub const MAX_OPEN_PORTS_PER_HOST: usize = 65_535;
/// Default `scan_timeout_secs`.
pub const DEFAULT_SCAN_TIMEOUT_SECS: u64 = 30;
/// Largest `scan_timeout_secs`.
pub const MAX_SCAN_TIMEOUT_SECS: u64 = 120;
/// Default `script_timeout_secs`.
pub const DEFAULT_SCRIPT_TIMEOUT_SECS: u64 = 30;
/// Largest `script_timeout_secs`.
pub const MAX_SCRIPT_TIMEOUT_SECS: u64 = 300;

/// Hosts to scan: one comma-separated string, or a list of them.
#[derive(Debug, Clone, Deserialize, JsonSchema)]
#[serde(untagged)]
pub enum HostsParam {
    /// One string of hosts separated by commas, such as `"127.0.0.1,10.0.0.0/30"`.
    One(String),
    /// A list of hosts, each an IP address, CIDR block or host name.
    Many(Vec<String>),
}

impl Default for HostsParam {
    fn default() -> Self {
        Self::Many(Vec::new())
    }
}

impl HostsParam {
    /// The hosts, trimmed, with comma-separated entries split and empty ones dropped.
    fn into_hosts(self) -> Vec<String> {
        let items = match self {
            Self::One(text) => vec![text],
            Self::Many(items) => items,
        };
        items
            .into_iter()
            .flat_map(|item| {
                item.split(',')
                    .map(|host| host.trim().to_owned())
                    .collect::<Vec<_>>()
            })
            .filter(|host| !host.is_empty())
            .collect()
    }
}

/// Order of the ports in a scan.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize, JsonSchema)]
#[serde(rename_all = "lowercase")]
pub enum ScanOrderChoice {
    /// In the order given, with ranges expanded in place. The default.
    Serial,
    /// In a random order.
    Random,
    /// The ports in the order given, as an explicit list.
    Manual,
}

/// Scripts to run on hosts with open ports.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize, JsonSchema)]
#[serde(rename_all = "lowercase")]
pub enum ScriptsChoice {
    /// Run nothing. The default.
    None,
    /// Run the built-in Nmap call.
    Default,
    /// Run the scripts selected by `~/.rustscan_scripts.toml`.
    Custom,
}

impl ScriptsChoice {
    fn required(self) -> ScriptsRequired {
        match self {
            Self::None => ScriptsRequired::None,
            Self::Default => ScriptsRequired::Default,
            Self::Custom => ScriptsRequired::Custom,
        }
    }
}

/// Arguments of the `scan` tool.
#[derive(Debug, Default, Deserialize, JsonSchema)]
pub struct ScanParams {
    /// Hosts to scan: IP addresses, CIDR blocks (such as `10.0.0.0/29`) or host names.
    /// Either a list or one comma-separated string. At most 256 addresses once resolved.
    pub hosts: HostsParam,
    /// Ports to scan, as comma-separated ports or start-end ranges, such as `1-1000` or
    /// `80,443,8000-8090`. Default `1-1000`. At most 65535 ports.
    pub ports: Option<String>,
    /// How many ports to scan at a time. Default 4500, from 1 to 65535. Lowered to fit the
    /// open-file limit of the system.
    #[schemars(range(min = 1, max = MAX_BATCH_SIZE))]
    pub batch_size: Option<usize>,
    /// Milliseconds to wait for each port before calling it closed. Default 1500, from 1 to
    /// 60000.
    #[schemars(range(min = 1, max = MAX_TIMEOUT_MS))]
    pub timeout_ms: Option<u32>,
    /// How many times to try a port that gave no answer. Default 1, from 1 to 10.
    #[schemars(range(min = 1, max = MAX_TRIES))]
    pub tries: Option<u8>,
    /// Order of the ports: `serial` (the default), `random`, or `manual` (the ports in the
    /// order given).
    pub scan_order: Option<ScanOrderChoice>,
    /// Scripts to run on hosts with open ports: `none` (the default), `default` (Nmap on the
    /// open ports, without NSE scripts) or `custom` (the scripts selected by
    /// `~/.rustscan_scripts.toml`).
    pub scripts: Option<ScriptsChoice>,
    /// Only return the open ports and run no scripts, like `--greppable`. Default false.
    pub greppable: Option<bool>,
    /// Ports to leave out, in the same format as `ports`, such as `80,443`.
    pub exclude_ports: Option<String>,
    /// Scan UDP ports instead of TCP. Default false.
    pub udp: Option<bool>,
    /// Seconds the port scan may take: 1 to 120, default 30. When it runs out, the answer has
    /// the hosts that finished and `timed_out` is true.
    #[schemars(range(min = 1, max = MAX_SCAN_TIMEOUT_SECS))]
    pub scan_timeout_secs: Option<u64>,
    /// Seconds each script may run: 1 to 300, default 30.
    #[schemars(range(min = 1, max = MAX_SCRIPT_TIMEOUT_SECS))]
    pub script_timeout_secs: Option<u64>,
    /// Find out which hosts are up before scanning their ports, and skip the hosts that do
    /// not answer, like `--host-discovery`. Off by default: a host behind a firewall can look
    /// dead. The skipped hosts are listed in `skipped_hosts`.
    pub host_discovery: Option<bool>,
    /// Ports that host discovery connects to, in the same format as `ports`, such as
    /// `22,80,443`. Default `22,80,443`. Needs `host_discovery`.
    pub discovery_ports: Option<String>,
    /// Scan only ports 80 and 443 on addresses that belong to a CDN or WAF (Cloudflare,
    /// Fastly, CloudFront, and `cdn_ranges`), like `--cdn-http-only`. Off by default. The
    /// hosts that were cut down are listed in `cdn_limited_hosts`.
    pub cdn_http_only: Option<bool>,
    /// More address ranges for `cdn_http_only`, as lines of `<cidr> <name>`, the format of
    /// the file `--cdn-ranges` takes. The built-in ranges are used as well.
    pub cdn_ranges: Option<String>,
    /// Stop scanning a host after this many of its ports were found open, like
    /// `--max-open-ports-per-host`: no more of its ports are scanned and the connections on
    /// their way to it are dropped. A host that answers on every port, probably a firewall,
    /// gets here. Off by default. The hosts that were stopped are listed in `stopped_hosts`,
    /// and no scripts run on them.
    #[schemars(range(min = 1, max = MAX_OPEN_PORTS_PER_HOST))]
    pub max_open_ports_per_host: Option<usize>,
    /// Scan this shard of the scan: `INDEX/TOTAL` counted from 1, such as `"1/4"`, like
    /// `--shard`. Several machines can run one scan with different shards and no talk between
    /// them; together they cover every address and port once. With at least as many addresses as
    /// shards, each shard scans whole addresses; with fewer, every shard scans every address on
    /// its share of the ports. The report lists the addresses this shard scanned.
    pub shard: Option<String>,
}

impl ScanParams {
    /// Checks the limits and fills in defaults. An `Err` tells the caller what to fix.
    pub fn into_request(self) -> Result<ScanRequest, String> {
        let hosts = self.hosts.into_hosts();
        if hosts.is_empty() {
            return Err(
                "`hosts` is empty: pass an IP address, a CIDR block or a host name".to_owned(),
            );
        }
        if hosts.iter().any(|host| host == STDIN_TARGET) {
            return Err(
                "`hosts` can't be `-`: the server's stdin is for MCP. List the hosts instead"
                    .to_owned(),
            );
        }
        if hosts.len() > MAX_HOSTS {
            return Err(format!(
                "`hosts` has {} entries; the limit is {MAX_HOSTS}",
                hosts.len()
            ));
        }

        let ports = self.ports.unwrap_or_else(|| DEFAULT_PORTS.to_owned());
        let ranges = parse_ranges(&ports).map_err(|error| format!("`ports`: {error}"))?;
        let port_count = ranges.ports().len();
        if port_count > MAX_PORTS {
            return Err(format!(
                "`ports` names {port_count} ports; the limit is {MAX_PORTS}"
            ));
        }

        let batch_size = self.batch_size.unwrap_or(DEFAULT_BATCH_SIZE);
        if !(1..=MAX_BATCH_SIZE).contains(&batch_size) {
            return Err(format!(
                "`batch_size` must be between 1 and {MAX_BATCH_SIZE}, got {batch_size}"
            ));
        }
        let timeout_ms = self.timeout_ms.unwrap_or(DEFAULT_TIMEOUT_MS);
        if !(1..=MAX_TIMEOUT_MS).contains(&timeout_ms) {
            return Err(format!(
                "`timeout_ms` must be between 1 and {MAX_TIMEOUT_MS}, got {timeout_ms}"
            ));
        }
        let tries = self.tries.unwrap_or(DEFAULT_TRIES);
        if !(1..=MAX_TRIES).contains(&tries) {
            return Err(format!(
                "`tries` must be between 1 and {MAX_TRIES}, got {tries}"
            ));
        }
        let scan_timeout_secs = self.scan_timeout_secs.unwrap_or(DEFAULT_SCAN_TIMEOUT_SECS);
        if !(1..=MAX_SCAN_TIMEOUT_SECS).contains(&scan_timeout_secs) {
            return Err(format!(
                "`scan_timeout_secs` must be between 1 and {MAX_SCAN_TIMEOUT_SECS}, got {scan_timeout_secs}"
            ));
        }
        let script_timeout_secs = self
            .script_timeout_secs
            .unwrap_or(DEFAULT_SCRIPT_TIMEOUT_SECS);
        if !(1..=MAX_SCRIPT_TIMEOUT_SECS).contains(&script_timeout_secs) {
            return Err(format!(
                "`script_timeout_secs` must be between 1 and {MAX_SCRIPT_TIMEOUT_SECS}, got {script_timeout_secs}"
            ));
        }

        let exclude_ports = match self
            .exclude_ports
            .as_deref()
            .map(str::trim)
            .filter(|text| !text.is_empty())
        {
            Some(text) => parse_ports(text).map_err(|error| format!("`exclude_ports`: {error}"))?,
            None => Vec::new(),
        };

        let host_discovery = self.host_discovery.unwrap_or(false);
        if self.discovery_ports.is_some() && !host_discovery {
            return Err("`discovery_ports` needs `host_discovery`".to_owned());
        }
        let discovery_ports = match self
            .discovery_ports
            .as_deref()
            .map(str::trim)
            .filter(|text| !text.is_empty())
        {
            Some(text) => {
                parse_ports(text).map_err(|error| format!("`discovery_ports`: {error}"))?
            }
            None => rustscan::discovery::DEFAULT_PORTS.to_vec(),
        };

        let cdn_http_only = self.cdn_http_only.unwrap_or(false);
        if self.cdn_ranges.is_some() && !cdn_http_only {
            return Err("`cdn_ranges` needs `cdn_http_only`".to_owned());
        }
        let cdn_ranges = self.cdn_ranges.unwrap_or_default();

        let max_open_ports_per_host = self.max_open_ports_per_host;
        if let Some(count) = max_open_ports_per_host {
            if !(1..=MAX_OPEN_PORTS_PER_HOST).contains(&count) {
                return Err(format!(
                    "`max_open_ports_per_host` must be between 1 and {MAX_OPEN_PORTS_PER_HOST}, got {count}"
                ));
            }
        }

        let shard = match self
            .shard
            .as_deref()
            .map(str::trim)
            .filter(|text| !text.is_empty())
        {
            Some(text) => Some(
                text.parse::<Shard>()
                    .map_err(|error| format!("`shard`: {error}"))?,
            ),
            None => None,
        };

        Ok(ScanRequest {
            hosts,
            ports,
            ranges,
            port_count,
            batch_size,
            timeout_ms,
            tries,
            scan_order: self.scan_order.unwrap_or(ScanOrderChoice::Serial),
            scripts: self.scripts.unwrap_or(ScriptsChoice::None),
            greppable: self.greppable.unwrap_or(false),
            exclude_ports,
            udp: self.udp.unwrap_or(false),
            scan_timeout_secs,
            script_timeout_secs,
            host_discovery,
            discovery_ports,
            cdn_http_only,
            cdn_ranges,
            max_open_ports_per_host,
            shard,
        })
    }
}

/// A scan, checked against the limits and with its defaults filled in.
#[derive(Debug, Clone)]
pub struct ScanRequest {
    pub hosts: Vec<String>,
    pub ports: String,
    pub ranges: PortRanges,
    pub port_count: usize,
    pub batch_size: usize,
    pub timeout_ms: u32,
    pub tries: u8,
    pub scan_order: ScanOrderChoice,
    pub scripts: ScriptsChoice,
    pub greppable: bool,
    pub exclude_ports: Vec<u16>,
    pub udp: bool,
    pub scan_timeout_secs: u64,
    pub script_timeout_secs: u64,
    pub host_discovery: bool,
    pub discovery_ports: Vec<u16>,
    pub cdn_http_only: bool,
    pub cdn_ranges: String,
    pub max_open_ports_per_host: Option<usize>,
    pub shard: Option<Shard>,
}

impl ScanRequest {
    /// The order the ports are scanned in.
    fn port_strategy(&self) -> PortStrategy {
        match self.scan_order {
            ScanOrderChoice::Serial => {
                PortStrategy::pick(&Some(self.ranges.clone()), None, ScanOrder::Serial)
            }
            ScanOrderChoice::Random => {
                PortStrategy::pick(&Some(self.ranges.clone()), None, ScanOrder::Random)
            }
            ScanOrderChoice::Manual => {
                // `ranges` was parsed from the same text, so this can't fail.
                let ports = parse_ports(&self.ports).unwrap_or_default();
                PortStrategy::pick(&None, Some(ports), ScanOrder::Serial)
            }
        }
    }
}

/// The options a scan ran with, as the `scan` tool reports them.
#[derive(Debug, Clone, Serialize, JsonSchema)]
pub struct ScanOptions {
    /// The hosts as they were given.
    pub hosts: Vec<String>,
    /// The ports as they were given.
    pub ports: String,
    /// How many ports were scanned at a time.
    pub batch_size: usize,
    pub timeout_ms: u32,
    pub tries: u8,
    pub scan_order: ScanOrderChoice,
    pub scripts: ScriptsChoice,
    pub greppable: bool,
    pub exclude_ports: Vec<u16>,
    pub udp: bool,
    pub scan_timeout_secs: u64,
    pub script_timeout_secs: u64,
    /// Whether host discovery ran before the scan.
    pub host_discovery: bool,
    /// The ports that host discovery probed.
    pub discovery_ports: Vec<u16>,
    /// Whether hosts behind a CDN or WAF were scanned only on ports 80 and 443.
    pub cdn_http_only: bool,
    /// The extra address ranges that `cdn_http_only` used, as they were given.
    pub cdn_ranges: String,
    /// The open-port limit per host, if one was given.
    pub max_open_ports_per_host: Option<usize>,
    /// The shard of a split scan, as it was given (such as `"1/4"`), if one was.
    pub shard: Option<String>,
}

/// What one run of a script did.
#[derive(Debug, Clone, Serialize, JsonSchema)]
pub struct ScriptRun {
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

impl From<ScriptResult> for ScriptRun {
    fn from(result: ScriptResult) -> Self {
        Self {
            script: result.script,
            command: result.command,
            ports: result.ports,
            exit_code: result.exit_code,
            timed_out: result.timed_out,
            duration_ms: result.duration_ms,
            stdout: result.stdout,
            stderr: result.stderr,
            error: result.error,
        }
    }
}

/// A host with open ports.
#[derive(Debug, Clone, Serialize, JsonSchema)]
pub struct HostReport {
    pub ip: String,
    /// The host name the caller gave for this address, if any.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub hostname: Option<String>,
    /// In ascending order.
    pub open_ports: Vec<u16>,
    /// The scripts that ran on this host, in the order they ran.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub scripts: Vec<ScriptRun>,
}

/// A host that is behind a CDN or WAF.
#[derive(Debug, Clone, Serialize, JsonSchema)]
pub struct CdnHost {
    pub ip: String,
    /// The CDN or WAF, as named in the ranges: `cloudflare`, `fastly`,
    /// `cloudfront`, or a name from `cdn_ranges`.
    pub cdn: String,
}

/// A host that was stopped after reaching the open-port limit: it probably
/// has a firewall that answers on every port, so its `open_ports` stop at
/// the limit. No scripts run on it.
#[derive(Debug, Clone, Serialize, JsonSchema)]
pub struct StoppedHost {
    pub ip: String,
    /// How many open ports were found when the scan of this host stopped.
    pub open_ports: usize,
}

/// What the `scan` tool returns.
#[derive(Debug, Clone, Serialize, JsonSchema)]
pub struct ScanReport {
    /// Hosts with at least one open port, in address order.
    pub hosts: Vec<HostReport>,
    /// The options the scan ran with.
    pub options: ScanOptions,
    /// The addresses that were scanned, in order. With `host_discovery` these
    /// are the hosts that answered it.
    pub addresses: Vec<String>,
    /// The addresses that host discovery skipped, because no probe proved
    /// that they are up. They were not scanned. Empty when host discovery did
    /// not run.
    pub skipped_hosts: Vec<String>,
    /// The addresses that are behind a CDN or WAF. With `cdn_http_only`, only
    /// ports 80 and 443 (of the ports you named) were scanned on them. Empty
    /// when `cdn_http_only` is false.
    pub cdn_limited_hosts: Vec<CdnHost>,
    /// The addresses that were stopped after reaching `max_open_ports_per_host`
    /// open ports: no more of their ports were scanned, and no scripts run on
    /// them. Empty when `max_open_ports_per_host` is not set.
    pub stopped_hosts: Vec<StoppedHost>,
    /// How many ports were tried on each address that is not in
    /// `cdn_limited_hosts`.
    pub ports_per_host: usize,
    /// Targets that could not be resolved, scripts that were skipped, and other warnings.
    pub warnings: Vec<String>,
    /// True when the port scan stopped at `scan_timeout_secs`: `hosts` is then partial.
    pub timed_out: bool,
    /// How long the scan took, in milliseconds.
    pub duration_ms: u64,
}

/// The batch size to scan with: `requested`, lowered to fit the open-file limit.
///
/// The scanner opens one socket per port in a batch, and panics when the system runs out of
/// file descriptors. The CLI raises the soft limit and lowers the batch to fit; the server does
/// the same, so a batch of 4500 works on macOS, where the soft limit is 256.
fn effective_batch_size(requested: usize) -> usize {
    #[cfg(unix)]
    {
        use rlimit::Resource;

        if let Ok((soft, hard)) = Resource::NOFILE.get() {
            if soft < hard {
                let _ = Resource::NOFILE.set(hard, hard);
            }
            if let Ok((soft, _)) = Resource::NOFILE.get() {
                let limit = usize::try_from(soft).unwrap_or(usize::MAX);
                // Leave room for the server's own files and the script pipes.
                return requested.min(limit.saturating_sub(64)).max(1);
            }
        }
        requested
    }
    #[cfg(not(unix))]
    {
        requested
    }
}

/// Runs the scan and its scripts, and returns what was found.
///
/// # Errors
///
/// Returns a message for the caller when no host resolves or the scan can't start.
pub fn run_scan(request: &ScanRequest) -> Result<ScanReport, String> {
    let started = Instant::now();
    let target_opts = Opts {
        addresses: request.hosts.clone(),
        // Warnings are collected below; greppable keeps them off stdout.
        greppable: true,
        ..Opts::default()
    };
    let targets = parse_targets(&target_opts);
    let mut warnings = targets.warnings.clone();
    if targets.ips.is_empty() {
        return Err(format!(
            "no hosts could be resolved from {}",
            request.hosts.join(", ")
        ));
    }
    if targets.ips.len() > MAX_HOSTS {
        return Err(format!(
            "`hosts` resolved to {} addresses; the limit is {MAX_HOSTS}",
            targets.ips.len()
        ));
    }

    let selected = select_scripts(request, &mut warnings);
    let batch_size = effective_batch_size(request.batch_size);
    let timeout = Duration::from_millis(u64::from(request.timeout_ms));
    let runtime = tokio::runtime::Builder::new_current_thread()
        .enable_io()
        .enable_time()
        .build()
        .map_err(|error| format!("could not start the scan: {error}"))?;

    // `shard`: this call's share of the addresses and the ports, dealt out
    // after the exclusions.
    let split = request.shard.map(|shard| {
        let ports = ports_for(&request.port_strategy(), &request.exclude_ports);
        shard.split(&targets.ips, &ports)
    });
    let target_ips: Vec<IpAddr> = match &split {
        Some(split) => split.ips.clone(),
        None => targets.ips.clone(),
    };

    // Host discovery first, when asked for: only the hosts that answer it
    // are scanned.
    let mut skipped_hosts = Vec::new();
    let mut probed_open: Vec<SocketAddr> = Vec::new();
    let mut scan_ips = target_ips.clone();
    if request.host_discovery {
        let found = runtime
            .block_on(rustscan::discovery::discover(
                &target_ips,
                &request.discovery_ports,
                timeout,
                batch_size,
            ))
            .map_err(|error| format!("host discovery: {error}"))?;
        scan_ips = found.live;
        skipped_hosts = found.skipped.iter().map(ToString::to_string).collect();
        probed_open = found.open_ports;
    }

    // The ports of this scan, in the order they are scanned.
    let port_strategy = || match &split {
        Some(split) => PortStrategy::Manual(split.ports.clone()),
        None => request.port_strategy(),
    };
    let scanned_ports = match &split {
        Some(split) => split.ports.clone(),
        None => request.port_strategy().order(),
    };
    let (normal_ips, cdn_ips, cdn_limited, narrow) = if request.cdn_http_only {
        let table = if request.cdn_ranges.trim().is_empty() {
            CdnTable::builtin().clone()
        } else {
            CdnTable::with_ranges(&request.cdn_ranges)
                .map_err(|error| format!("`cdn_ranges`: {error}"))?
        };
        let narrow: Vec<u16> = scanned_ports
            .iter()
            .copied()
            .filter(|port| matches!(port, 80 | 443) && !request.exclude_ports.contains(port))
            .collect();
        let limited = table.limited_hosts(&scan_ips, &narrow);
        let behind: HashSet<IpAddr> = limited.hosts.iter().map(|host| host.ip).collect();
        let normal = scan_ips
            .iter()
            .copied()
            .filter(|ip| !behind.contains(ip))
            .collect();
        let cdn = scan_ips
            .iter()
            .copied()
            .filter(|ip| behind.contains(ip))
            .collect();
        (normal, cdn, limited.hosts, narrow)
    } else {
        (scan_ips.clone(), Vec::new(), Vec::new(), Vec::new())
    };

    let scanner = |ips: &[IpAddr], strategy: PortStrategy| {
        let mut scanner = Scanner::new(
            ips,
            batch_size,
            timeout,
            request.tries,
            request.greppable,
            strategy,
            false,
            request.exclude_ports.clone(),
            request.udp,
        )
        // One host at a time, so that the hosts that finish before the time
        // limit are in the answer even when the scan runs out of time.
        .with_host_group(1);
        if let Some(count) = request.max_open_ports_per_host {
            scanner = scanner.with_max_open_ports_per_host(
                NonZeroUsize::new(count).expect("checked to be at least 1"),
            );
        }
        scanner
    };
    let mut scanners = vec![scanner(&normal_ips, port_strategy())];
    if !cdn_ips.is_empty() && !narrow.is_empty() {
        let strategy = PortStrategy::pick(&None, Some(narrow), ScanOrder::Serial);
        scanners.push(scanner(&cdn_ips, strategy));
    }

    let mut done: Vec<HostScan> = Vec::new();
    let mut on_host_done = |host: HostScan| done.push(host);
    let deadline = Duration::from_secs(request.scan_timeout_secs);
    let scan_started = Instant::now();
    let mut timed_out = false;
    for scanner in &scanners {
        let remaining = deadline.saturating_sub(scan_started.elapsed());
        if remaining.is_zero() {
            timed_out = true;
            break;
        }
        timed_out = runtime
            .block_on(async {
                tokio::time::timeout(remaining, scanner.run_with_hosts(&mut on_host_done)).await
            })
            .is_err();
        if timed_out {
            break;
        }
    }
    done.sort_unstable_by_key(|host| host.ip);

    let mut hosts = Vec::new();
    let mut stopped_hosts = Vec::new();
    for host in done {
        if host.stopped {
            stopped_hosts.push(StoppedHost {
                ip: host.ip.to_string(),
                open_ports: host.open_ports.len(),
            });
        }
        let hostname = targets.hostnames.get(&host.ip).cloned();
        let scripts = match &selected {
            // A stopped host has ports a firewall probably made up.
            Some(selected) if !host.open_ports.is_empty() && !host.stopped => run_host_scripts(
                selected,
                &host,
                hostname.clone(),
                request.script_timeout_secs,
            ),
            _ => Vec::new(),
        };
        hosts.push(HostReport {
            ip: host.ip.to_string(),
            hostname,
            open_ports: host.open_ports,
            scripts,
        });
    }
    stopped_hosts.sort_by_key(|host| host.ip.parse::<IpAddr>().ok());
    // Open ports that host discovery probes found belong in the results too,
    // when they are among the ports that are scanned.
    for socket in &probed_open {
        if !scanned_ports.contains(&socket.port()) {
            continue;
        }
        let ip = socket.ip().to_string();
        match hosts.iter_mut().find(|host| host.ip == ip) {
            Some(host) => {
                if !host.open_ports.contains(&socket.port()) {
                    host.open_ports.push(socket.port());
                    host.open_ports.sort_unstable();
                }
            }
            None => hosts.push(HostReport {
                ip,
                hostname: targets.hostnames.get(&socket.ip()).cloned(),
                open_ports: vec![socket.port()],
                scripts: Vec::new(),
            }),
        }
    }
    hosts.sort_by_key(|host| host.ip.parse::<IpAddr>().ok());

    Ok(ScanReport {
        hosts,
        options: ScanOptions {
            hosts: request.hosts.clone(),
            ports: request.ports.clone(),
            batch_size,
            timeout_ms: request.timeout_ms,
            tries: request.tries,
            scan_order: request.scan_order,
            scripts: request.scripts,
            greppable: request.greppable,
            exclude_ports: request.exclude_ports.clone(),
            udp: request.udp,
            scan_timeout_secs: request.scan_timeout_secs,
            script_timeout_secs: request.script_timeout_secs,
            host_discovery: request.host_discovery,
            discovery_ports: request.discovery_ports.clone(),
            cdn_http_only: request.cdn_http_only,
            cdn_ranges: request.cdn_ranges.clone(),
            max_open_ports_per_host: request.max_open_ports_per_host,
            shard: request.shard.map(|shard| shard.to_string()),
        },
        addresses: scan_ips.iter().map(ToString::to_string).collect(),
        skipped_hosts,
        cdn_limited_hosts: cdn_limited
            .iter()
            .map(|host| CdnHost {
                ip: host.ip.to_string(),
                cdn: host.cdn.clone(),
            })
            .collect(),
        stopped_hosts,
        ports_per_host: match &split {
            Some(split) => split.ports.len(),
            None => request.port_count,
        },
        warnings,
        timed_out,
        duration_ms: u64::try_from(started.elapsed().as_millis()).unwrap_or(u64::MAX),
    })
}

/// The scripts to run, or `None` when none run. Problems are added to `warnings`.
fn select_scripts(request: &ScanRequest, warnings: &mut Vec<String>) -> Option<SelectedScripts> {
    if request.scripts == ScriptsChoice::None || request.greppable {
        return None;
    }
    let opts = Opts {
        scripts: request.scripts.required(),
        greppable: false,
        ..Opts::default()
    };
    match init_scripts(&opts) {
        Ok(selected) => {
            warnings.extend(selected.warnings.iter().cloned());
            Some(selected)
        }
        Err(error) => {
            warnings.push(format!("scripts: {error}"));
            None
        }
    }
}

/// Runs the selected scripts on one host and returns what they did.
fn run_host_scripts(
    selected: &SelectedScripts,
    host: &HostScan,
    hostname: Option<String>,
    timeout_secs: u64,
) -> Vec<ScriptRun> {
    let host = Host {
        ip: host.ip,
        hostname,
        open_ports: host.open_ports.clone(),
        closed_ports: None,
        stopped: host.stopped,
    };
    let stop = AtomicBool::new(false);
    let mut runs = Vec::new();
    run_scripts(
        &selected.scripts,
        &host,
        Some(Duration::from_secs(timeout_secs)),
        &stop,
        |event| {
            if let ScriptEvent::Finished(result) = event {
                runs.push(ScriptRun::from(result));
            }
        },
    );
    runs
}

#[cfg(test)]
mod tests {
    use serde_json::{json, Value};

    use super::*;

    fn params(value: Value) -> ScanParams {
        serde_json::from_value(value).expect("valid arguments")
    }

    #[test]
    fn hosts_can_be_a_string_or_a_list() {
        let request = params(json!({ "hosts": "127.0.0.1, 10.0.0.0/30" }))
            .into_request()
            .unwrap();
        assert_eq!(request.hosts, ["127.0.0.1", "10.0.0.0/30"]);

        let request = params(json!({ "hosts": ["127.0.0.1", " example.com "] }))
            .into_request()
            .unwrap();
        assert_eq!(request.hosts, ["127.0.0.1", "example.com"]);
    }

    #[test]
    fn defaults_are_filled_in() {
        let request = params(json!({ "hosts": "127.0.0.1" }))
            .into_request()
            .unwrap();

        assert_eq!(request.ports, "1-1000");
        assert_eq!(request.port_count, 1000);
        assert_eq!(request.batch_size, 4500);
        assert_eq!(request.timeout_ms, 1500);
        assert_eq!(request.tries, 1);
        assert_eq!(request.scan_order, ScanOrderChoice::Serial);
        assert_eq!(request.scripts, ScriptsChoice::None);
        assert!(!request.greppable);
        assert!(request.exclude_ports.is_empty());
        assert!(!request.udp);
        assert_eq!(request.scan_timeout_secs, 30);
        assert_eq!(request.script_timeout_secs, 30);
        assert!(!request.host_discovery);
        assert_eq!(request.discovery_ports, [22, 80, 443]);
    }

    #[test]
    fn host_discovery_takes_its_own_ports() {
        let request = params(json!({
            "hosts": "127.0.0.1",
            "host_discovery": true,
            "discovery_ports": "8080, 8443"
        }))
        .into_request()
        .unwrap();
        assert!(request.host_discovery);
        assert_eq!(request.discovery_ports, [8080, 8443]);

        // The ports come only with host discovery, as on the command line.
        let error = params(json!({ "hosts": "127.0.0.1", "discovery_ports": "8080" }))
            .into_request()
            .unwrap_err();
        assert!(
            error.contains("`discovery_ports` needs `host_discovery`"),
            "{}",
            error
        );

        let error = params(json!({
            "hosts": "127.0.0.1",
            "host_discovery": true,
            "discovery_ports": "http"
        }))
        .into_request()
        .unwrap_err();
        assert!(error.contains("`discovery_ports`"), "{}", error);
    }

    #[test]
    fn empty_hosts_are_an_error() {
        for hosts in [json!(""), json!(" , "), json!([])] {
            let error = params(json!({ "hosts": hosts }))
                .into_request()
                .unwrap_err();
            assert!(error.contains("`hosts` is empty"), "{}", error);
        }
    }

    #[test]
    fn hosts_from_stdin_are_an_error() {
        for hosts in [json!("-"), json!(["127.0.0.1", "-"])] {
            let error = params(json!({ "hosts": hosts }))
                .into_request()
                .unwrap_err();
            assert!(error.contains("stdin"), "{}", error);
        }
    }

    #[test]
    fn too_many_hosts_are_an_error() {
        let hosts: Vec<String> = (0..=MAX_HOSTS).map(|i| format!("10.0.0.{i}")).collect();
        let error = params(json!({ "hosts": hosts }))
            .into_request()
            .unwrap_err();

        assert!(error.contains("the limit is 256"), "{}", error);
    }

    #[test]
    fn ports_are_parsed_and_checked() {
        let request = params(json!({ "hosts": "127.0.0.1", "ports": "80,443,8000-8090" }))
            .into_request()
            .unwrap();
        assert_eq!(request.port_count, 93);
        assert_eq!(request.port_strategy().order().len(), 93);

        let error = params(json!({ "hosts": "127.0.0.1", "ports": "80,http" }))
            .into_request()
            .unwrap_err();
        assert!(error.contains("`ports`"), "{}", error);
        assert!(error.contains("http"), "{}", error);

        let error = params(json!({ "hosts": "127.0.0.1", "ports": "" }))
            .into_request()
            .unwrap_err();
        assert!(error.contains("`ports`"), "{}", error);

        // The whole port space is allowed.
        let request = params(json!({ "hosts": "127.0.0.1", "ports": "1-65535" }))
            .into_request()
            .unwrap();
        assert_eq!(request.port_count, MAX_PORTS);
    }

    #[test]
    fn scan_orders_pick_the_right_strategy() {
        let serial = params(json!({ "hosts": "127.0.0.1", "ports": "443,80" }))
            .into_request()
            .unwrap();
        assert_eq!(serial.port_strategy().order(), [443, 80]);

        let random = params(json!({
            "hosts": "127.0.0.1",
            "ports": "1-10",
            "scan_order": "random"
        }))
        .into_request()
        .unwrap();
        let mut order = random.port_strategy().order();
        order.sort_unstable();
        assert_eq!(order, (1..=10).collect::<Vec<u16>>());

        let manual = params(json!({
            "hosts": "127.0.0.1",
            "ports": "443,80,443,20-21",
            "scan_order": "manual"
        }))
        .into_request()
        .unwrap();
        assert_eq!(manual.port_strategy().order(), [443, 80, 20, 21]);
    }

    #[test]
    fn limits_are_checked() {
        let cases = [
            (
                json!({ "hosts": "127.0.0.1", "batch_size": 0 }),
                "`batch_size` must be between 1 and 65535",
            ),
            (
                json!({ "hosts": "127.0.0.1", "batch_size": 65536 }),
                "`batch_size` must be between 1 and 65535",
            ),
            (
                json!({ "hosts": "127.0.0.1", "timeout_ms": 0 }),
                "`timeout_ms` must be between 1 and 60000",
            ),
            (
                json!({ "hosts": "127.0.0.1", "timeout_ms": 60001 }),
                "`timeout_ms` must be between 1 and 60000",
            ),
            (
                json!({ "hosts": "127.0.0.1", "tries": 0 }),
                "`tries` must be between 1 and 10",
            ),
            (
                json!({ "hosts": "127.0.0.1", "tries": 11 }),
                "`tries` must be between 1 and 10",
            ),
            (
                json!({ "hosts": "127.0.0.1", "scan_timeout_secs": 0 }),
                "`scan_timeout_secs` must be between 1 and 120",
            ),
            (
                json!({ "hosts": "127.0.0.1", "scan_timeout_secs": 121 }),
                "`scan_timeout_secs` must be between 1 and 120",
            ),
            (
                json!({ "hosts": "127.0.0.1", "script_timeout_secs": 0 }),
                "`script_timeout_secs` must be between 1 and 300",
            ),
            (
                json!({ "hosts": "127.0.0.1", "script_timeout_secs": 301 }),
                "`script_timeout_secs` must be between 1 and 300",
            ),
        ];
        for (value, expected) in cases {
            let error = params(value.clone()).into_request().unwrap_err();
            assert!(error.contains(expected), "{}: {}", value, error);
        }
    }

    #[test]
    fn exclude_ports_are_parsed() {
        let request = params(json!({
            "hosts": "127.0.0.1",
            "exclude_ports": "80, 8000-8002"
        }))
        .into_request()
        .unwrap();
        assert_eq!(request.exclude_ports, [80, 8000, 8001, 8002]);

        let request = params(json!({ "hosts": "127.0.0.1", "exclude_ports": " " }))
            .into_request()
            .unwrap();
        assert!(request.exclude_ports.is_empty());

        let error = params(json!({ "hosts": "127.0.0.1", "exclude_ports": "nope" }))
            .into_request()
            .unwrap_err();
        assert!(error.contains("`exclude_ports`"), "{}", error);
    }

    #[test]
    fn options_are_named_in_lowercase() {
        let request = params(json!({
            "hosts": "127.0.0.1",
            "scan_order": "random",
            "scripts": "custom",
            "greppable": true,
            "udp": true
        }))
        .into_request()
        .unwrap();
        assert_eq!(request.scan_order, ScanOrderChoice::Random);
        assert_eq!(request.scripts, ScriptsChoice::Custom);
        assert!(request.greppable);
        assert!(request.udp);

        let error = serde_json::from_value::<ScanParams>(json!({
            "hosts": "127.0.0.1",
            "scan_order": "sideways"
        }))
        .unwrap_err();
        assert!(error.to_string().contains("sideways"), "{}", error);
    }

    #[test]
    fn a_report_has_the_options_and_the_hosts() {
        let report = ScanReport {
            hosts: vec![HostReport {
                ip: "127.0.0.1".to_owned(),
                hostname: None,
                open_ports: vec![80],
                scripts: Vec::new(),
            }],
            options: ScanOptions {
                hosts: vec!["127.0.0.1".to_owned()],
                ports: "80".to_owned(),
                batch_size: 4500,
                timeout_ms: 1500,
                tries: 1,
                scan_order: ScanOrderChoice::Serial,
                scripts: ScriptsChoice::None,
                greppable: false,
                exclude_ports: Vec::new(),
                udp: false,
                scan_timeout_secs: 30,
                script_timeout_secs: 30,
                host_discovery: false,
                discovery_ports: rustscan::discovery::DEFAULT_PORTS.to_vec(),
                cdn_http_only: false,
                cdn_ranges: String::new(),
                max_open_ports_per_host: None,
                shard: None,
            },
            addresses: vec!["127.0.0.1".to_owned()],
            skipped_hosts: Vec::new(),
            cdn_limited_hosts: vec![CdnHost {
                ip: "192.0.2.7".to_owned(),
                cdn: "cloudflare".to_owned(),
            }],
            stopped_hosts: vec![StoppedHost {
                ip: "192.0.2.9".to_owned(),
                open_ports: 100,
            }],
            ports_per_host: 1,
            warnings: Vec::new(),
            timed_out: false,
            duration_ms: 5,
        };
        let value = serde_json::to_value(&report).unwrap();

        assert_eq!(value["hosts"][0]["ip"], "127.0.0.1");
        assert_eq!(value["hosts"][0]["open_ports"], json!([80]));
        assert_eq!(value["hosts"][0].get("hostname"), None);
        assert_eq!(value["hosts"][0].get("scripts"), None);
        assert_eq!(value["options"]["scan_order"], "serial");
        assert_eq!(value["options"]["scripts"], "none");
        assert_eq!(value["options"]["host_discovery"], false);
        assert_eq!(value["options"]["discovery_ports"], json!([22, 80, 443]));
        assert_eq!(value["options"]["cdn_http_only"], false);
        assert_eq!(value["options"]["shard"], serde_json::Value::Null);
        assert_eq!(value["addresses"], json!(["127.0.0.1"]));
        assert_eq!(value["skipped_hosts"], json!([]));
        assert_eq!(
            value["cdn_limited_hosts"],
            json!([{ "ip": "192.0.2.7", "cdn": "cloudflare" }])
        );
        assert_eq!(
            value["stopped_hosts"],
            json!([{ "ip": "192.0.2.9", "open_ports": 100 }])
        );
        assert_eq!(value["timed_out"], false);
    }

    #[test]
    fn cdn_options_are_off_by_default_and_take_ranges() {
        let request = params(json!({ "hosts": "127.0.0.1" }))
            .into_request()
            .unwrap();
        assert!(!request.cdn_http_only);
        assert!(request.cdn_ranges.is_empty());

        let request = params(json!({
            "hosts": "127.0.0.1",
            "cdn_http_only": true,
            "cdn_ranges": "203.0.113.0/24 test"
        }))
        .into_request()
        .unwrap();
        assert!(request.cdn_http_only);
        assert_eq!(request.cdn_ranges, "203.0.113.0/24 test");

        // Ranges without the option that uses them are an error, as on the
        // command line.
        let error = params(json!({
            "hosts": "127.0.0.1",
            "cdn_ranges": "203.0.113.0/24 test"
        }))
        .into_request()
        .unwrap_err();
        assert!(
            error.contains("`cdn_ranges` needs `cdn_http_only`"),
            "{}",
            error
        );
    }
}
