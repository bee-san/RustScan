//! Provides a means to read, parse and hold configuration options for scans.
use clap::builder::NonEmptyStringValueParser;
use clap::parser::ValueSource;
use clap::{ArgAction, ArgMatches, CommandFactory, FromArgMatches, Parser, ValueEnum};
use itertools::Itertools;
use serde_derive::Deserialize;
use std::collections::{BTreeMap, HashSet};
use std::ffi::OsString;
use std::fs;
use std::num::NonZeroUsize;
use std::path::{Path, PathBuf};

use crate::address::STDIN_TARGET;
use crate::scanner::ProxyUrl;
use crate::shard::{parse_shard, Shard};

const LOWEST_PORT_NUMBER: u16 = 1;
const TOP_PORT_NUMBER: u16 = 65535;

/// The default batch size with `--proxy`. Many proxies can't keep thousands of
/// connections open, and the ports they drop would be missing from the result.
const PROXY_BATCH_SIZE: usize = 250;

/// Represents the strategy in which the port scanning will run.
///   - Serial will run from start to end, for example 1 to 1_000.
///   - Random will randomize the order in which ports will be scanned.
#[derive(Deserialize, Debug, ValueEnum, Clone, Copy, PartialEq, Eq)]
pub enum ScanOrder {
    Serial,
    Random,
}

/// How TCP ports are scanned.
///   - Connect opens a full connection to each port. Works for every user.
///   - Syn only sends the first packet of the handshake (a "half-open" scan).
///     Needs Linux, and root or `CAP_NET_RAW`.
#[derive(Deserialize, Debug, ValueEnum, Clone, Copy, PartialEq, Eq)]
#[serde(rename_all = "lowercase")]
pub enum ScanType {
    Connect,
    Syn,
}

/// Represents the scripts variant.
///   - none will avoid running any script, only portscan results will be shown.
///   - default will run the default embedded nmap script, that's part of RustScan since the beginning.
///   - custom will read the ScriptConfig file and the available scripts in the predefined folders
///   - list shows what custom would run and why, without scanning (command line only)
#[derive(Deserialize, Debug, ValueEnum, Clone, PartialEq, Eq, Copy)]
pub enum ScriptsRequired {
    #[serde(alias = "none")]
    None,
    #[serde(alias = "default")]
    Default,
    #[serde(alias = "custom")]
    Custom,
    #[serde(skip)]
    List,
}

/// How the results of scripts are printed.
#[derive(Deserialize, Debug, ValueEnum, Clone, PartialEq, Eq, Copy)]
#[serde(rename_all = "lowercase")]
pub enum ScriptsOutput {
    /// Text for people, along with everything else RustScan prints.
    Text,
    /// One JSON object per line for each host with open ports, and nothing else.
    Json,
}

/// The formats that the results of the port scan can be written in.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum OutputFormat {
    /// One JSON object per line for each port.
    Json,
    /// Comma-separated values, with a header.
    Csv,
    /// The format of Nmap's `-oX`.
    Xml,
}

impl OutputFormat {
    /// The option that asks for this format.
    pub fn option(self) -> &'static str {
        match self {
            Self::Json => "--output-json",
            Self::Csv => "--output-csv",
            Self::Xml => "--output-xml",
        }
    }
}

/// The file name that stands for stdout in `--output-json` and the others.
pub const STDOUT_PATH: &str = "-";

fn is_stdout(path: &Path) -> bool {
    path == Path::new(STDOUT_PATH)
}

/// Compare the names that ResultFile will replace. Two hard links have
/// different names, but a symlink and its target share one.
fn output_path(path: &Path) -> PathBuf {
    if let Ok(file) = path.canonicalize() {
        return file;
    }
    // A new file has no canonical path yet. Its folder can still be a link.
    let full = std::path::absolute(path).unwrap_or_else(|_| path.to_owned());
    let parent = full.parent().and_then(|dir| dir.canonicalize().ok());
    match (parent, full.file_name()) {
        (Some(dir), Some(name)) => dir.join(name),
        _ => full,
    }
}

/// The port ranges to scan, as inclusive `(start, end)` pairs.
///
/// Parsed from `-r/--range` (e.g. `1-500,1000-2500`) and from the `range`
/// key of the configuration file. Library users can parse the same format:
///
/// ```
/// use rustscan::input::{PortRanges, ScanOrder};
/// use rustscan::port_strategy::PortStrategy;
///
/// let ranges: PortRanges = "1-3,661-662,8888".parse().unwrap();
/// let strategy = PortStrategy::pick(&Some(ranges), None, ScanOrder::Serial);
/// assert_eq!(strategy.order(), [1, 2, 3, 661, 662, 8888]);
/// ```
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct PortRanges(pub Vec<(u16, u16)>);

impl PortRanges {
    /// Every port in the ranges, in the order given and without duplicates.
    pub fn ports(&self) -> Vec<u16> {
        self.0
            .iter()
            .flat_map(|&(start, end)| start..=end)
            .unique()
            .collect()
    }
}

/// The ports named by one `-p/--ports` or `-e/--exclude-ports` value.
///
/// clap's derive reads a field spelled `Option<Vec<u16>>` as one value per
/// port. The alias makes it one value per list, so `1-22,80` can name many.
type PortList = Vec<u16>;

/// Accepted spellings of `range` in the configuration file.
#[derive(Deserialize)]
#[serde(untagged)]
enum PortRangesConfig {
    /// `range = { start = 1, end = 1000 }`: the format used before multiple
    /// ranges were supported, kept so existing configuration files still work.
    Single { start: u16, end: u16 },
    /// `range = "1-500,1000-2500"`: the same syntax as `--range`.
    Text(String),
    /// `range = [[1, 500], [1000, 2500]]`.
    Pairs(Vec<(u16, u16)>),
}

impl<'de> serde::Deserialize<'de> for PortRanges {
    fn deserialize<D>(deserializer: D) -> Result<Self, D::Error>
    where
        D: serde::Deserializer<'de>,
    {
        let pairs = match PortRangesConfig::deserialize(deserializer)? {
            PortRangesConfig::Single { start, end } => vec![(start, end)],
            PortRangesConfig::Text(text) => {
                return parse_ranges(&text).map_err(serde::de::Error::custom)
            }
            PortRangesConfig::Pairs(pairs) => pairs,
        };

        if pairs.is_empty() {
            return Err(serde::de::Error::custom("expected at least one port range"));
        }
        if let Some(&(start, end)) = pairs
            .iter()
            .find(|&&(start, end)| start < LOWEST_PORT_NUMBER || start > end)
        {
            return Err(serde::de::Error::custom(format!(
                "invalid port range {start}-{end}: expected 1 <= start <= end <= 65535"
            )));
        }

        Ok(PortRanges(pairs))
    }
}

/// Accepted spellings of `ports` and `exclude_ports` in the configuration file.
#[derive(Deserialize)]
#[serde(
    untagged,
    expecting = "expected ports such as `[80, \"8000-8090\"]` or `\"80,8000-8090\"`"
)]
enum PortListConfig {
    /// `ports = "80,8000-8090"`: the same syntax as `--ports`.
    Text(String),
    /// `ports = [80, 443]` or `ports = [80, "8000-8090"]`.
    List(Vec<PortListItem>),
    /// `ports = { 80 = 1, 443 = 1 }` or a `[ports]` table: the format up to
    /// 2.4.1, kept so existing configuration files still work. Only the keys
    /// count.
    Table(BTreeMap<String, serde::de::IgnoredAny>),
}

#[derive(Deserialize)]
#[serde(untagged)]
enum PortListItem {
    Port(i64),
    Text(String),
}

fn deserialize_ports<'de, D>(deserializer: D) -> Result<Option<Vec<u16>>, D::Error>
where
    D: serde::Deserializer<'de>,
{
    let text = match serde::Deserialize::deserialize(deserializer)? {
        PortListConfig::Text(text) => text,
        PortListConfig::List(items) if items.is_empty() => return Ok(Some(Vec::new())),
        PortListConfig::List(items) => items
            .into_iter()
            .map(|item| match item {
                PortListItem::Port(port) => port.to_string(),
                PortListItem::Text(text) => text,
            })
            .join(","),
        PortListConfig::Table(table) if table.is_empty() => return Ok(Some(Vec::new())),
        PortListConfig::Table(table) => {
            let mut ports =
                parse_ports(&table.keys().join(",")).map_err(serde::de::Error::custom)?;
            // The keys are text, so they are not in the order of the ports.
            ports.sort_unstable();
            return Ok(Some(ports));
        }
    };

    parse_ports(&text)
        .map(Some)
        .map_err(serde::de::Error::custom)
}

#[cfg(not(tarpaulin_include))]
/// Parse a single port (`"8888"`) or `start-end` token (e.g. `"100-200"`) into `(start, end)`.
/// Returns `None` when the token is malformed, cannot be parsed as `u16`,
/// contains port 0, or `start > end`.
fn parse_range(input: &str) -> Option<(u16, u16)> {
    let trimmed = input.trim();
    let (a, b) = trimmed.split_once('-').unwrap_or((trimmed, trimmed));

    let start = a.trim().parse::<u16>().ok()?;
    let end = b.trim().parse::<u16>().ok()?;

    if LOWEST_PORT_NUMBER <= start && start <= end {
        Some((start, end))
    } else {
        None
    }
}

#[cfg(not(tarpaulin_include))]
/// Parse a comma-separated list of ports or `start-end` ranges into `PortRanges`.
///
/// Errors with a helpful message identifying the bad token.
pub fn parse_ranges(input: &str) -> Result<PortRanges, String> {
    let s = input.trim();
    if s.is_empty() {
        return Err(
            "empty input: expected one or more comma-separated ports or 'start-end' pairs".into(),
        );
    }

    let ranges_res: Result<Vec<(u16, u16)>, String> = s
        .split(',')
        .map(|token| {
            let t = token.trim();
            parse_range(t).ok_or_else(|| {
                format!(
                    "invalid port or range `{}`: expected `port` or `start-end` with 1 <= start <= end <= 65535",
                    t
                )
            })
        })
        .collect();

    ranges_res.map(PortRanges)
}

/// Parse a comma-separated list of ports or `start-end` ranges into the ports
/// it names, in the order given and without duplicates.
///
/// Errors with a helpful message identifying the bad token.
pub fn parse_ports(input: &str) -> Result<Vec<u16>, String> {
    parse_ranges(input).map(|ranges| ranges.ports())
}

impl std::str::FromStr for PortRanges {
    type Err = String;

    fn from_str(s: &str) -> Result<Self, Self::Err> {
        parse_ranges(s)
    }
}

#[derive(Parser, Debug, Clone)]
#[command(
    name = "rustscan",
    version = env!("CARGO_PKG_VERSION"),
    max_term_width = 120,
    help_template = "{bin} {version}\n{about}\n\nUSAGE:\n    {usage}\n\nOPTIONS:\n{options}",
)]
#[allow(clippy::struct_excessive_bools)]
/// Fast Port Scanner built in Rust.
/// WARNING Do not use this program against sensitive infrastructure since the
/// specified server may not be able to handle this many socket connections at once.
/// - Discord  <https://characterdictionary.tokyo/discord>
/// - GitHub <https://github.com/RustScan/RustScan>
pub struct Opts {
    /// A comma-delimited list or newline-delimited file of separated CIDRs, IPs, or hosts to be scanned.
    /// "-" reads them from stdin, one per line. So does leaving out this
    /// option if something is piped into RustScan. See docs/pipes.md.
    #[arg(short, long, value_delimiter = ',')]
    pub addresses: Vec<String>,

    /// Ports to be scanned, as comma-separated ports or start-end ranges. Example: 1-22,80,443,8000-8090
    #[arg(short, long, value_parser = parse_ports)]
    pub ports: Option<PortList>,

    /// Ranges of ports as comma-separated ports or start-end pairs. Example: 1-22,661-669,8888
    #[arg(short, long, conflicts_with = "ports", value_parser = parse_ranges)]
    pub range: Option<PortRanges>,

    /// Whether to ignore the configuration file or not.
    #[arg(short, long)]
    pub no_config: bool,

    /// Hide the banner
    #[arg(long)]
    pub no_banner: bool,

    /// Custom path to config file
    #[arg(short, long, value_parser)]
    pub config_path: Option<PathBuf>,

    /// Greppable mode. Only output the ports. No Nmap. Useful for grep or outputting to a file.
    #[arg(short, long)]
    pub greppable: bool,

    /// Print the open ports as host:port for other programs: one per line, as
    /// soon as they are found, and nothing else. No Nmap, no scripts. A target
    /// that you gave by name is printed with that name. Warnings go to stderr.
    /// See docs/pipes.md.
    #[arg(long, conflicts_with_all = ["greppable", "scripts_output", "nse", "closed", "tui", "command"])]
    pub host_port: bool,

    /// Save the results of the port scan in this file, as one JSON object per
    /// line for each open port. "-" prints them as soon as they are found, and
    /// nothing else: no Nmap, no scripts. The file appears when the port scan
    /// is complete. See docs/saving-results.md.
    #[arg(long, value_name = "FILE")]
    pub output_json: Option<PathBuf>,

    /// Like --output-json, as CSV for spreadsheets, with a header.
    #[arg(long, value_name = "FILE")]
    pub output_csv: Option<PathBuf>,

    /// Like --output-json, as XML for programs that read the files of
    /// "nmap -oX". "-" prints it at the end of the scan.
    #[arg(long, value_name = "FILE")]
    pub output_xml: Option<PathBuf>,

    /// Let --output-json, --output-csv and --output-xml replace files that
    /// already exist. Without this, that is an error.
    #[arg(long)]
    pub overwrite: bool,

    /// Accessible mode. Turns off features which negatively affect screen readers.
    #[arg(long)]
    pub accessible: bool,

    /// Interactive mode. Shows the scan while it runs and lets you run scripts
    /// on the hosts you choose. Without --addresses, it asks what to scan.
    /// See docs/interactive-mode.md.
    #[cfg_attr(not(feature = "tui"), arg(hide = true))]
    #[arg(long, conflicts_with_all = ["greppable", "scripts_output"])]
    pub tui: bool,

    /// A comma-delimited list or file of DNS resolvers.
    #[arg(long)]
    pub resolver: Option<String>,

    /// The batch size for port scanning, it increases or slows the speed of
    /// scanning. Depends on the open file limit of your OS.  If you do 65535
    /// it will do every port at the same time. Although, your OS may not
    /// support this.
    #[arg(short, long, default_value = "4500")]
    pub batch_size: usize,

    /// The timeout in milliseconds before a port is assumed to be closed.
    #[arg(short, long, default_value = "1500")]
    pub timeout: u32,

    /// The number of tries before a port is assumed to be closed.
    /// If set to 0, rustscan will correct it to 1.
    #[arg(long, default_value = "1")]
    pub tries: u8,

    /// Automatically increases the Unix file-descriptor limit.
    #[cfg_attr(not(unix), arg(hide = true))]
    #[arg(short, long)]
    pub ulimit: Option<usize>,

    /// Adjust the timing to the answers of the targets. Hosts that answer
    /// quickly get a shorter timeout, and the batch size goes down if many
    /// answers are lost. --timeout and --batch-size are the upper limits.
    /// See docs/adaptive-timing.md.
    #[arg(long, conflicts_with_all = ["udp", "proxy"])]
    pub adaptive: bool,

    /// Find out which hosts are up first, and scan only those: the hosts that
    /// do not answer are skipped. Off by default, because a host with a
    /// firewall can look dead. Without root, the probes connect to the ports
    /// in --discovery-ports; an open port or a refused connection proves that
    /// the host is up. On Linux, ICMP echo is used as well when this process
    /// may open an ICMP socket. See docs/host-discovery.md.
    #[arg(long)]
    pub host_discovery: bool,

    /// Ports that --host-discovery probes, in the same format as --ports.
    /// Default: 22,80,443.
    #[arg(long, value_name = "PORTS", value_parser = parse_ports)]
    pub discovery_ports: Option<PortList>,

    /// Only list the hosts that answer the --host-discovery probes, one per
    /// line, and don't scan their ports. --host-discovery is not needed with
    /// it. A target that you gave by name is printed with that name.
    #[arg(
        long,
        conflicts_with_all = [
            "host_port",
            "closed",
            "tui",
            "scripts_output",
            "nse",
            "nuclei",
            "output_json",
            "output_csv",
            "output_xml",
            "command"
        ]
    )]
    pub list_hosts: bool,

    /// Scan only ports 80 and 443 on addresses that belong to a CDN or WAF:
    /// Cloudflare, Fastly, CloudFront, and the ranges in --cdn-ranges. Other
    /// addresses are scanned as usual. If you name ports, the CDN addresses
    /// are scanned only on the ones of 80 and 443 that you named, and on none
    /// when you named neither. See docs/cdn.md.
    #[arg(long)]
    pub cdn_http_only: bool,

    /// Print each address and the CDN or WAF it belongs to, one per line, and
    /// scan nothing. An address that belongs to none is printed with "none".
    /// A target that you gave by name is printed with that name.
    #[arg(
        long,
        conflicts_with_all = [
            "host_port",
            "closed",
            "tui",
            "scripts_output",
            "nse",
            "nuclei",
            "output_json",
            "output_csv",
            "output_xml",
            "command",
            "host_discovery",
            "list_hosts",
            "cdn_http_only"
        ]
    )]
    pub list_cdn: bool,

    /// A file of more address ranges for --cdn-http-only and --list-cdn: one
    /// "address range name" per line, such as "203.0.113.0/24 my-cdn". They
    /// are used together with the ranges that ship with RustScan.
    #[arg(long, value_name = "FILE")]
    pub cdn_ranges: Option<PathBuf>,

    /// The order of scanning to be performed. The "serial" option will
    /// scan ports in ascending order while the "random" option will scan
    /// ports randomly.
    #[arg(long, value_enum, ignore_case = true, default_value = "serial")]
    pub scan_order: ScanOrder,

    /// How to scan TCP ports. "connect" opens a full connection to each port.
    /// "syn" only sends the first packet of the handshake, which needs Linux
    /// and root or CAP_NET_RAW; without them a connect scan is run instead.
    #[arg(
        long,
        value_enum,
        ignore_case = true,
        default_value = "connect",
        conflicts_with = "udp"
    )]
    pub scan_type: ScanType,

    /// What to run on hosts with open ports. "default" runs Nmap on those
    /// ports, without any Nmap scripts; for Nmap's default scripts, use
    /// "--nse default". "custom" runs the scripts selected by
    /// ~/.rustscan_scripts.toml, and "none" nothing. "list" shows which custom
    /// scripts would run, and why, without scanning. See docs/scripting.md.
    #[arg(long, value_enum, ignore_case = true, default_value = "default")]
    pub scripts: ScriptsRequired,

    /// Script config to use instead of ~/.rustscan_scripts.toml.
    #[arg(long, value_name = "FILE")]
    pub scripts_config: Option<PathBuf>,

    /// How many hosts to run scripts on at the same time.
    #[arg(long, value_name = "N", default_value = "4", value_parser = clap::value_parser!(u16).range(1..))]
    pub scripts_parallel: u16,

    /// Stop a script after this many seconds, unless it sets its own
    /// `timeout`. For Nmap, this is the limit for each NSE script, and Nmap
    /// itself is stopped 30 seconds later. 0 means no limit.
    #[arg(long, value_name = "SECONDS", default_value = "0")]
    pub scripts_timeout: u64,

    /// How to print results. "json" prints one JSON object per line for each
    /// host with open ports, and nothing else.
    #[arg(
        long,
        value_enum,
        ignore_case = true,
        default_value = "text",
        conflicts_with = "greppable"
    )]
    pub scripts_output: ScriptsOutput,

    /// Run Nmap with these NSE scripts, instead of the default Nmap call,
    /// which runs none. "--nse default" runs Nmap's default scripts.
    /// Takes the same as "nmap --script": names, categories, files, folders
    /// with a "/" at the end, and expressions. Examples: 'vuln',
    /// 'default and safe', './my-scripts/'. See docs/nse.md.
    #[arg(
        long,
        value_name = "SCRIPTS",
        conflicts_with = "greppable",
        value_parser = NonEmptyStringValueParser::new()
    )]
    pub nse: Option<String>,

    /// Arguments for the NSE scripts, as for "nmap --script-args".
    /// Example: 'http.useragent=test,brute.firstonly'
    #[arg(long, value_name = "ARGS")]
    pub nse_args: Option<String>,

    /// Folder with your own NSE scripts. --nse then selects from these as
    /// well as from the scripts that Nmap knows.
    #[arg(long, value_name = "DIR")]
    pub nse_path: Option<PathBuf>,

    /// List all NSE scripts and their categories, or those that --nse
    /// selects, without scanning.
    #[arg(long)]
    pub nse_list: bool,

    /// Run nuclei's HTTP templates on the open ports: a template file, or a
    /// folder of them. Nuclei is not needed. Templates that use more than the
    /// basic features are skipped and counted. HTTPS certificates are not
    /// checked. See docs/nuclei.md.
    #[arg(long, value_name = "PATH")]
    pub nuclei: Option<PathBuf>,

    /// How many hosts to scan at a time. Scripts start on a host once all its
    /// ports are scanned, so with fewer hosts at a time the first scripts
    /// start sooner. 0 scans all hosts together, which is the gentlest on each
    /// of them. By default this depends on the batch size if scripts are going
    /// to run, and is 0 if not or if there is an --interval.
    #[arg(long, value_name = "N")]
    pub host_group: Option<usize>,

    /// Scan the top ports from the config file's `ports` list instead of
    /// the full range. Explicit `--ports`/`--range` take precedence.
    #[arg(long)]
    pub top: bool,

    /// The Script arguments to run.
    /// To use the argument -A, end RustScan's args with '-- -A'.
    /// Example: 'rustscan -t 1500 -a 127.0.0.1 -- -A -sC'.
    /// They go to the end of the Nmap command, which already has -vvv and the
    /// open ports with -p. -sC runs Nmap's default scripts, like '--nse default'.
    /// For things like --script '(safe and vuln)' enclose it in quotations marks \"'(safe and vuln)'\"
    #[arg(last = true)]
    pub command: Vec<String>,

    /// Ports to be excluded from scanning, in the same format as --ports. Example: 80,443,8000-8090
    #[arg(short, long, value_parser = parse_ports)]
    pub exclude_ports: Option<PortList>,

    /// A list of comma separated CIDRs, IPs, or hosts to be excluded from scanning.
    #[arg(short = 'x', long = "exclude-addresses", value_delimiter = ',')]
    pub exclude_addresses: Option<Vec<String>>,

    /// UDP scanning mode, finds UDP ports that send back responses
    #[arg(long)]
    pub udp: bool,

    /// Also list TCP ports that actively refused the connection (closed).
    /// Closed ports are only printed; scripts are never run against them.
    #[arg(long)]
    pub closed: bool,

    /// Milliseconds to wait after scanning a port (on every address) before
    /// scanning the next one, for slow, low-noise scans. 0 disables the delay.
    #[arg(long, default_value = "0", value_name = "MS")]
    pub interval: u64,

    /// Stop scanning as soon as this many open ports have been found, counted
    /// over all addresses. Example: '--stop-after 1' for the first open port.
    #[arg(long, value_name = "COUNT")]
    pub stop_after: Option<NonZeroUsize>,

    /// Stop scanning a host after this many of its ports were found open: no
    /// more of its ports are started, the connections on their way to it are
    /// dropped, and the other hosts go on. A host that answers on every port,
    /// probably a firewall, gets here. Off by default; 100 is a good number
    /// to try: a normal host has a few open ports, and a firewall that
    /// answers on every port reaches it at once. No scripts or Nmap run on a
    /// host that was stopped. See docs/open-port-limit.md.
    #[arg(long, value_name = "COUNT")]
    pub max_open_ports_per_host: Option<NonZeroUsize>,

    /// Scan this shard of the scan: INDEX of TOTAL, counted from 1, such as
    /// 1/4. Machines that run different shards don't talk to each other;
    /// together they cover every address and port once. With at least as many
    /// addresses as shards, each shard scans whole addresses (every port of
    /// its own ones); with fewer, every shard scans every address on its
    /// share of the ports. See docs/sharding.md.
    #[arg(long, value_name = "INDEX/TOTAL", value_parser = parse_shard)]
    pub shard: Option<Shard>,

    /// Connect through a SOCKS5 proxy. Examples: 'socks5://127.0.0.1:1080',
    /// 'socks5://user:password@proxy.example:1080'. Host names are still looked
    /// up by this computer. Scripts and Nmap don't use the proxy, so they are
    /// skipped unless you pass --scripts. The default batch size is 250 with a
    /// proxy. Slow proxies, such as Tor, need a higher --timeout.
    #[arg(long, value_name = "URL")]
    pub proxy: Option<ProxyUrl>,

    /// Ids of the options given explicitly on the command line. The
    /// configuration file never overrides these (see [`Opts::merge`]).
    #[arg(skip)]
    pub cli_args: HashSet<String>,
}

#[cfg(not(tarpaulin_include))]
impl Opts {
    pub fn read() -> Self {
        Self::try_read_from(std::env::args_os()).unwrap_or_else(|e| e.exit())
    }

    /// Parses `args` like [`Opts::read`] does, returning an error instead of
    /// exiting.
    fn try_read_from<I, T>(args: I) -> Result<Self, clap::Error>
    where
        I: IntoIterator<Item = T>,
        T: Into<OsString> + Clone,
    {
        // `-p 22 -p 80-90` adds up, like repeated options always have.
        let mut command = Self::command()
            .mut_arg("ports", |arg| arg.action(ArgAction::Append))
            .mut_arg("exclude_ports", |arg| arg.action(ArgAction::Append))
            .mut_arg("discovery_ports", |arg| arg.action(ArgAction::Append));
        let mut matches = command.try_get_matches_from_mut(args)?;

        // clap fills in default values, so the parsed struct alone cannot
        // tell `-b 4500` apart from no `-b` at all. Record what the user
        // actually typed so that `merge` lets it win over the config file.
        let cli_args = command
            .get_arguments()
            .map(|arg| arg.get_id().as_str())
            .filter(|id| matches.value_source(id) == Some(ValueSource::CommandLine))
            .map(str::to_owned)
            .collect();

        let ports = remove_port_lists(&mut matches, "ports");
        let exclude_ports = remove_port_lists(&mut matches, "exclude_ports");
        let discovery_ports = remove_port_lists(&mut matches, "discovery_ports");

        let mut opts =
            Self::from_arg_matches_mut(&mut matches).map_err(|e| e.format(&mut command))?;
        opts.cli_args = cli_args;
        opts.ports = ports;
        opts.exclude_ports = exclude_ports;
        opts.discovery_ports = discovery_ports;

        if opts.ports.is_none() && opts.range.is_none() {
            opts.range = Some(PortRanges(vec![(LOWEST_PORT_NUMBER, TOP_PORT_NUMBER)]));
        }

        Ok(opts)
    }

    /// Validates options whose availability or semantics depend on the
    /// operating system.
    ///
    /// # Errors
    ///
    /// Returns an error when an option is unsupported on the current platform.
    pub fn validate_platform(&self) -> Result<(), String> {
        #[cfg(not(unix))]
        {
            if self.ulimit.is_some() {
                return Err(
                    "--ulimit is only supported on Unix-like operating systems. \
                     On Windows, use --batch-size (-b) to control scan concurrency."
                        .to_owned(),
                );
            }
        }

        Ok(())
    }

    /// Checks that this build has the interactive mode if `--tui` asks for it.
    ///
    /// # Errors
    ///
    /// Returns an error if it was built without the feature `tui`.
    pub fn validate_tui(&self) -> Result<(), String> {
        if self.tui && !cfg!(feature = "tui") {
            return Err("this build of RustScan has no --tui. To get it, run \
                 `cargo install rustscan --features tui`."
                .to_owned());
        }
        Ok(())
    }

    /// Checks that the other options work with `--proxy`.
    ///
    /// # Errors
    ///
    /// Returns an error for UDP and SYN scans, which can't use the proxy.
    pub fn validate_proxy(&self) -> Result<(), String> {
        if self.proxy.is_some() && self.udp {
            return Err("UDP scans can't use a proxy. Remove --proxy or --udp.".to_owned());
        }
        if self.proxy.is_some() && self.scan_type == ScanType::Syn {
            return Err(
                "SYN scans can't use a proxy. Remove --proxy or --scan-type syn.".to_owned(),
            );
        }
        Ok(())
    }

    /// Checks that the options for NSE scripts come with some scripts to run.
    ///
    /// # Errors
    ///
    /// Returns an error if they were given without `--nse`.
    pub fn validate_nse(&self) -> Result<(), String> {
        let is_given = |id| self.cli_args.contains(id);
        if self.nse.is_none() && !self.nse_list && (is_given("nse_args") || is_given("nse_path")) {
            return Err("--nse-args and --nse-path need --nse. \
                 To run every script in a folder, use --nse ./folder/"
                .to_owned());
        }
        Ok(())
    }

    /// Checks that the other options work with `--nuclei`.
    ///
    /// # Errors
    ///
    /// Returns an error that names the other option.
    pub fn validate_nuclei(&self) -> Result<(), String> {
        let conflicts = [
            // The templates would connect to the target directly.
            (self.proxy.is_some(), "--proxy"),
            (self.udp, "--udp"),
            (self.is_interactive(), "--tui"),
            (self.greppable, "--greppable"),
            (self.prints_only_ports(), "--host-port or results on stdout"),
        ];
        match conflicts.iter().find(|(is_given, _)| *is_given) {
            Some((_, option)) if self.nuclei.is_some() => {
                Err(format!("--nuclei can't be used with {option}."))
            }
            _ => Ok(()),
        }
    }

    /// Checks that no other option asks for what `--host-port` leaves out.
    ///
    /// # Errors
    ///
    /// Returns an error that names the other option.
    pub fn validate_host_port(&self) -> Result<(), String> {
        let conflict = self
            .other_stdout_option()
            .or_else(|| self.closed.then_some("--closed"));
        match conflict {
            Some(option) if self.host_port => Err(format!(
                "--host-port only prints open ports and can't be used with {option}. \
                 Remove one of them from the command line or the config file."
            )),
            _ => Ok(()),
        }
    }

    /// Whether host discovery runs before the scan: `--host-discovery`, or
    /// `--list-hosts`, which only does the discovery.
    pub fn discovers_hosts(&self) -> bool {
        self.host_discovery || self.list_hosts
    }

    /// The ports that host discovery probes.
    pub fn discovery_ports(&self) -> Vec<u16> {
        self.discovery_ports
            .clone()
            .unwrap_or_else(|| crate::discovery::DEFAULT_PORTS.to_vec())
    }

    /// Checks that the other options work with `--host-discovery`.
    ///
    /// # Errors
    ///
    /// Returns an error for a proxy or the interactive mode, which can't be
    /// used with it, or for `--discovery-ports` without it.
    pub fn validate_discovery(&self) -> Result<(), String> {
        if !self.discovers_hosts() {
            // Like the other options that belong to a feature: on the command
            // line it has to come with --host-discovery, in the config file
            // it is left alone.
            if self.cli_args.contains("discovery_ports") {
                return Err(
                    "--discovery-ports needs --host-discovery (or --list-hosts). \
                     Remove --discovery-ports, or add --host-discovery."
                        .to_owned(),
                );
            }
            return Ok(());
        }
        if self.proxy.is_some() {
            return Err(
                "--host-discovery can't be used with --proxy: the probes go straight to \
                 the targets, not through the proxy. Remove one of them."
                    .to_owned(),
            );
        }
        if self.is_interactive() {
            return Err(
                "--tui doesn't do host discovery. Remove --tui, or scan without \
                 --host-discovery and --list-hosts."
                    .to_owned(),
            );
        }
        if self.discovery_ports.as_ref().is_some_and(Vec::is_empty) {
            return Err("--discovery-ports needs at least one port.".to_owned());
        }
        Ok(())
    }

    /// Checks that `--list-hosts` does not ask for anything only a port scan
    /// would do.
    ///
    /// # Errors
    ///
    /// Returns an error that names the other option.
    pub fn validate_list_hosts(&self) -> Result<(), String> {
        if !self.list_hosts {
            return Ok(());
        }
        let output = self.outputs().next().map(|(format, _)| format.option());
        let conflicts = [
            (self.host_port, Some("--host-port")),
            (self.closed, Some("--closed")),
            (self.nse.is_some(), Some("--nse")),
            (self.nuclei.is_some(), Some("--nuclei")),
            (self.is_interactive(), Some("--tui")),
            (
                self.scripts_output == ScriptsOutput::Json,
                Some("--scripts-output json"),
            ),
            (!self.command.is_empty(), Some("arguments after --")),
            (output.is_some(), output),
        ];
        match conflicts.iter().find(|(is_given, _)| *is_given) {
            Some((_, Some(option))) => Err(format!(
                "--list-hosts only lists the hosts that answer and scans no ports, so it \
                 can't be used with {option}. Remove one of them from the command line or \
                 the config file."
            )),
            _ => Ok(()),
        }
    }

    /// Checks the options of `--cdn-http-only` and `--list-cdn`.
    ///
    /// # Errors
    ///
    /// Returns an error for `--cdn-ranges` on its own, for UDP and the
    /// interactive mode, which can't be limited to ports 80 and 443, and for
    /// what `--list-cdn` can't be used with.
    pub fn validate_cdn(&self) -> Result<(), String> {
        if self.cli_args.contains("cdn_ranges") && !self.cdn_http_only && !self.list_cdn {
            return Err(
                "--cdn-ranges needs --cdn-http-only or --list-cdn. Remove --cdn-ranges, or \
                 add one of them."
                    .to_owned(),
            );
        }
        if !self.cdn_http_only {
            return Ok(());
        }
        if self.list_hosts {
            return Err(
                "--list-hosts scans nothing, so it can't be used with --cdn-http-only. Remove \
                 one of them."
                    .to_owned(),
            );
        }
        if self.udp {
            return Err(
                "--cdn-http-only limits the ports to the TCP ports 80 and 443, so it can't be \
                 used with --udp. Remove one of them."
                    .to_owned(),
            );
        }
        if self.is_interactive() {
            return Err(
                "--tui doesn't show which hosts are behind a CDN. Remove --tui, or scan \
                 without --cdn-http-only."
                    .to_owned(),
            );
        }
        Ok(())
    }

    /// Checks that the options fit `--max-open-ports-per-host`.
    ///
    /// # Errors
    ///
    /// Returns an error for the interactive mode, which has no place to say
    /// that a host was stopped.
    pub fn validate_host_limit(&self) -> Result<(), String> {
        if self.max_open_ports_per_host.is_some() && self.is_interactive() {
            return Err(
                "--tui doesn't show which hosts were stopped after too many open ports. \
                 Remove --tui, or scan without --max-open-ports-per-host."
                    .to_owned(),
            );
        }
        Ok(())
    }

    /// Checks that the other options work with `--shard`.
    ///
    /// # Errors
    ///
    /// Returns an error for the interactive mode and for the options that
    /// scan nothing.
    pub fn validate_shard(&self) -> Result<(), String> {
        if self.shard.is_none() {
            return Ok(());
        }
        if self.is_interactive() {
            return Err(
                "--tui doesn't show that this is one shard of a split scan. Remove --tui, or \
                 scan without --shard."
                    .to_owned(),
            );
        }
        if self.list_hosts {
            return Err(
                "--list-hosts only lists the hosts that answer and scans no ports, so it can't \
                 be used with --shard. Remove one of them."
                    .to_owned(),
            );
        }
        if self.list_cdn {
            return Err(
                "--list-cdn only says which CDN or WAF an address belongs to and scans nothing, \
                 so it can't be used with --shard. Remove one of them."
                    .to_owned(),
            );
        }
        Ok(())
    }

    /// Checks that `--list-cdn` does not ask for anything only a port scan
    /// would do.
    ///
    /// # Errors
    ///
    /// Returns an error that names the other option.
    pub fn validate_list_cdn(&self) -> Result<(), String> {
        if !self.list_cdn {
            return Ok(());
        }
        let output = self.outputs().next().map(|(format, _)| format.option());
        let conflicts = [
            (self.host_port, Some("--host-port")),
            (self.closed, Some("--closed")),
            (self.nse.is_some(), Some("--nse")),
            (self.nuclei.is_some(), Some("--nuclei")),
            (self.is_interactive(), Some("--tui")),
            (
                self.scripts_output == ScriptsOutput::Json,
                Some("--scripts-output json"),
            ),
            (!self.command.is_empty(), Some("arguments after --")),
            (output.is_some(), output),
            (
                self.host_discovery || self.list_hosts,
                Some("--host-discovery or --list-hosts"),
            ),
            (self.cdn_http_only, Some("--cdn-http-only")),
        ];
        match conflicts.iter().find(|(is_given, _)| *is_given) {
            Some((_, Some(option))) => Err(format!(
                "--list-cdn only says which CDN or WAF an address belongs to and scans nothing, \
                 so it can't be used with {option}. Remove one of them from the command line or \
                 the config file."
            )),
            _ => Ok(()),
        }
    }

    /// The formats to write the results in, and the files to write them to.
    pub fn outputs(&self) -> impl Iterator<Item = (OutputFormat, &Path)> {
        let outputs = [
            (OutputFormat::Json, &self.output_json),
            (OutputFormat::Csv, &self.output_csv),
            (OutputFormat::Xml, &self.output_xml),
        ];
        // In this edition, `outputs.into_iter()` has references.
        IntoIterator::into_iter(outputs)
            .filter_map(|(format, path)| Some((format, path.as_deref()?)))
    }

    /// The format to print the results in. Nothing else may be printed then.
    pub fn stdout_format(&self) -> Option<OutputFormat> {
        self.outputs()
            .find_map(|(format, path)| is_stdout(path).then_some(format))
    }

    /// The files to write the results to.
    pub fn output_files(&self) -> impl Iterator<Item = (OutputFormat, &Path)> {
        self.outputs().filter(|(_, path)| !is_stdout(path))
    }

    /// Whether stdout is for the open ports in a format for other programs,
    /// and for nothing else.
    pub fn prints_only_ports(&self) -> bool {
        self.host_port || self.stdout_format().is_some()
    }

    /// Checks that the results can be written where the options say.
    ///
    /// # Errors
    ///
    /// Returns an error if stdout or a file is to be used for two things.
    pub fn validate_outputs(&self) -> Result<(), String> {
        let outputs: Vec<_> = self.outputs().collect();
        if outputs.is_empty() {
            return Ok(());
        }
        if self.is_interactive() {
            return Err(format!(
                "--tui does not write results. Remove it or {}.",
                outputs[0].0.option()
            ));
        }

        if outputs.len() > 1 {
            let mut destinations = BTreeMap::new();
            for (format, path) in outputs {
                // Keep stdout distinct from a file named `./-`.
                let destination = (!is_stdout(path)).then(|| output_path(path));
                if let Some(other) = destinations.insert(destination, format) {
                    let name = if is_stdout(path) {
                        "stdout".to_owned()
                    } else {
                        path.display().to_string()
                    };
                    return Err(format!(
                        "{} and {} can't both write to {name}. Give one of them another file.",
                        other.option(),
                        format.option()
                    ));
                }
            }
        }

        let Some(format) = self.stdout_format() else {
            return Ok(());
        };
        let conflict = if self.host_port {
            Some("--host-port")
        } else if self.cli_args.contains("command") {
            Some("arguments after --")
        } else {
            self.other_stdout_option()
        };
        match conflict {
            Some(other) => Err(format!(
                "{} - only prints results and can't be used with {other}. Give it a file name, \
                 or remove one of them from the command line or the config file.",
                format.option()
            )),
            None => Ok(()),
        }
    }

    /// The option, if any, that asks for something on stdout that programs
    /// which only want the ports can't read.
    fn other_stdout_option(&self) -> Option<&'static str> {
        let wants_scripts = match self.scripts {
            ScriptsRequired::Custom => true,
            // This can also be there because nobody asked for anything else.
            ScriptsRequired::Default => self.cli_args.contains("scripts"),
            ScriptsRequired::None | ScriptsRequired::List => false,
        };
        if self.greppable {
            Some("--greppable")
        } else if self.scripts_output == ScriptsOutput::Json {
            Some("--scripts-output json")
        } else if wants_scripts {
            Some("--scripts")
        } else if self.nse.is_some() {
            Some("--nse")
        } else {
            None
        }
    }

    /// Whether some of the targets are to be read from stdin.
    pub fn has_stdin_target(&self) -> bool {
        self.addresses.iter().any(|address| address == STDIN_TARGET)
    }

    /// Whether this is the interactive mode, which `--accessible` turns off.
    fn is_interactive(&self) -> bool {
        self.tui && !self.accessible
    }

    /// Checks that `--tui` does not have to share stdin with the targets.
    ///
    /// # Errors
    ///
    /// Returns an error if it does.
    pub fn validate_stdin(&self) -> Result<(), String> {
        if self.is_interactive() && self.has_stdin_target() {
            return Err(
                "--tui reads the keyboard from stdin, so the targets can't come from there. \
                 Remove --tui, or name the targets or a file with --addresses."
                    .to_owned(),
            );
        }
        Ok(())
    }

    /// Whether scripts or Nmap run on hosts with open ports. Greppable mode,
    /// `--host-port`, `--list-hosts` and results on stdout only list the ports.
    pub fn runs_scripts(&self) -> bool {
        let is_selected = matches!(
            self.scripts,
            ScriptsRequired::Default | ScriptsRequired::Custom
        );
        !self.greppable
            && !self.prints_only_ports()
            && !self.list_hosts
            && !self.list_cdn
            && (is_selected || self.nse.is_some())
    }

    /// Reads the command line arguments into an Opts struct and merge
    /// values found within the user configuration file. Options given on the
    /// command line take precedence over the configuration file.
    pub fn merge(&mut self, config: &Config) {
        if !self.no_config {
            self.merge_required(config);
            self.merge_optional(config);
            // These exclude each other, so asking for JSON or NSE scripts on
            // the command line overrides `greppable` in the config file.
            let wants_json = self.scripts_output == ScriptsOutput::Json
                && self.cli_args.contains("scripts_output");
            if wants_json || self.cli_args.contains("nse") {
                self.greppable = false;
            }
            // `--scripts none` has to be enough to turn off `nse` in the
            // config file, and `--scripts default` to get the default back.
            if self.cli_args.contains("scripts") && !self.cli_args.contains("nse") {
                self.nse = None;
            }
            self.merge_stdout();
        }
        self.apply_top_ports(config);
        self.apply_proxy_defaults(config);
    }

    /// Lets the command line win if options there and in the config file want
    /// different things on stdout.
    fn merge_stdout(&mut self) {
        let given = self.cli_args.clone();
        let is_given = |id: &str| given.contains(id);

        let outputs_ports = is_given("host_port")
            || self
                .outputs_mut()
                .iter()
                .any(|(id, path)| is_given(id) && path.as_deref().is_some_and(is_stdout));
        let outputs_other = ["greppable", "scripts_output", "nse", "tui", "command"]
            .iter()
            .any(|id| is_given(id))
            || (is_given("scripts") && self.scripts != ScriptsRequired::None);

        if outputs_ports {
            if !is_given("greppable") {
                self.greppable = false;
            }
            if !is_given("scripts_output") {
                self.scripts_output = ScriptsOutput::Text;
            }
            if !is_given("nse") {
                self.nse = None;
            }
            if !is_given("scripts") {
                self.scripts = ScriptsRequired::None;
            }
        }
        if is_given("host_port") {
            // clap refuses this next to it, so it is from the config file.
            self.closed = false;
        } else if outputs_ports || outputs_other || is_given("closed") {
            self.host_port = false;
        }
        let is_interactive = self.is_interactive();
        for (id, path) in self.outputs_mut() {
            let is_stdout = path.as_deref().is_some_and(is_stdout);
            // The interactive mode can't write files either.
            let is_unwanted = is_interactive || (is_stdout && (outputs_ports || outputs_other));
            if is_unwanted && !is_given(id) {
                *path = None;
            }
        }
    }

    /// The options for files with results, by their ids.
    fn outputs_mut(&mut self) -> [(&'static str, &mut Option<PathBuf>); 3] {
        [
            ("output_json", &mut self.output_json),
            ("output_csv", &mut self.output_csv),
            ("output_xml", &mut self.output_xml),
        ]
    }

    fn merge_required(&mut self, config: &Config) {
        macro_rules! merge_required {
            ($($field: ident),+) => {
                $(
                    if let Some(e) = &config.$field {
                        if !self.cli_args.contains(stringify!($field)) {
                            self.$field = e.clone();
                        }
                    }
                )+
            }
        }

        merge_required!(
            addresses,
            greppable,
            host_port,
            overwrite,
            accessible,
            batch_size,
            timeout,
            tries,
            scan_order,
            scripts,
            scripts_parallel,
            scripts_timeout,
            scripts_output,
            command,
            udp,
            no_banner,
            closed,
            interval,
            scan_type,
            adaptive,
            host_discovery,
            list_hosts,
            cdn_http_only,
            list_cdn
        );
    }

    fn merge_optional(&mut self, config: &Config) {
        macro_rules! merge_optional {
            ($($field: ident),+) => {
                $(
                    if config.$field.is_some() && !self.cli_args.contains(stringify!($field)) {
                        self.$field = config.$field.clone();
                    }
                )+
            }
        }

        merge_optional!(
            range,
            resolver,
            ulimit,
            exclude_ports,
            exclude_addresses,
            scripts_config,
            nse,
            nse_args,
            nse_path,
            output_json,
            output_csv,
            output_xml,
            host_group,
            stop_after,
            max_open_ports_per_host,
            shard,
            proxy,
            discovery_ports,
            cdn_ranges
        );
    }

    /// Changes the defaults that don't suit a scan through a proxy: the batch
    /// size, and scripts, which would connect to the target directly.
    fn apply_proxy_defaults(&mut self, config: &Config) {
        if self.proxy.is_none() {
            return;
        }

        let batch_size_in_config = !self.no_config && config.batch_size.is_some();
        if !self.cli_args.contains("batch_size") && !batch_size_in_config {
            self.batch_size = PROXY_BATCH_SIZE;
        }

        if self.nse_list || !self.runs_scripts() {
            return;
        }
        // Only keep what was asked for on the command line.
        if !self.cli_args.contains("scripts") {
            self.scripts = ScriptsRequired::None;
        }
        if !self.cli_args.contains("nse") {
            self.nse = None;
        }
        let message = if self.runs_scripts() {
            "Scripts and Nmap connect to the target directly, not through the proxy."
        } else {
            "Skipping scripts and Nmap, because they would connect to the target directly instead \
             of through the proxy. Add '--scripts default' to run them anyway."
        };
        self.warn(message);
    }

    /// Prints a warning about the options, on stderr if stdout is for another
    /// program.
    fn warn(&self, message: &str) {
        let json = self.scripts_output == ScriptsOutput::Json && !self.greppable;
        if json || self.prints_only_ports() {
            eprintln!("warning: {message}");
        } else {
            crate::warning!(message, self.greppable, self.accessible);
        }
    }

    /// Applies the config file's port list when `--top` is set.
    ///
    /// Explicit `-p/--ports` or `-r/--range` on the command line always win
    /// over the config file (see #947); `--top` only fills in ports when the
    /// user did not name any. When `--top` is set but no port list is in
    /// effect at all (no config file, `--no-config`, or no `ports` list in
    /// the config), the scan would silently cover a range instead, so warn
    /// about that instead of pretending the top ports are scanned.
    fn apply_top_ports(&mut self, config: &Config) {
        if !self.top || self.cli_args.contains("ports") || self.cli_args.contains("range") {
            return;
        }
        if !self.no_config {
            if let Some(ports) = &config.ports {
                self.ports = Some(ports.clone());
                return;
            }
        }
        if self.ports.is_none() {
            let fallback = if !self.no_config && config.range.is_some() {
                "the range from the config file"
            } else {
                "the full port range"
            };
            self.warn(&format!(
                "--top was set but no `ports` list is configured; scanning {fallback} instead."
            ));
        }
    }
}

/// Takes every value of the port list option `id` and joins them into one list
/// without duplicates.
fn remove_port_lists(matches: &mut ArgMatches, id: &str) -> Option<PortList> {
    let lists = matches.remove_many::<PortList>(id)?;
    Some(lists.flatten().unique().collect())
}

impl Default for Opts {
    fn default() -> Self {
        Self {
            addresses: vec![],
            ports: None,
            range: None,
            greppable: true,
            host_port: false,
            output_json: None,
            output_csv: None,
            output_xml: None,
            overwrite: false,
            batch_size: 0,
            timeout: 0,
            tries: 0,
            ulimit: None,
            command: vec![],
            accessible: false,
            tui: false,
            resolver: None,
            scan_order: ScanOrder::Serial,
            no_config: true,
            no_banner: false,
            top: false,
            scripts: ScriptsRequired::Default,
            scripts_config: None,
            scripts_parallel: 4,
            scripts_timeout: 0,
            scripts_output: ScriptsOutput::Text,
            nse: None,
            nse_args: None,
            nse_path: None,
            nse_list: false,
            nuclei: None,
            host_group: None,
            config_path: None,
            exclude_ports: None,
            exclude_addresses: None,
            udp: false,
            closed: false,
            interval: 0,
            stop_after: None,
            max_open_ports_per_host: None,
            shard: None,
            proxy: None,
            scan_type: ScanType::Connect,
            adaptive: false,
            host_discovery: false,
            discovery_ports: None,
            list_hosts: false,
            cdn_http_only: false,
            list_cdn: false,
            cdn_ranges: None,
            cli_args: HashSet::new(),
        }
    }
}

/// Struct used to deserialize the options specified within our config file.
/// These will be further merged with our command line arguments in order to
/// generate the final Opts struct.
#[cfg(not(tarpaulin_include))]
#[derive(Debug, Deserialize)]
pub struct Config {
    addresses: Option<Vec<String>>,
    #[serde(default, deserialize_with = "deserialize_ports")]
    ports: Option<Vec<u16>>,
    range: Option<PortRanges>,
    greppable: Option<bool>,
    host_port: Option<bool>,
    output_json: Option<PathBuf>,
    output_csv: Option<PathBuf>,
    output_xml: Option<PathBuf>,
    overwrite: Option<bool>,
    accessible: Option<bool>,
    batch_size: Option<usize>,
    timeout: Option<u32>,
    tries: Option<u8>,
    ulimit: Option<usize>,
    resolver: Option<String>,
    scan_order: Option<ScanOrder>,
    command: Option<Vec<String>>,
    scripts: Option<ScriptsRequired>,
    scripts_config: Option<PathBuf>,
    scripts_parallel: Option<u16>,
    scripts_timeout: Option<u64>,
    scripts_output: Option<ScriptsOutput>,
    nse: Option<String>,
    nse_args: Option<String>,
    nse_path: Option<PathBuf>,
    host_group: Option<usize>,
    #[serde(default, deserialize_with = "deserialize_ports")]
    exclude_ports: Option<Vec<u16>>,
    exclude_addresses: Option<Vec<String>>,
    udp: Option<bool>,
    no_banner: Option<bool>,
    closed: Option<bool>,
    interval: Option<u64>,
    stop_after: Option<NonZeroUsize>,
    max_open_ports_per_host: Option<NonZeroUsize>,
    shard: Option<Shard>,
    proxy: Option<ProxyUrl>,
    scan_type: Option<ScanType>,
    adaptive: Option<bool>,
    host_discovery: Option<bool>,
    #[serde(default, deserialize_with = "deserialize_ports")]
    discovery_ports: Option<Vec<u16>>,
    list_hosts: Option<bool>,
    cdn_http_only: Option<bool>,
    list_cdn: Option<bool>,
    cdn_ranges: Option<PathBuf>,
}

#[cfg(not(tarpaulin_include))]
#[allow(clippy::doc_link_with_quotes)]
#[allow(clippy::manual_unwrap_or_default)]
impl Config {
    /// Reads the configuration file with TOML format and parses it into a
    /// Config struct.
    ///
    /// # Format
    ///
    /// addresses = ["127.0.0.1", "127.0.0.1"]
    /// ports = [80, 443, "8000-8090"]
    /// range = "1-22,661-669,8888"
    /// greppable = true
    /// scan_order = "Serial"
    /// exclude_ports = [8080, 9090, 80]
    /// udp = false
    /// closed = false
    /// interval = 0
    /// scripts = "custom"
    /// scripts_parallel = 4
    /// scripts_timeout = 60
    /// scripts_output = "json"
    /// nse = "default and safe"
    /// nse_args = "http.useragent=test"
    /// nse_path = "/home/you/nse"
    /// host_group = 16
    /// stop_after = 1
    /// max_open_ports_per_host = 100
    /// shard = "1/4"
    /// proxy = "socks5://127.0.0.1:1080"
    /// scan_type = "connect"
    /// adaptive = true
    /// host_discovery = true
    /// discovery_ports = "22,80,443"
    /// list_hosts = false
    /// cdn_http_only = true
    /// cdn_ranges = "/home/you/cdn-ranges.txt"
    /// list_cdn = false
    ///
    /// output_json = "scan.jsonl"
    /// output_csv = "scan.csv"
    /// output_xml = "scan.xml"
    /// overwrite = true
    ///
    /// With `host_port = true`, leave out `greppable`, `closed`, `nse`,
    /// `scripts` and `scripts_output`.
    pub fn read(custom_config_path: Option<PathBuf>) -> Self {
        Self::try_read(custom_config_path).unwrap_or_else(|message| {
            crate::tui::println_safe(format_args!("{message}"));
            std::process::exit(1);
        })
    }

    /// Like [`Config::read`], but returns what is wrong with the file instead
    /// of printing it and exiting.
    ///
    /// # Errors
    ///
    /// Returns an error if the file is not a valid configuration.
    pub fn try_read(custom_config_path: Option<PathBuf>) -> Result<Self, String> {
        let mut content = String::new();
        let config_path = custom_config_path.unwrap_or_else(|| {
            // Try the XDG-idiomatic location first, then fall back to legacy
            // paths so existing users keep working unchanged.
            for path in [
                default_config_path(),
                legacy_dot_config_path(),
                old_default_config_path(),
            ] {
                if path.exists() {
                    return path;
                }
            }
            default_config_path()
        });

        if config_path.exists() {
            content = match fs::read_to_string(config_path) {
                Ok(content) => content,
                Err(_) => String::new(),
            }
        }

        toml::from_str(&content)
            .map_err(|e| format!("Found {e} in configuration file.\nAborting scan.\n"))
    }
}

/// Returns the preferred config file path: `$XDG_CONFIG_HOME/rustscan/config.toml`
/// on Linux (with the usual `~/.config` fallback when the variable is unset),
/// and the platform-equivalent `dirs::config_dir()` location on macOS / Windows.
pub fn default_config_path() -> PathBuf {
    let Some(mut config_path) = dirs::config_dir() else {
        panic!("Could not infer config file path.");
    };
    config_path.push("rustscan");
    config_path.push("config.toml");
    config_path
}

/// Returns the transitional `$XDG_CONFIG_HOME/.rustscan.toml` path that older
/// builds wrote to. Kept readable for backwards compatibility.
pub fn legacy_dot_config_path() -> PathBuf {
    let Some(mut config_path) = dirs::config_dir() else {
        panic!("Could not infer config file path.");
    };
    config_path.push(".rustscan.toml");
    config_path
}

/// Returns the deprecated home directory config path used for backwards compatibility.
pub fn old_default_config_path() -> PathBuf {
    let Some(mut config_path) = dirs::home_dir() else {
        panic!("Could not infer config file path.");
    };
    config_path.push(".rustscan.toml");
    config_path
}

#[cfg(test)]
mod tests {
    use clap::{error::ErrorKind, CommandFactory, Parser};
    use parameterized::parameterized;
    use std::collections::HashSet;
    use std::num::NonZeroUsize;
    use std::path::Path;

    use super::{
        Config, Opts, OutputFormat, PortRanges, ScanOrder, ScanType, ScriptsOutput, ScriptsRequired,
    };

    impl Config {
        fn default() -> Self {
            Self {
                addresses: Some(vec!["127.0.0.1".to_owned()]),
                ports: None,
                range: None,
                greppable: Some(true),
                host_port: None,
                output_json: None,
                output_csv: None,
                output_xml: None,
                overwrite: None,
                batch_size: Some(25_000),
                timeout: Some(1_000),
                tries: Some(1),
                ulimit: None,
                command: Some(vec!["-A".to_owned()]),
                accessible: Some(true),
                resolver: None,
                scan_order: Some(ScanOrder::Random),
                scripts: None,
                scripts_config: None,
                scripts_parallel: None,
                scripts_timeout: None,
                scripts_output: None,
                nse: None,
                nse_args: None,
                nse_path: None,
                host_group: None,
                exclude_ports: None,
                exclude_addresses: None,
                udp: Some(false),
                no_banner: None,
                closed: Some(false),
                interval: None,
                stop_after: None,
                max_open_ports_per_host: None,
                shard: None,
                proxy: None,
                scan_type: None,
                adaptive: None,
                host_discovery: None,
                discovery_ports: None,
                list_hosts: None,
                cdn_http_only: None,
                list_cdn: None,
                cdn_ranges: None,
            }
        }
    }

    fn assert_config_script_mode(value: &str, expected: ScriptsRequired) {
        let config: Config = toml::from_str(&format!("scripts = \"{value}\""))
            .expect("documented script mode must deserialize");
        assert_eq!(config.scripts, Some(expected));
    }

    #[test]
    fn config_scripts_lowercase_none() {
        assert_config_script_mode("none", ScriptsRequired::None);
    }

    #[test]
    fn config_scripts_lowercase_default() {
        assert_config_script_mode("default", ScriptsRequired::Default);
    }

    #[test]
    fn config_scripts_lowercase_custom() {
        assert_config_script_mode("custom", ScriptsRequired::Custom);
    }

    #[test]
    fn config_scripts_legacy_and_unknown_controls() {
        assert_config_script_mode("None", ScriptsRequired::None);
        assert_config_script_mode("Default", ScriptsRequired::Default);
        assert_config_script_mode("Custom", ScriptsRequired::Custom);
        // Listing instead of scanning only makes sense on the command line.
        for invalid in ["disabled", "unknown", "", "list", "List"] {
            assert!(toml::from_str::<Config>(&format!("scripts = \"{invalid}\"")).is_err());
        }
    }

    #[test]
    fn config_read_accepts_documented_lowercase_script_modes() {
        for (value, expected) in [
            ("none", ScriptsRequired::None),
            ("default", ScriptsRequired::Default),
            ("custom", ScriptsRequired::Custom),
        ] {
            let fixture = std::env::temp_dir().join(format!(
                "rustscan-config-scripts-{}-{value}.toml",
                std::process::id()
            ));
            std::fs::write(&fixture, format!("scripts = \"{value}\"\n")).unwrap();
            let config = Config::read(Some(fixture.clone()));
            std::fs::remove_file(fixture).unwrap();
            assert_eq!(config.scripts, Some(expected));
        }
    }

    #[test]
    fn script_options_come_from_cli_then_config() {
        let config: Config = toml::from_str(
            "scripts_config = \"a.toml\"\nscripts_parallel = 2\nscripts_timeout = 30\n\
             scripts_output = \"json\"\nhost_group = 16\n",
        )
        .unwrap();

        let mut opts = Opts::try_read_from(["rustscan", "-a", "127.0.0.1"]).unwrap();
        assert_eq!((opts.scripts_parallel, opts.scripts_timeout), (4, 0));
        assert_eq!(
            (opts.scripts_output, opts.host_group),
            (ScriptsOutput::Text, None)
        );
        opts.merge(&config);
        assert_eq!(opts.scripts_config, Some("a.toml".into()));
        assert_eq!((opts.scripts_parallel, opts.scripts_timeout), (2, 30));
        assert_eq!(
            (opts.scripts_output, opts.host_group),
            (ScriptsOutput::Json, Some(16))
        );

        let mut opts = Opts::try_read_from([
            "rustscan",
            "--scripts-config=b.toml",
            "--scripts-parallel=8",
            "--scripts-timeout=5",
            "--scripts-output=text",
            "--host-group=1",
        ])
        .unwrap();
        opts.merge(&config);
        assert_eq!(opts.scripts_config, Some("b.toml".into()));
        assert_eq!((opts.scripts_parallel, opts.scripts_timeout), (8, 5));
        assert_eq!(
            (opts.scripts_output, opts.host_group),
            (ScriptsOutput::Text, Some(1))
        );
    }

    #[test]
    fn json_and_greppable_on_the_command_line_win_over_the_config() {
        let merged = |args: [&str; 2], config: &str| {
            let mut opts = Opts::try_read_from(args).unwrap();
            opts.merge(&toml::from_str(config).unwrap());
            (opts.greppable, opts.scripts_output)
        };

        assert_eq!(
            merged(["rustscan", "--scripts-output=json"], "greppable = true"),
            (false, ScriptsOutput::Json)
        );
        let (greppable, _) = merged(["rustscan", "-g"], "scripts_output = \"json\"");
        assert!(greppable);
    }

    #[test]
    fn script_options_that_make_no_sense_are_rejected() {
        for args in [
            ["rustscan", "--scripts-parallel=0", "--accessible"],
            ["rustscan", "--scripts-output=json", "--greppable"],
        ] {
            assert!(Opts::try_read_from(args).is_err(), "{:?}", args);
        }
    }

    #[test]
    fn verify_cli() {
        Opts::command().debug_assert();
    }

    #[parameterized(input = {
        vec!["rustscan", "--addresses", "127.0.0.1"],
        vec!["rustscan", "--addresses", "127.0.0.1", "--", "-sCV"],
        vec!["rustscan", "--addresses", "127.0.0.1", "--", "-A"],
        vec!["rustscan", "-t", "1500", "-a", "127.0.0.1", "--", "-A", "-sC"],
        vec!["rustscan", "--addresses", "127.0.0.1", "--", "--script", r#""'(safe and vuln)'""#],
    }, command = {
        vec![],
        vec!["-sCV".to_owned()],
        vec!["-A".to_owned()],
        vec!["-A".to_owned(), "-sC".to_owned()],
        vec!["--script".to_owned(), "\"'(safe and vuln)'\"".to_owned()],
    })]
    fn parse_trailing_command(input: Vec<&str>, command: Vec<String>) {
        let opts = Opts::parse_from(input);

        assert_eq!(vec!["127.0.0.1".to_owned()], opts.addresses);
        assert_eq!(command, opts.command);
    }

    #[test]
    fn parses_explicit_batch_size() {
        let opts = Opts::parse_from(["rustscan", "-a", "127.0.0.1", "-b", "1234"]);

        assert_eq!(opts.batch_size, 1234);
    }

    #[test]
    fn parses_explicit_long_batch_size() {
        let opts = Opts::parse_from(["rustscan", "-a", "127.0.0.1", "--batch-size", "4321"]);

        assert_eq!(opts.batch_size, 4321);
    }

    #[test]
    #[cfg(windows)]
    fn windows_platform_validation_accepts_batch_size() {
        let opts = Opts::parse_from(["rustscan", "-a", "127.0.0.1", "--batch-size", "500"]);

        assert!(opts.validate_platform().is_ok());
        assert_eq!(opts.batch_size, 500);
    }

    #[test]
    #[cfg(windows)]
    fn windows_rejects_ulimit() {
        let opts = Opts::parse_from(["rustscan", "-a", "127.0.0.1", "--ulimit", "5000"]);

        let error = opts
            .validate_platform()
            .expect_err("Windows must reject --ulimit");

        assert!(error.contains("--ulimit"));
        assert!(error.contains("Unix"));
        assert!(error.contains("--batch-size"));
    }

    #[test]
    #[cfg(windows)]
    fn windows_hides_ulimit_from_help() {
        let help = Opts::command().render_long_help().to_string();

        assert!(
            !help.contains("--ulimit"),
            "--ulimit should not be advertised on Windows"
        );
    }

    #[test]
    #[cfg(windows)]
    fn windows_rejects_ulimit_from_config_merge() {
        let mut opts = Opts {
            no_config: false,
            ..Default::default()
        };
        let mut config = Config::default();
        config.ulimit = Some(5_000);

        opts.merge(&config);

        let error = opts
            .validate_platform()
            .expect_err("Windows must reject --ulimit supplied by configuration");

        assert!(error.contains("--ulimit"));
    }

    #[test]
    #[cfg(unix)]
    fn unix_platform_validation_accepts_ulimit() {
        let opts = Opts::parse_from(["rustscan", "-a", "127.0.0.1", "--ulimit", "5000"]);

        assert!(opts.validate_platform().is_ok());
        assert_eq!(opts.ulimit, Some(5_000));
    }

    #[test]
    fn opts_no_merge_when_config_is_ignored() {
        let mut opts = Opts::default();
        let config = Config::default();

        opts.merge(&config);

        assert_eq!(opts.addresses, vec![] as Vec<String>);
        assert!(opts.greppable);
        assert!(!opts.accessible);
        assert_eq!(opts.timeout, 0);
        assert_eq!(opts.command, vec![] as Vec<String>);
        assert_eq!(opts.scan_order, ScanOrder::Serial);
    }

    #[test]
    fn opts_merge_required_arguments() {
        let mut opts = Opts::default();
        let config = Config::default();

        opts.merge_required(&config);

        assert_eq!(opts.addresses, config.addresses.unwrap());
        assert_eq!(opts.greppable, config.greppable.unwrap());
        assert_eq!(opts.timeout, config.timeout.unwrap());
        assert_eq!(opts.command, config.command.unwrap());
        assert_eq!(opts.accessible, config.accessible.unwrap());
        assert_eq!(opts.scan_order, config.scan_order.unwrap());
        assert_eq!(opts.scripts, ScriptsRequired::Default);
    }

    #[test]
    fn opts_merge_optional_arguments() {
        let mut opts = Opts::default();
        let mut config = Config::default();
        config.range = Some(PortRanges(vec![(1, 1_000)]));
        config.ulimit = Some(1_000);
        config.resolver = Some("1.1.1.1".to_owned());

        opts.merge_optional(&config);

        assert_eq!(opts.range, config.range);
        assert_eq!(opts.ulimit, config.ulimit);
        assert_eq!(opts.resolver, config.resolver);
    }

    #[test]
    fn cli_arguments_override_config() {
        // Regression test for #722: the config file used to silently replace
        // options given on the command line, e.g. `-r` with its `range`.
        let mut opts = Opts::try_read_from([
            "rustscan",
            "-a",
            "192.168.0.1",
            "-r",
            "8600-8650",
            "-b",
            "100",
            // Passing clap's default value explicitly must still win.
            "-t",
            "1500",
            "--tries",
            "3",
            "--scan-order",
            "serial",
            "--scripts",
            "none",
            "-g",
            "--",
            "-sV",
        ])
        .unwrap();
        let config: Config = toml::from_str(
            r#"
            addresses = ["127.0.0.1"]
            range = { start = 1, end = 100 }
            batch_size = 25000
            timeout = 1000
            tries = 1
            scan_order = "Random"
            scripts = "Custom"
            greppable = false
            command = ["-A"]
            "#,
        )
        .unwrap();

        opts.merge(&config);

        assert_eq!(opts.addresses, vec!["192.168.0.1".to_owned()]);
        assert_eq!(opts.range, Some(PortRanges(vec![(8_600, 8_650)])));
        assert_eq!(opts.batch_size, 100);
        assert_eq!(opts.timeout, 1_500);
        assert_eq!(opts.tries, 3);
        assert_eq!(opts.scan_order, ScanOrder::Serial);
        assert_eq!(opts.scripts, ScriptsRequired::None);
        assert!(opts.greppable);
        assert_eq!(opts.command, vec!["-sV".to_owned()]);
    }

    #[test]
    fn config_fills_arguments_not_given_on_cli() {
        let mut opts = Opts::try_read_from(["rustscan", "-a", "192.168.0.1"]).unwrap();
        let config: Config = toml::from_str(
            r#"
            addresses = ["127.0.0.1"]
            range = { start = 1, end = 100 }
            batch_size = 25000
            timeout = 1000
            tries = 3
            scan_order = "Random"
            greppable = true
            command = ["-A"]
            "#,
        )
        .unwrap();

        opts.merge(&config);

        // Only `-a` was typed; clap defaults such as `-b 4500` must not count.
        assert_eq!(opts.cli_args, HashSet::from(["addresses".to_owned()]));
        assert_eq!(opts.addresses, vec!["192.168.0.1".to_owned()]);
        assert_eq!(opts.range, Some(PortRanges(vec![(1, 100)])));
        assert_eq!(opts.batch_size, 25_000);
        assert_eq!(opts.timeout, 1_000);
        assert_eq!(opts.tries, 3);
        assert_eq!(opts.scan_order, ScanOrder::Random);
        assert!(opts.greppable);
        assert_eq!(opts.command, vec!["-A".to_owned()]);
    }

    #[test]
    fn parses_comma_separated_ranges() {
        let opts = Opts::parse_from([
            "rustscan",
            "-a",
            "127.0.0.1",
            "-r",
            "1-100, 200-300,5000-5100",
        ]);

        assert_eq!(
            opts.range,
            Some(PortRanges(vec![(1, 100), (200, 300), (5_000, 5_100)]))
        );
    }

    #[test]
    fn parses_mixed_ranges_and_single_ports() {
        let opts = Opts::parse_from(["rustscan", "-a", "127.0.0.1", "-r", "1-22,661-669,8888"]);
        let expected = PortRanges(vec![(1, 22), (661, 669), (8888, 8888)]);
        assert_eq!(opts.range, Some(expected.clone()));
        assert_eq!(
            "1-22, 661-669, 8888".parse::<PortRanges>(),
            Ok(expected.clone())
        );

        let config: Config = toml::from_str("range = \"1-22,661-669,8888\"").unwrap();
        assert_eq!(config.range, Some(expected));
    }

    #[test]
    fn rejects_malformed_ranges() {
        for range in [
            "", "0", "0-100", "65536", "300-200", "1-100,", "1-2-3", "a-b", "1-70000",
        ] {
            for flag in ["-r", "-p", "-e"] {
                assert!(
                    Opts::try_read_from(["rustscan", "-a", "127.0.0.1", flag, range]).is_err(),
                    "{} {:?} should be rejected",
                    flag,
                    range
                );
            }
        }
    }

    fn read_ports(args: &[&str]) -> Option<Vec<u16>> {
        let args = ["rustscan", "-a", "127.0.0.1"].iter().chain(args);
        Opts::try_read_from(args).unwrap().ports
    }

    #[test]
    fn ports_accept_single_ports_and_ranges() {
        assert_eq!(read_ports(&["-p", "443,80"]), Some(vec![443, 80]));
        assert_eq!(
            read_ports(&["-p", "20-22, 661-663,8888"]),
            Some(vec![20, 21, 22, 661, 662, 663, 8888])
        );
        assert_eq!(read_ports(&["-p", "1-65535"]).unwrap().len(), 65_535);
    }

    #[test]
    fn ports_are_deduplicated_in_the_order_given() {
        assert_eq!(
            read_ports(&["-p", "443,80,79-81,443,80-82"]),
            Some(vec![443, 80, 79, 81, 82])
        );
    }

    #[test]
    fn repeated_port_options_add_up() {
        assert_eq!(
            read_ports(&["-p", "80", "-p", "443,79-81"]),
            Some(vec![80, 443, 79, 81])
        );

        let opts =
            Opts::try_read_from(["rustscan", "-a", "127.0.0.1", "-e", "80", "-e", "8000-8002"])
                .unwrap();
        assert_eq!(opts.exclude_ports, Some(vec![80, 8_000, 8_001, 8_002]));
        assert_eq!(opts.ports, None);
    }

    #[test]
    fn ports_and_range_still_conflict() {
        let result = Opts::try_read_from(["rustscan", "-a", "::1", "-p", "80", "-r", "1-9"]);

        assert_eq!(result.unwrap_err().kind(), ErrorKind::ArgumentConflict);
    }

    #[test]
    fn config_port_lists_accept_ranges() {
        for value in [
            "[80, 443, 8000, 8001]",
            "[80, 443, \"8000-8001\"]",
            "[\"80,443\", 80, \"8000-8001\"]",
            "\"80,443,8000-8001\"",
        ] {
            let config: Config =
                toml::from_str(&format!("ports = {value}\nexclude_ports = {value}")).unwrap();

            assert_eq!(config.ports, Some(vec![80, 443, 8_000, 8_001]), "{value}");
            assert_eq!(config.exclude_ports, config.ports, "{value}");
        }

        let config: Config = toml::from_str("exclude_ports = []").unwrap();
        assert_eq!(config.exclude_ports, Some(vec![]));
        assert_eq!(config.ports, None);
    }

    #[test]
    fn config_ports_accept_the_table_of_older_versions() {
        for config in [
            "ports = { 443 = 1, 80 = 1, 8080 = 1 }",
            "[ports]\n8080 = 8080\n80 = 80\n443 = 443",
        ] {
            let config: Config = toml::from_str(config).unwrap();
            assert_eq!(config.ports, Some(vec![80, 443, 8_080]));
        }
        assert!(toml::from_str::<Config>("ports = { http = 80 }").is_err());
    }

    #[test]
    fn example_config_has_the_top_ports() {
        let config: Config = toml::from_str(include_str!("../config.toml")).unwrap();
        assert_eq!(config.ports.map(|ports| ports.len()), Some(1_000));
    }

    #[test]
    fn config_port_lists_reject_invalid_ports() {
        for value in [
            "[0]",
            "[-80]",
            "[65536]",
            "[1.5]",
            "[\"90-80\"]",
            "\"\"",
            "80",
            "[[1, 2]]",
        ] {
            assert!(
                toml::from_str::<Config>(&format!("ports = {value}")).is_err(),
                "{} should be rejected",
                value
            );
        }
    }

    #[test]
    fn config_range_accepts_legacy_table() {
        let config: Config = toml::from_str("range = { start = 1, end = 1000 }").unwrap();

        assert_eq!(config.range, Some(PortRanges(vec![(1, 1_000)])));
    }

    #[test]
    fn config_range_accepts_string_and_pairs() {
        let expected = Some(PortRanges(vec![(1, 100), (200, 300)]));

        let config: Config = toml::from_str("range = \"1-100,200-300\"").unwrap();
        assert_eq!(config.range, expected);

        let config: Config = toml::from_str("range = [[1, 100], [200, 300]]").unwrap();
        assert_eq!(config.range, expected);
    }

    #[test]
    fn config_range_rejects_invalid_ranges() {
        for range in [
            "range = { start = 10, end = 1 }",
            "range = { start = 0, end = 10 }",
            "range = [[0, 10]]",
            "range = [[10, 1]]",
            "range = []",
            "range = \"10-1\"",
        ] {
            assert!(
                toml::from_str::<Config>(range).is_err(),
                "{:?} should be rejected",
                range
            );
        }
    }

    #[test]
    fn parses_interval_in_milliseconds() {
        let opts = Opts::parse_from(["rustscan", "-a", "127.0.0.1", "--interval", "250"]);
        assert_eq!(opts.interval, 250);

        let opts = Opts::parse_from(["rustscan", "-a", "127.0.0.1"]);
        assert_eq!(opts.interval, 0);
    }

    #[test]
    fn parses_stop_after() {
        let opts = Opts::parse_from(["rustscan", "-a", "127.0.0.1", "--stop-after", "3"]);
        assert_eq!(opts.stop_after, NonZeroUsize::new(3));

        let opts = Opts::parse_from(["rustscan", "-a", "127.0.0.1"]);
        assert_eq!(opts.stop_after, None);

        assert!(
            Opts::try_parse_from(["rustscan", "-a", "127.0.0.1", "--stop-after", "0"]).is_err()
        );
    }

    #[test]
    fn stop_after_can_be_set_in_the_config_file() {
        let config: Config = toml::from_str("stop_after = 2").unwrap();

        let mut opts = Opts::try_read_from(["rustscan", "-a", "127.0.0.1"]).unwrap();
        opts.merge(&config);
        assert_eq!(opts.stop_after, NonZeroUsize::new(2));

        let mut opts =
            Opts::try_read_from(["rustscan", "-a", "127.0.0.1", "--stop-after", "1"]).unwrap();
        opts.merge(&config);
        assert_eq!(opts.stop_after, NonZeroUsize::new(1));
    }

    #[test]
    fn parses_max_open_ports_per_host() {
        let opts = Opts::try_read_from([
            "rustscan",
            "-a",
            "127.0.0.1",
            "--max-open-ports-per-host",
            "100",
        ])
        .unwrap();
        assert_eq!(opts.max_open_ports_per_host, NonZeroUsize::new(100));

        // Off by default.
        let opts = Opts::try_read_from(["rustscan", "-a", "127.0.0.1"]).unwrap();
        assert_eq!(opts.max_open_ports_per_host, None);

        for count in ["0", "-1", "many"] {
            assert!(Opts::try_parse_from([
                "rustscan",
                "-a",
                "127.0.0.1",
                "--max-open-ports-per-host",
                count,
            ])
            .is_err());
        }
    }

    #[test]
    fn max_open_ports_per_host_can_be_set_in_the_config_file() {
        let config: Config = toml::from_str("max_open_ports_per_host = 50").unwrap();

        let mut opts = Opts::try_read_from(["rustscan", "-a", "127.0.0.1"]).unwrap();
        opts.merge(&config);
        assert_eq!(opts.max_open_ports_per_host, NonZeroUsize::new(50));

        // The command line wins.
        let mut opts = Opts::try_read_from([
            "rustscan",
            "-a",
            "127.0.0.1",
            "--max-open-ports-per-host",
            "10",
        ])
        .unwrap();
        opts.merge(&config);
        assert_eq!(opts.max_open_ports_per_host, NonZeroUsize::new(10));
    }

    #[test]
    fn the_host_limit_is_refused_by_the_interactive_mode() {
        let opts = merged(&["--max-open-ports-per-host", "10", "--tui"], "");
        let error = opts.validate_host_limit().unwrap_err();
        assert!(error.contains("--tui"), "{}", error);

        // `--accessible` turns the interactive mode off, and then it works.
        let opts = merged(
            &["--max-open-ports-per-host", "10", "--tui", "--accessible"],
            "",
        );
        assert!(opts.validate_host_limit().is_ok());

        // Without the limit there is nothing to refuse.
        assert!(merged(&["--tui"], "").validate_host_limit().is_ok());
    }

    /// Parses `args` after `rustscan -a 127.0.0.1` and merges `config`.
    fn merged(args: &[&str], config: &str) -> Opts {
        let args = ["rustscan", "-a", "127.0.0.1"].iter().chain(args);
        let mut opts = Opts::try_read_from(args).unwrap();
        opts.merge(&toml::from_str(config).unwrap());
        opts
    }

    #[test]
    fn parses_shard() {
        let opts = merged(&["--shard", "2/4"], "");
        assert_eq!(opts.shard.unwrap().to_string(), "2/4");

        // Off by default.
        assert_eq!(merged(&[], "").shard, None);

        for bad in ["0/4", "5/4", "1/0", "1", "1/2/3", "a/b", "-1/4"] {
            let args = ["rustscan", "-a", "127.0.0.1", "--shard", bad];
            let error = Opts::try_parse_from(args).expect_err(bad);
            if bad.starts_with('-') {
                // clap takes it for an option; it is still refused.
                continue;
            }
            assert!(error.to_string().contains("--shard"), "{}: {}", bad, error);
        }
        let error = Opts::try_parse_from(["rustscan", "-a", "127.0.0.1", "--shard=-1/4"])
            .expect_err("-1/4");
        assert!(error.to_string().contains("INDEX/TOTAL"), "{}", error);
    }

    #[test]
    fn shard_can_be_set_in_the_config_file() {
        let config: Config = toml::from_str("shard = \"2/4\"").unwrap();

        let mut opts = Opts::try_read_from(["rustscan", "-a", "127.0.0.1"]).unwrap();
        opts.merge(&config);
        assert_eq!(opts.shard.unwrap().to_string(), "2/4");

        // The command line wins.
        let mut opts =
            Opts::try_read_from(["rustscan", "-a", "127.0.0.1", "--shard", "1/4"]).unwrap();
        opts.merge(&config);
        assert_eq!(opts.shard.unwrap().to_string(), "1/4");

        // A bad value in the configuration file is refused there too.
        for bad in ["0/4", "5/4", "1/0", "1"] {
            assert!(
                toml::from_str::<Config>(&format!("shard = \"{bad}\"")).is_err(),
                "{}",
                bad
            );
        }
    }

    #[test]
    fn the_shard_is_refused_by_the_interactive_mode_and_by_the_listings() {
        let opts = merged(&["--shard", "1/4", "--tui"], "");
        let error = opts.validate_shard().unwrap_err();
        assert!(
            error.contains("--tui") && error.contains("--shard"),
            "{}",
            error
        );

        // `--accessible` turns the interactive mode off, and then it works.
        let opts = merged(&["--shard", "1/4", "--tui", "--accessible"], "");
        assert!(opts.validate_shard().is_ok());

        let opts = merged(&["--shard", "1/4", "--list-hosts"], "");
        let error = opts.validate_shard().unwrap_err();
        assert!(
            error.contains("--list-hosts") && error.contains("--shard"),
            "{}",
            error
        );

        let opts = merged(&["--shard", "1/4", "--list-cdn"], "");
        let error = opts.validate_shard().unwrap_err();
        assert!(
            error.contains("--list-cdn") && error.contains("--shard"),
            "{}",
            error
        );

        // Without --shard there is nothing to refuse.
        let cases: [&[&str]; 3] = [&["--tui"], &["--list-hosts"], &["--list-cdn"]];
        for args in cases {
            assert!(merged(args, "").validate_shard().is_ok(), "{:?}", args);
        }

        // The command line against the config file is the same question.
        let opts = merged(&["--list-hosts"], "shard = \"1/4\"");
        assert!(opts.validate_shard().is_err());
    }

    #[test]
    fn proxy_changes_the_default_batch_size_and_scripts() {
        for (args, config) in [
            (vec!["--proxy", "socks5://127.0.0.1"], "scripts = 'custom'"),
            (vec![], "proxy = 'socks5://127.0.0.1'"),
        ] {
            let opts = merged(&args, config);

            assert!(opts.proxy.is_some());
            assert_eq!(opts.batch_size, 250);
            assert_eq!(opts.scripts, ScriptsRequired::None);
        }

        let opts = merged(&[], "");
        assert_eq!(opts.batch_size, 4_500);
        assert_eq!(opts.scripts, ScriptsRequired::Default);
    }

    #[test]
    fn proxy_keeps_explicit_batch_size_and_scripts() {
        let proxy = ["--proxy", "socks5://127.0.0.1"];

        let opts = merged(&[&proxy[..], &["-b", "4500"]].concat(), "");
        assert_eq!(opts.batch_size, 4_500);

        let opts = merged(&proxy, "batch_size = 1000");
        assert_eq!(opts.batch_size, 1_000);

        let opts = merged(&[&proxy[..], &["--scripts", "default"]].concat(), "");
        assert_eq!(opts.scripts, ScriptsRequired::Default);
    }

    #[test]
    fn host_port_leaves_out_everything_else() {
        let opts = merged(&["--host-port"], "");
        assert!(opts.host_port && !opts.runs_scripts());
        assert!(opts.validate_host_port().is_ok());
        assert!(merged(&["--host-port", "--scripts", "none"], "")
            .validate_host_port()
            .is_ok());

        for other in [
            &["--greppable"][..],
            &["--scripts-output", "json"],
            &["--nse", "vuln"],
            &["--closed"],
            &["--tui"],
            &["--", "-A"],
        ] {
            let args = [&["rustscan", "--host-port"], other].concat();
            assert!(Opts::try_read_from(args).is_err(), "{:?}", other);
        }
        for scripts in ["default", "custom"] {
            let opts = merged(&["--host-port", "--scripts", scripts], "");
            let error = opts.validate_host_port().unwrap_err();
            assert!(error.contains("--scripts."), "{}", error);
        }
    }

    #[test]
    fn host_port_on_the_command_line_wins_over_the_config() {
        let config = "greppable = true\nclosed = true\nscripts_output = 'json'\n\
                      nse = 'vuln'\nscripts = 'custom'\ncommand = ['-A']";
        let opts = merged(&["--host-port"], config);

        assert!(opts.host_port && !opts.greppable && !opts.closed);
        assert!(!opts.runs_scripts());
        assert_eq!(opts.validate_host_port(), Ok(()));
    }

    #[test]
    fn other_output_on_the_command_line_wins_over_host_port_in_the_config() {
        let config = "host_port = true";
        for (args, host_port) in [
            (&[][..], true),
            (&["--scripts", "none"], true),
            (&["--scripts", "default"], false),
            (&["--greppable"], false),
            (&["--closed"], false),
            (&["--tui"], false),
            (&["--nse", "vuln"], false),
            (&["--scripts-output", "json"], false),
            (&["--", "-A"], false),
        ] {
            let opts = merged(args, config);
            assert_eq!(opts.host_port, host_port, "{:?}", args);
            assert_eq!(opts.validate_host_port(), Ok(()), "{:?}", args);
        }
    }

    #[test]
    fn host_port_and_other_output_in_the_config_are_an_error() {
        for other in [
            "greppable = true",
            "closed = true",
            "scripts_output = 'json'",
            "nse = 'vuln'",
            "scripts = 'custom'",
        ] {
            let opts = merged(&[], &format!("host_port = true\n{other}"));
            assert!(opts.validate_host_port().is_err(), "{}", other);
        }
    }

    #[test]
    fn results_go_to_files_and_stdout() {
        let opts = merged(&["--output-json", "a", "--output-xml", "-"], "");
        let files: Vec<_> = opts.output_files().collect();
        assert_eq!(files, [(OutputFormat::Json, Path::new("a"))]);
        assert_eq!(opts.stdout_format(), Some(OutputFormat::Xml));
        assert!(opts.prints_only_ports() && !opts.runs_scripts());
        assert_eq!(opts.validate_outputs(), Ok(()));

        let opts = merged(
            &["--output-csv", "b"],
            "output_json = 'a'\noutput_csv = 'c'",
        );
        let files: Vec<_> = opts.output_files().map(|(_, path)| path).collect();
        assert_eq!(files, [Path::new("a"), Path::new("b")]);
        assert!(!opts.overwrite && !opts.prints_only_ports() && opts.runs_scripts());
        assert!(merged(&[], "overwrite = true").overwrite);
    }

    #[test]
    fn files_go_with_everything_but_the_interactive_mode() {
        for other in [
            &["--greppable"][..],
            &["--host-port"],
            &["--scripts-output", "json"],
            &["--nse", "vuln"],
            &["--closed"],
            &["--scripts", "custom"],
            &["--tui", "--accessible"],
            &["--", "-A"],
        ] {
            let args = [&["--output-json", "a", "--output-csv", "b"], other].concat();
            let opts = merged(&args, "");
            assert_eq!(opts.validate_outputs(), Ok(()), "{:?}", other);
        }

        let error = merged(&["--tui", "--output-csv", "a"], "").validate_outputs();
        assert!(error.unwrap_err().contains("--tui"));
        let opts = merged(&["--tui"], "output_json = 'a'\noutput_csv = '-'");
        assert_eq!(opts.outputs().count(), 0);
        let opts = merged(&["--tui"], "output_json = 'a'\naccessible = true");
        assert_eq!(opts.output_files().count(), 1);
    }

    #[test]
    fn results_on_stdout_exclude_other_output() {
        for (other, name) in [
            (&["--greppable"][..], "--greppable"),
            (&["--host-port"], "--host-port"),
            (&["--scripts-output", "json"], "--scripts-output json"),
            (&["--nse", "vuln"], "--nse"),
            (&["--scripts", "default"], "--scripts"),
            (&["--output-xml", "-"], "--output-xml"),
            (&["--", "-A"], "arguments after --"),
        ] {
            // Also without a config file.
            for config in [&[][..], &["--no-config"]] {
                let args = [&["--output-json", "-"], config, other].concat();
                let error = merged(&args, "").validate_outputs().unwrap_err();
                assert!(error.contains("--output-json"), "{}", error);
                assert!(error.contains(name), "{}", error);
            }
        }
        for other in [&["--scripts", "none"][..], &["--closed"], &["--udp"]] {
            let opts = merged(&[&["--output-json", "-"], other].concat(), "");
            assert_eq!(opts.validate_outputs(), Ok(()), "{:?}", other);
        }
    }

    #[test]
    fn two_formats_need_two_files() {
        for (json, csv) in [("a", "a"), ("a", "./a"), ("-", "-")] {
            let opts = merged(&["--output-json", json, "--output-csv", csv], "");
            assert!(opts.validate_outputs().is_err(), "{} {}", json, csv);
        }

        let opts = merged(&["--output-json", "-", "--output-csv", "./-"], "");
        assert_eq!(opts.validate_outputs(), Ok(()));
    }

    #[test]
    fn the_command_line_decides_what_stdout_is_for() {
        let others = "greppable = true\nhost_port = true\nscripts_output = 'json'\n\
                      nse = 'vuln'\nscripts = 'custom'\ncommand = ['-A']\n\
                      output_csv = '-'\noutput_xml = 'a.xml'\nclosed = true";
        let opts = merged(&["--output-json", "-"], others);
        assert_eq!(opts.stdout_format(), Some(OutputFormat::Json));
        assert_eq!(opts.output_files().count(), 1);
        assert!(!opts.greppable && !opts.host_port && opts.closed && !opts.runs_scripts());
        assert_eq!(opts.validate_outputs(), Ok(()));

        for args in [
            &["--greppable"][..],
            &["--host-port"],
            &["--scripts-output", "json"],
            &["--nse", "vuln"],
            &["--scripts", "default"],
            &["--", "-A"],
        ] {
            let opts = merged(args, "output_json = '-'\noutput_csv = 'a.csv'");
            assert_eq!(opts.stdout_format(), None, "{:?}", args);
            assert_eq!(opts.output_files().count(), 1);
            assert_eq!(opts.validate_outputs(), Ok(()));
        }

        // Both are in the config file, so neither of them wins.
        for other in ["greppable = true", "host_port = true", "nse = 'vuln'"] {
            let opts = merged(&[], &format!("output_json = '-'\n{other}"));
            assert!(opts.validate_outputs().is_err(), "{}", other);
        }
    }

    #[test]
    fn targets_from_stdin_and_tui_exclude_each_other() {
        let opts = |args: &[&str], config: &str| {
            let mut opts = Opts::try_read_from([&["rustscan"], args].concat()).unwrap();
            opts.merge(&toml::from_str(config).unwrap());
            opts
        };

        assert!(opts(&["-a", "-"], "").has_stdin_target());
        assert!(opts(&["-a", "192.0.2.1,-"], "").has_stdin_target());
        assert!(!opts(&["-a", "192.0.2.1"], "addresses = ['-']").has_stdin_target());

        assert!(opts(&["-a", "-"], "").validate_stdin().is_ok());
        assert!(opts(&["--tui"], "").validate_stdin().is_ok());
        assert!(opts(&["--tui", "-a", "-"], "").validate_stdin().is_err());
        assert!(opts(&["--tui"], "addresses = ['-']")
            .validate_stdin()
            .is_err());
        // This turns the interactive mode off.
        assert!(opts(&["--tui", "--accessible", "-a", "-"], "")
            .validate_stdin()
            .is_ok());
    }

    #[test]
    fn nse_options_come_from_cli_then_config() {
        let config = "nse = 'safe'\nnse_args = 'a=1'\nnse_path = 'mine'\ngreppable = true";

        let opts = merged(&[], config);
        assert_eq!(opts.nse.as_deref(), Some("safe"));
        assert_eq!(opts.nse_args.as_deref(), Some("a=1"));
        assert_eq!(opts.nse_path, Some("mine".into()));
        assert!(!opts.runs_scripts());

        let opts = merged(&["--nse", "vuln", "--nse-args", "b=2"], config);
        assert_eq!(opts.nse.as_deref(), Some("vuln"));
        assert_eq!(opts.nse_args.as_deref(), Some("b=2"));
        assert!(opts.runs_scripts());
    }

    #[test]
    fn scripts_on_the_command_line_turn_off_nse_in_the_config() {
        let nse = |args: &[&str]| merged(args, "nse = 'safe'").nse;

        assert_eq!(nse(&["--scripts", "none"]), None);
        assert_eq!(nse(&["--scripts", "default"]), None);
        assert_eq!(
            nse(&["--scripts", "none", "--nse", "vuln"]).as_deref(),
            Some("vuln")
        );
    }

    #[test]
    fn nse_runs_without_other_scripts() {
        assert!(merged(&["--nse", "vuln"], "scripts = 'none'").runs_scripts());
        assert!(!merged(&["--scripts", "none"], "").runs_scripts());
        assert!(!merged(&["-g"], "nse = 'vuln'").runs_scripts());
    }

    #[test]
    fn nse_options_that_make_no_sense_are_rejected() {
        for args in [
            &["rustscan", "--nse", "vuln", "--greppable"][..],
            &["rustscan", "--nse", ""],
        ] {
            assert!(Opts::try_read_from(args).is_err(), "{:?}", args);
        }

        assert!(merged(&["--nse-path", "mine"], "").validate_nse().is_err());
        assert!(merged(&["--nse-args", "a=1"], "").validate_nse().is_err());
        for args in [
            &["--nse-path", "mine", "--nse", "vuln"][..],
            &["--nse-path", "mine", "--nse-list"],
        ] {
            assert!(merged(args, "").validate_nse().is_ok(), "{:?}", args);
        }
        // Not used yet, but no reason to stop every scan.
        assert!(merged(&[], "nse_path = 'mine'").validate_nse().is_ok());
    }

    #[test]
    fn proxy_only_keeps_nse_from_the_command_line() {
        let proxy = ["--proxy", "socks5://127.0.0.1"];

        let opts = merged(&proxy, "nse = 'safe'");
        assert!(!opts.runs_scripts());

        let opts = merged(&[&proxy[..], &["--nse", "vuln"]].concat(), "");
        assert_eq!(opts.nse.as_deref(), Some("vuln"));
        assert_eq!(opts.scripts, ScriptsRequired::None);
    }

    #[test]
    fn proxy_rejects_udp_scans() {
        let proxy = ["--proxy", "socks5://127.0.0.1"];

        assert!(merged(&proxy, "").validate_proxy().is_ok());
        assert!(merged(&["--udp"], "").validate_proxy().is_ok());
        assert!(merged(&proxy, "udp = true").validate_proxy().is_err());
    }

    #[test]
    fn proxy_rejects_syn_scans() {
        let proxy = ["--proxy", "socks5://127.0.0.1"];

        let syn = merged(&[&proxy[..], &["--scan-type", "syn"]].concat(), "");
        assert!(syn.validate_proxy().is_err());
        assert!(merged(&proxy, "scan_type = 'syn'")
            .validate_proxy()
            .is_err());
        assert!(merged(&["--scan-type", "syn"], "").validate_proxy().is_ok());
    }

    #[test]
    fn invalid_proxies_are_rejected() {
        let args = ["rustscan", "-a", "127.0.0.1", "--proxy", "http://127.0.0.1"];
        assert!(Opts::try_read_from(args).is_err());
        assert!(toml::from_str::<Config>("proxy = 'http://127.0.0.1'").is_err());
    }

    #[test]
    fn scan_type_defaults_to_connect() {
        let opts = Opts::parse_from(["rustscan", "-a", "127.0.0.1"]);
        assert_eq!(opts.scan_type, ScanType::Connect);

        let opts = Opts::parse_from(["rustscan", "-a", "127.0.0.1", "--scan-type", "SYN"]);
        assert_eq!(opts.scan_type, ScanType::Syn);
    }

    #[test]
    fn scan_type_can_be_set_in_the_config_file() {
        let config: Config = toml::from_str("scan_type = \"syn\"").unwrap();

        let mut opts = Opts::try_read_from(["rustscan", "-a", "127.0.0.1"]).unwrap();
        opts.merge(&config);
        assert_eq!(opts.scan_type, ScanType::Syn);

        let mut opts =
            Opts::try_read_from(["rustscan", "-a", "127.0.0.1", "--scan-type", "connect"]).unwrap();
        opts.merge(&config);
        assert_eq!(opts.scan_type, ScanType::Connect);
    }

    #[test]
    fn adaptive_timing_is_off_by_default() {
        assert!(!merged(&[], "").adaptive);
        assert!(merged(&["--adaptive"], "").adaptive);
        assert!(merged(&[], "adaptive = true").adaptive);
    }

    #[test]
    fn adaptive_timing_is_for_direct_tcp_scans_only() {
        for other in [&["--udp"][..], &["--proxy", "socks5://127.0.0.1"]] {
            let args = [&["rustscan", "-a", "::1", "--adaptive"], other].concat();
            let error = Opts::try_parse_from(args).unwrap_err();
            assert_eq!(error.kind(), ErrorKind::ArgumentConflict);
        }
    }

    #[test]
    fn scan_type_is_for_tcp_only() {
        for scan_type in ["syn", "connect"] {
            let args = ["rustscan", "-a", "::1", "--udp", "--scan-type", scan_type];
            assert!(Opts::try_parse_from(args).is_err());
        }
        assert!(Opts::try_parse_from(["rustscan", "-a", "::1", "--udp"]).is_ok());
    }

    fn config_with_top_ports() -> Config {
        toml::from_str("ports = [80, 443, 8080]").unwrap()
    }

    #[test]
    fn top_uses_config_ports_when_no_cli_ports_given() {
        let mut opts = Opts::try_read_from(["rustscan", "-a", "127.0.0.1", "--top"]).unwrap();

        opts.merge(&config_with_top_ports());

        assert_eq!(opts.ports, Some(vec![80, 443, 8080]));
    }

    #[test]
    fn top_yields_to_cli_ports() {
        // Regression test: the config list used to silently override `-p`,
        // contradicting the CLI-wins rule from #947.
        let mut opts =
            Opts::try_read_from(["rustscan", "-a", "127.0.0.1", "--top", "-p", "22,25"]).unwrap();

        opts.merge(&config_with_top_ports());

        assert_eq!(opts.ports, Some(vec![22, 25]));
    }

    #[test]
    fn top_yields_to_cli_range() {
        let mut opts =
            Opts::try_read_from(["rustscan", "-a", "127.0.0.1", "--top", "-r", "1-100"]).unwrap();

        opts.merge(&config_with_top_ports());

        assert_eq!(opts.ports, None);
        assert_eq!(opts.range, Some(PortRanges(vec![(1, 100)])));
    }

    #[test]
    fn top_without_config_ports_falls_back_to_full_range() {
        let mut opts = Opts::try_read_from(["rustscan", "-a", "127.0.0.1", "--top"]).unwrap();
        let config: Config = toml::from_str("batch_size = 100").unwrap();

        opts.merge(&config);

        // Nothing to scan top ports from: the CLI default full range applies.
        // (A warning is printed; stdout is not asserted here.)
        assert_eq!(opts.ports, None);
        assert_eq!(opts.range, Some(PortRanges(vec![(1, 65_535)])));
    }

    #[test]
    fn config_ports_ignored_without_top() {
        let mut opts = Opts::try_read_from(["rustscan", "-a", "127.0.0.1"]).unwrap();

        opts.merge(&config_with_top_ports());

        assert_eq!(opts.ports, None);
    }

    #[test]
    fn top_with_no_config_flag_ignores_config_ports() {
        let mut opts =
            Opts::try_read_from(["rustscan", "-a", "127.0.0.1", "--top", "--no-config"]).unwrap();

        opts.merge(&config_with_top_ports());

        assert_eq!(opts.ports, None);
        assert_eq!(opts.range, Some(PortRanges(vec![(1, 65_535)])));
    }

    #[test]
    fn top_with_config_range_uses_config_range() {
        let mut opts = Opts::try_read_from(["rustscan", "-a", "127.0.0.1", "--top"]).unwrap();
        let config: Config = toml::from_str("range = \"1-100\"").unwrap();

        opts.merge(&config);

        assert_eq!(opts.ports, None);
        assert_eq!(opts.range, Some(PortRanges(vec![(1, 100)])));
    }

    #[test]
    fn host_discovery_is_off_by_default() {
        let opts = merged(&[], "");
        assert!(!opts.host_discovery && !opts.discovers_hosts());
        assert_eq!(opts.discovery_ports(), vec![22, 80, 443]);

        let opts = merged(&["--host-discovery"], "");
        assert!(opts.host_discovery && opts.discovers_hosts());
        assert_eq!(opts.discovery_ports(), vec![22, 80, 443]);

        let opts = merged(&["--host-discovery", "--discovery-ports", "8080"], "");
        assert_eq!(opts.discovery_ports(), vec![8080]);

        // Like -p, the ports add up when given twice.
        let opts = merged(
            &[
                "--host-discovery",
                "--discovery-ports",
                "8080",
                "--discovery-ports",
                "443,22",
            ],
            "",
        );
        assert_eq!(opts.discovery_ports(), vec![8080, 443, 22]);
        assert!(Opts::try_read_from([
            "rustscan",
            "-a",
            "127.0.0.1",
            "--host-discovery",
            "--discovery-ports",
            "http"
        ])
        .is_err());
    }

    #[test]
    fn host_discovery_options_can_be_set_in_the_config_file() {
        let config = "host_discovery = true\ndiscovery_ports = [8080, \"8443-8444\"]";
        let opts = merged(&[], config);
        assert!(opts.host_discovery);
        assert_eq!(opts.discovery_ports(), vec![8080, 8443, 8444]);

        // The command line wins.
        let opts = merged(&["--discovery-ports", "1-2"], config);
        assert_eq!(opts.discovery_ports(), vec![1, 2]);

        // `list_hosts` works from the config file too.
        let opts = merged(&[], "list_hosts = true");
        assert!(opts.list_hosts && opts.discovers_hosts());
        assert!(opts.validate_discovery().is_ok());
    }

    #[test]
    fn host_discovery_ports_need_host_discovery() {
        let opts = merged(&["--discovery-ports", "8080"], "");
        assert!(!opts.host_discovery);
        let error = opts.validate_discovery().unwrap_err();
        assert!(error.contains("--discovery-ports"), "{}", error);
        assert!(error.contains("--host-discovery"), "{}", error);

        // In the config file alone it is not used, and doesn't stop a scan.
        let opts = merged(&[], "discovery_ports = [8080]");
        assert_eq!(opts.validate_discovery(), Ok(()));

        for args in [
            &["--host-discovery", "--discovery-ports", "8080"][..],
            &["--list-hosts", "--discovery-ports", "8080"],
            &["--host-discovery", "--discovery-ports", "1-10,22"],
        ] {
            assert_eq!(merged(args, "").validate_discovery(), Ok(()), "{:?}", args);
        }
        let error = merged(&[], "host_discovery = true\ndiscovery_ports = []")
            .validate_discovery()
            .unwrap_err();
        assert!(error.contains("at least one port"), "{}", error);
    }

    #[test]
    fn host_discovery_refuses_a_proxy_and_the_interactive_mode() {
        let opts = merged(&["--host-discovery", "--proxy", "socks5://127.0.0.1"], "");
        let error = opts.validate_discovery().unwrap_err();
        assert!(error.contains("--proxy"), "{}", error);

        let error = merged(&["--host-discovery", "--tui"], "")
            .validate_discovery()
            .unwrap_err();
        assert!(error.contains("--tui"), "{}", error);

        // --accessible turns the interactive mode off, and discovery runs.
        assert_eq!(
            merged(&["--host-discovery", "--tui", "--accessible"], "").validate_discovery(),
            Ok(())
        );
        // The other options work with it.
        for args in [
            &["--host-discovery"][..],
            &["--host-discovery", "--udp"],
            &["--host-discovery", "--scan-type", "syn"],
            &["--host-discovery", "--adaptive"],
            &["--host-discovery", "-g"],
            &["--host-discovery", "--scripts", "none"],
            &["--host-discovery", "--nse", "vuln"],
            &["--host-discovery", "--closed"],
            &["--host-discovery", "--host-port"],
            &["--host-discovery", "--output-json", "-"],
        ] {
            assert_eq!(merged(args, "").validate_discovery(), Ok(()), "{:?}", args);
        }
        // Also from the config file.
        assert!(
            merged(&[], "host_discovery = true\nproxy = 'socks5://127.0.0.1'")
                .validate_discovery()
                .is_err()
        );
    }

    #[test]
    fn list_hosts_leaves_out_everything_a_scan_would_do() {
        for other in [
            &["--host-port"][..],
            &["--closed"],
            &["--tui"],
            &["--scripts-output", "json"],
            &["--nse", "vuln"],
            &["--nuclei", "templates"],
            &["--output-json", "a"],
            &["--output-csv", "-"],
            &["--output-xml", "a"],
            &["--", "-A"],
        ] {
            let args = [&["rustscan", "--list-hosts"], other].concat();
            assert!(Opts::try_read_from(args).is_err(), "{:?}", other);
        }
        for ok in [
            &[][..],
            &["--host-discovery"],
            &["-g"],
            &["--scripts", "none"],
            &["--udp"],
            &["--adaptive"],
        ] {
            let args = [&["--list-hosts"][..], ok].concat();
            let opts = merged(&args, "");
            assert_eq!(opts.validate_list_hosts(), Ok(()), "{:?}", ok);
            assert!(!opts.runs_scripts());
        }

        // From the config file the other options are an error of ours.
        for other in [
            "output_json = 'a'",
            "output_csv = '-'",
            "nse = 'vuln'",
            "closed = true",
            "host_port = true",
            "command = ['-A']",
        ] {
            let opts = merged(&[], &format!("list_hosts = true\n{other}"));
            let error = opts.validate_list_hosts().unwrap_err();
            assert!(error.contains("--list-hosts"), "{}", other);
        }
        // A list of targets that come from stdin is fine.
        let opts = merged(&["-a", "-"], "list_hosts = true");
        assert_eq!(opts.validate_list_hosts(), Ok(()));
        assert!(opts.validate_stdin().is_ok());
    }

    #[test]
    fn the_help_says_what_host_discovery_is_for() {
        let help = Opts::command().render_long_help().to_string();
        assert!(help.contains("--host-discovery"), "{}", help);
        assert!(help.contains("--discovery-ports"), "{}", help);
        assert!(help.contains("--list-hosts"), "{}", help);
        assert!(help.contains("Off by default"), "{}", help);
        assert!(help.contains("firewall"), "{}", help);
        assert!(help.contains("docs/host-discovery.md"), "{}", help);
        assert!(help.contains("22,80,443"), "{}", help);
        // No short flags were taken for them.
        for short in ["-d ", "-i ", "-l "] {
            assert!(
                !help.contains(short),
                "{:?} is a short flag now: {}",
                short,
                help
            );
        }
    }

    #[test]
    fn cdn_options_are_off_by_default_and_work_from_the_config_file() {
        let opts = merged(&[], "");
        assert!(!opts.cdn_http_only && !opts.list_cdn && opts.cdn_ranges.is_none());

        let opts = merged(&["--cdn-http-only"], "");
        assert!(opts.cdn_http_only && !opts.list_cdn);
        assert_eq!(opts.validate_cdn(), Ok(()));
        // Scripts still run on the open ports that are found.
        assert!(opts.runs_scripts());

        let config = "cdn_http_only = true\ncdn_ranges = '/tmp/ranges.txt'";
        let opts = merged(&[], config);
        assert!(opts.cdn_http_only);
        assert_eq!(
            opts.cdn_ranges.as_deref(),
            Some(Path::new("/tmp/ranges.txt"))
        );
        assert_eq!(opts.validate_cdn(), Ok(()));

        // The command line wins over the config file.
        let opts = merged(&["--cdn-ranges", "/tmp/other.txt"], config);
        assert_eq!(
            opts.cdn_ranges.as_deref(),
            Some(Path::new("/tmp/other.txt"))
        );

        let opts = merged(&[], "list_cdn = true");
        assert!(opts.list_cdn && !opts.cdn_http_only && !opts.runs_scripts());
        assert_eq!(opts.validate_list_cdn(), Ok(()));
    }

    #[test]
    fn cdn_ranges_need_the_option_that_uses_them() {
        let opts = merged(&["--cdn-ranges", "/tmp/x"], "");
        let error = opts.validate_cdn().unwrap_err();
        assert!(error.contains("--cdn-ranges"), "{}", error);
        assert!(error.contains("--cdn-http-only"), "{}", error);

        for args in [
            &["--cdn-http-only", "--cdn-ranges", "/tmp/x"][..],
            &["--list-cdn", "--cdn-ranges", "/tmp/x"],
        ] {
            assert_eq!(merged(args, "").validate_cdn(), Ok(()), "{:?}", args);
        }
        // In the config file alone it is left alone, like the other options
        // of a feature that is off.
        let opts = merged(&[], "cdn_ranges = '/tmp/x'");
        assert_eq!(opts.validate_cdn(), Ok(()));
    }

    #[test]
    fn cdn_http_only_refuses_what_it_cannot_do() {
        for (args, expected) in [
            (&["--cdn-http-only", "--udp"][..], "--udp"),
            (&["--cdn-http-only", "--list-hosts"], "--list-hosts"),
            (&["--cdn-http-only", "--tui"], "--tui"),
        ] {
            let opts = merged(args, "");
            let error = opts.validate_cdn().unwrap_err();
            assert!(error.contains(expected), "{:?}: {}", args, error);
        }

        // From the config file too.
        let opts = merged(&[], "cdn_http_only = true\nudp = true");
        assert!(opts.validate_cdn().is_err());
        let opts = merged(&[], "cdn_http_only = true\nlist_hosts = true");
        assert!(opts.validate_cdn().is_err());

        // Options that fit.
        for args in [
            &[][..],
            &["-g"],
            &["--scan-type", "syn"],
            &["--proxy", "socks5://127.0.0.1"],
            &["--adaptive"],
            &["--host-discovery"],
            &["--host-port"],
            &["--closed"],
            &["--scripts", "none"],
            &["--nse", "vuln"],
            &["--output-json", "-"],
            &["--stop-after", "1"],
            &["--interval", "10"],
            &["-p", "80,443"],
            &["-e", "443"],
            &["--top"],
        ] {
            let opts = merged(&[&["--cdn-http-only"][..], args].concat(), "");
            assert_eq!(opts.validate_cdn(), Ok(()), "{:?}", args);
        }
    }

    #[test]
    fn list_cdn_leaves_out_everything_a_scan_would_do() {
        for other in [
            &["--host-port"][..],
            &["--closed"],
            &["--tui"],
            &["--scripts-output", "json"],
            &["--nse", "vuln"],
            &["--nuclei", "templates"],
            &["--output-json", "a"],
            &["--output-csv", "-"],
            &["--output-xml", "a"],
            &["--", "-A"],
            &["--host-discovery"],
            &["--list-hosts"],
            &["--cdn-http-only"],
        ] {
            let args = [&["rustscan", "--list-cdn"], other].concat();
            assert!(Opts::try_read_from(args).is_err(), "{:?}", other);
        }
        // Options that fit, including ports, which are ignored.
        for ok in [
            &[][..],
            &["-g"],
            &["-p", "80,443"],
            &["--scripts", "none"],
            &["--udp"],
            &["--cdn-ranges", "/tmp/x"],
        ] {
            let args = [&["--list-cdn"][..], ok].concat();
            let opts = merged(&args, "");
            assert_eq!(opts.validate_list_cdn(), Ok(()), "{:?}", ok);
            assert!(!opts.runs_scripts());
        }
        // From the config file the other options are an error of ours.
        for other in [
            "output_json = 'a'",
            "output_csv = '-'",
            "nse = 'vuln'",
            "closed = true",
            "host_port = true",
            "command = ['-A']",
            "host_discovery = true",
            "list_hosts = true",
            "cdn_http_only = true",
        ] {
            let opts = merged(&[], &format!("list_cdn = true\n{other}"));
            let error = opts.validate_list_cdn().unwrap_err();
            assert!(error.contains("--list-cdn"), "{}: {}", other, error);
        }
    }

    #[test]
    fn the_help_says_what_the_cdn_options_do() {
        let help = Opts::command().render_long_help().to_string();
        for text in [
            "--cdn-http-only",
            "--list-cdn",
            "--cdn-ranges",
            "docs/cdn.md",
            "80 and 443",
            "CDN or WAF",
        ] {
            assert!(help.contains(text), "{:?} missing from: {}", text, help);
        }
    }
}
