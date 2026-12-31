//! Provides functions to parse input IP addresses, CIDRs or files.
use std::borrow::Cow;
use std::cell::LazyCell;
use std::collections::{BTreeSet, HashMap, HashSet};
use std::fs::{self, File};
use std::io::{self, prelude::*, BufReader};
use std::net::{IpAddr, ToSocketAddrs};
use std::path::Path;
use std::str::FromStr;

use cidr_utils::cidr::{IpCidr, IpInet};
use hickory_resolver::{
    config::{
        LookupIpStrategy, NameServerConfig, ResolveHosts, ResolverConfig, ResolverOpts, CLOUDFLARE,
    },
    net::runtime::TokioRuntimeProvider,
    TokioResolver,
};
use log::debug;
use tokio::runtime::{self, Runtime};

use crate::input::Opts;
use crate::warning;

/// The target that stands for the lines of stdin, see
/// [`parse_targets_with_stdin`].
pub const STDIN_TARGET: &str = "-";

/// Looks host names up with DNS, for the ones that the system can't resolve.
///
/// It has a Tokio runtime of its own, so its functions block. See
/// [`parse_addresses`] for where they can be called.
pub struct Resolver {
    runtime: Runtime,
    dns: TokioResolver,
}

impl Resolver {
    /// Uses the system's name servers, or Cloudflare's if they can't be found.
    pub fn new() -> io::Result<Self> {
        match system_config() {
            Ok((config, options)) => Self::with_config(config, options),
            Err(_) => Self::with_config(ResolverConfig::tls(&CLOUDFLARE), ResolverOpts::default()),
        }
    }

    /// Uses these name servers.
    pub fn with_name_servers(servers: &[IpAddr]) -> io::Result<Self> {
        let servers = servers.iter().copied().map(NameServerConfig::udp).collect();
        Self::with_config(
            ResolverConfig::from_name_servers(servers),
            ResolverOpts::default(),
        )
    }

    fn with_config(config: ResolverConfig, mut options: ResolverOpts) -> io::Result<Self> {
        // An IPv6 address is only used if there is no IPv4 address.
        options.ip_strategy = LookupIpStrategy::Ipv4thenIpv6;
        if windows_system_root_missing() {
            options.use_hosts_file = ResolveHosts::Never;
        }
        let runtime = runtime::Builder::new_current_thread()
            .enable_all()
            .build()?;
        let dns = TokioResolver::builder_with_config(config, TokioRuntimeProvider::default())
            .with_options(options)
            .build()
            .map_err(io::Error::other)?;
        Ok(Self { runtime, dns })
    }

    /// The addresses of `host`, or none if it can't be resolved.
    pub fn lookup_ip(&self, host: &str) -> Vec<IpAddr> {
        self.runtime
            .block_on(self.dns.lookup_ip(host))
            .map(|found| found.iter().collect())
            .unwrap_or_default()
    }
}

/// The addresses to scan.
#[derive(Debug, Default, Clone, PartialEq, Eq)]
pub struct Targets {
    /// Without duplicates and excluded addresses.
    pub ips: Vec<IpAddr>,
    /// The host names the user gave, by the address they resolved to. If
    /// several names have the same address, this is the first of them.
    pub hostnames: HashMap<IpAddr, String>,
    /// Why some of the targets were left out, or some exclusions not used.
    pub warnings: Vec<String>,
    /// See [`Targets::labels`]. Only has the addresses of host names.
    labels: HashMap<IpAddr, Vec<String>>,
    /// Which of the `ips` came from host names. Only used while they are added.
    from_names: HashSet<usize>,
}

impl Targets {
    /// Adds the addresses that `source` stands for.
    fn add(&mut self, source: &str, ips: Vec<IpAddr>) {
        if IpAddr::from_str(source).is_err() && IpInet::from_str(source).is_err() {
            for ip in &ips {
                self.hostnames
                    .entry(*ip)
                    .or_insert_with(|| source.to_owned());
            }
        }
        if let Some(name) = host_name(source) {
            for ip in &ips {
                let labels = self.labels.entry(*ip).or_default();
                if !labels.iter().any(|label| label == name) {
                    labels.push(name.to_owned());
                }
            }
            self.from_names
                .extend(self.ips.len()..self.ips.len() + ips.len());
        }
        self.ips.extend(ips);
    }

    /// Adds the address itself to the labels of a host name's address, if the
    /// user gave both. Call this before anything is removed from `ips`.
    fn label_addresses(&mut self) {
        if !self.labels.is_empty() {
            for (i, ip) in self.ips.iter().enumerate() {
                let Some(labels) = self.labels.get_mut(ip) else {
                    continue;
                };
                let address = ip.to_string();
                if !self.from_names.contains(&i) && labels[0] != address {
                    labels.insert(0, address);
                }
            }
        }
        self.from_names = HashSet::new();
    }

    /// What the user called `ip`: every host name that was given for it. The
    /// address itself comes first if it was given as well, alone or in a CIDR
    /// block, and is the only label if there was no name.
    pub fn labels(&self, ip: IpAddr) -> Cow<'_, [String]> {
        match self.labels.get(&ip) {
            Some(labels) => Cow::Borrowed(labels),
            None => Cow::Owned(vec![ip.to_string()]),
        }
    }

    /// Every host name that was given for `ip`.
    pub fn names(&self, ip: IpAddr) -> impl Iterator<Item = &str> {
        let labels = self.labels.get(&ip).into_iter().flatten();
        labels
            .map(String::as_str)
            .filter(|label| label.parse::<IpAddr>().is_err())
    }
}

/// The host name in a target, or `None` if it is an address or a CIDR block.
///
/// A target can also have a port, which is ignored, and an IPv6 address can be
/// in brackets.
fn host_name(source: &str) -> Option<&str> {
    let is_address = |text: &str| IpAddr::from_str(text).is_ok() || IpInet::from_str(text).is_ok();
    if is_address(source) {
        return None;
    }
    let host = match source.rsplit_once(':') {
        Some((host, port)) if port.parse::<u16>().is_ok() => host,
        _ => source,
    };
    let bare = host.strip_prefix('[').and_then(|h| h.strip_suffix(']'));
    (!is_address(bare.unwrap_or(host))).then_some(host)
}

/// The target in a line of stdin, without spaces and comments. `None` if there
/// is nothing else in it.
fn target_in_line(line: &str) -> Option<&str> {
    // Programs on Windows like to start a text with a byte order mark.
    let line = line.trim_start_matches('\u{feff}');
    let target = line.split('#').next().unwrap_or_default().trim();
    (!target.is_empty()).then_some(target)
}

/// Parses the string(s) into IP addresses.
///
/// Goes through all possible IP inputs (files or via argparsing).
///
/// ```rust
/// # use rustscan::input::Opts;
/// # use rustscan::address::parse_addresses;
/// let mut opts = Opts::default();
/// opts.addresses = vec!["192.168.0.0/30".to_owned()];
///
/// let ips = parse_addresses(&opts);
/// ```
///
/// Finally, any duplicates are removed to avoid excessive scans.
///
/// # Blocking
///
/// This function blocks: it reads files and resolves host names, and the
/// [`Resolver`] runs a Tokio runtime of its own, which Tokio refuses to use or
/// drop inside an asynchronous context. Call it before you
/// start your runtime (as the `rustscan` binary does) or from
/// `tokio::task::spawn_blocking`, not directly from async code.
pub fn parse_addresses(input: &Opts) -> Vec<IpAddr> {
    parse_targets(input).ips
}

/// Like [`parse_addresses`], but keeps the host names. It blocks as well.
pub fn parse_targets(input: &Opts) -> Targets {
    let targets = parse_targets_with_stdin(input, None);
    for message in &targets.warnings {
        warning!(message, input.greppable, input.accessible);
    }
    targets
}

/// Like [`parse_targets`], but `-` ([`STDIN_TARGET`]) stands for the lines of
/// `stdin`. Each has an IP address, a CIDR block or a host name; empty lines
/// and comments, which start with `#`, are skipped. The warnings are only
/// returned, not printed.
///
/// This does not read stdin by itself, and neither does any other function
/// here. If `stdin` is `None`, `-` is a target like any other.
pub fn parse_targets_with_stdin(input: &Opts, stdin: Option<&str>) -> Targets {
    parse_targets_with_resolver(input, stdin, || get_resolver(&input.resolver))
}

fn parse_targets_with_resolver(
    input: &Opts,
    stdin: Option<&str>,
    create_resolver: impl FnOnce() -> Resolver,
) -> Targets {
    let mut targets = Targets::default();
    let mut unresolved_addresses: Vec<&str> = Vec::new();
    // Most scans use literal IPs or CIDRs. Defer the resolver's runtime and
    // hosts-file loading until a DNS fallback actually needs them, then reuse
    // that resolver for the rest of the targets and exclusions.
    let backup_resolver = LazyCell::new(create_resolver);
    let resolver = || &*backup_resolver;

    for address in &input.addresses {
        if let (STDIN_TARGET, Some(lines)) = (address.as_str(), stdin) {
            add_targets_from_stdin(lines, &resolver, &mut targets);
            continue;
        }

        let parsed_ips = parse_address_with_resolver(address, &resolver);
        if !parsed_ips.is_empty() {
            targets.add(address, parsed_ips);
        } else {
            unresolved_addresses.push(address);
        }
    }

    // If we got to this point this can only be a file path or the wrong input.
    for address in unresolved_addresses {
        // A block too wide to expand is valid notation, not a missing host, so
        // name the real reason it was skipped.
        if let Ok(net_addr) = IpInet::from_str(address) {
            targets.warnings.push(too_wide_warning(address, &net_addr));

            continue;
        }

        let file_path = Path::new(address);

        if !file_path.is_file()
            || read_targets_from_file(file_path, &resolver, &mut targets).is_err()
        {
            let message = format!("Host {file_path:?} could not be resolved.");
            targets.warnings.push(message);
        }
    }

    let mut excluded_cidrs = Vec::new();
    for address in input.exclude_addresses.iter().flatten() {
        let networks = parse_single_excluded_address(address, &resolver);
        // An empty entry, as after a comma at the end, names no host.
        if networks.is_empty() && !address.trim().is_empty() {
            targets.warnings.push(format!(
                "Excluded host {address:?} could not be resolved, so it is not excluded."
            ));
        }
        excluded_cidrs.extend(networks);
    }

    targets.label_addresses();

    // Remove duplicated/excluded IPs.
    let mut seen = BTreeSet::new();
    targets
        .ips
        .retain(|ip| seen.insert(*ip) && !excluded_cidrs.iter().any(|cidr| cidr.contains(ip)));

    targets
}

/// Why a CIDR block with too many addresses is left out.
fn too_wide_warning(address: &str, net_addr: &IpInet) -> String {
    format!(
        "Host {address:?} spans {} addresses, more than the \
         {MAX_CIDR_ADDRESSES} RustScan expands; split the block up.",
        cidr_size(net_addr)
    )
}

/// Adds the targets in the lines of stdin, and a warning for every line that
/// can't be scanned.
fn add_targets_from_stdin<'a>(
    lines: &str,
    resolver: &impl Fn() -> &'a Resolver,
    targets: &mut Targets,
) {
    let mut is_empty = true;
    for target in lines.lines().filter_map(target_in_line) {
        is_empty = false;
        let ips = parse_address_with_resolver(target, resolver);
        if !ips.is_empty() {
            targets.add(target, ips);
        } else if let Ok(net_addr) = IpInet::from_str(target) {
            targets.warnings.push(too_wide_warning(target, &net_addr));
        } else {
            let message = format!("Host {target:?} from stdin could not be resolved.");
            targets.warnings.push(message);
        }
    }
    if is_empty {
        let message = "There are no targets on stdin.".to_owned();
        targets.warnings.push(message);
    }
}

/// Given a string, parse it as a host, IP address, or CIDR.
///
/// This allows us to pass files as hosts or cidr or IPs easily
/// Call this every time you have a possible IP-or-host.
///
/// If the address is a domain, we can self-resolve the domain locally
/// or resolve it by dns resolver list.
///
/// ```rust
/// # use rustscan::address::{parse_address, Resolver};
/// let ips = parse_address("127.0.0.1", &Resolver::new().unwrap());
/// ```
pub fn parse_address(address: &str, resolver: &Resolver) -> Vec<IpAddr> {
    parse_address_with_resolver(address, &|| resolver)
}

/// Largest CIDR block that gets expanded into addresses.
///
/// A block is expanded eagerly into a `Vec<IpAddr>`, 16 bytes per address, so
/// 2^24 already costs 256 MiB. Anything wider does not fail politely: an IPv4
/// `/0` asks for 68 GiB and the allocation failure aborts the process, and an
/// IPv6 `/64` asks for 2^64 entries, which trips the allocator's own capacity
/// check and aborts just as hard. Both are one command-line argument away, so
/// the expansion is refused before it starts.
const MAX_CIDR_ADDRESSES: u128 = 1 << 24;

/// Number of addresses a CIDR block contains.
fn cidr_size(net: &IpInet) -> u128 {
    let address_bits = if net.is_ipv4() { 32 } else { 128 };
    let host_bits = address_bits - u32::from(net.network_length());
    if host_bits >= 128 {
        u128::MAX
    } else {
        1u128 << host_bits
    }
}

fn parse_address_with_resolver<'a>(
    address: &str,
    resolver: &impl Fn() -> &'a Resolver,
) -> Vec<IpAddr> {
    if let Ok(addr) = IpAddr::from_str(address) {
        // `address` is an IP string
        vec![addr]
    } else if let Ok(net_addr) = IpInet::from_str(address) {
        // `address` is a CIDR string
        if cidr_size(&net_addr) > MAX_CIDR_ADDRESSES {
            return Vec::new();
        }
        net_addr.network().into_iter().addresses().collect()
    } else {
        // `address` is a hostname or DNS name
        // attempt default DNS lookup
        match format!("{address}:80").to_socket_addrs() {
            Ok(mut iter) => vec![iter.next().unwrap().ip()],
            // default lookup didn't work, so try again with the dedicated resolver
            Err(_) => resolve_ips_from_host(address, resolver),
        }
    }
}

/// Uses DNS to get the IPS associated with host
fn resolve_ips_from_host<'a>(
    source: &str,
    backup_resolver: &impl Fn() -> &'a Resolver,
) -> Vec<IpAddr> {
    let mut ips: Vec<IpAddr> = Vec::new();

    if let Ok(addrs) = source.to_socket_addrs() {
        for ip in addrs {
            ips.push(ip.ip());
        }
    } else {
        ips = backup_resolver().lookup_ip(source);
    }

    ips
}

/// Parses excluded networks from a list of addresses.
///
/// This function handles three types of inputs:
/// 1. CIDR notation (e.g. "192.168.0.0/24")
/// 2. Single IP addresses (e.g. "192.168.0.1")
/// 3. Hostnames that need to be resolved (e.g. "example.com")
///
/// ```rust
/// # use rustscan::address::{parse_excluded_networks, Resolver};
/// let resolver = Resolver::new().unwrap();
/// let excluded = parse_excluded_networks(&Some(vec!["192.168.0.0/24".to_owned()]), &resolver);
/// ```
pub fn parse_excluded_networks(
    exclude_addresses: &Option<Vec<String>>,
    resolver: &Resolver,
) -> Vec<IpCidr> {
    exclude_addresses
        .iter()
        .flatten()
        .flat_map(|addr| parse_single_excluded_address(addr, &|| resolver))
        .collect()
}

/// Parses a single address into an IpCidr, handling CIDR notation, IP addresses, and hostnames.
/// Spaces around it are ignored, as in `192.168.0.1, 192.168.0.2`.
fn parse_single_excluded_address<'a>(
    addr: &str,
    resolver: &impl Fn() -> &'a Resolver,
) -> Vec<IpCidr> {
    let addr = addr.trim();
    if addr.is_empty() {
        return Vec::new();
    }

    if let Ok(ip) = IpAddr::from_str(addr) {
        return vec![IpCidr::new_host(ip)];
    }

    // Like targets, accept CIDR notation with host bits set: `192.168.1.13/29`
    // excludes the `192.168.1.8/29` block it belongs to.
    if let Ok(net_addr) = IpInet::from_str(addr) {
        return vec![net_addr.network()];
    }

    resolve_ips_from_host(addr, resolver)
        .into_iter()
        .map(IpCidr::new_host)
        .collect()
}

/// Derive a DNS resolver.
///
/// 1. if the `resolver` parameter has been set:
///     1. assume the parameter is a path and attempt to read IPs.
///     2. parse the input as a comma-separated list of IPs.
/// 2. if `resolver` is not set:
///    1. attempt to derive a resolver from the system config. (e.g.
///       `/etc/resolv.conf` on *nix).
///    2. finally, build a CloudFlare-based resolver (default
///       behaviour).
fn get_resolver(resolver: &Option<String>) -> Resolver {
    match resolver {
        Some(r) => {
            let resolver_ips = match read_resolver_from_file(r) {
                Ok(ips) => ips,
                Err(_) => r
                    .split(',')
                    .filter_map(|r| IpAddr::from_str(r).ok())
                    .collect::<Vec<_>>(),
            };
            Resolver::with_name_servers(&resolver_ips).unwrap()
        }
        None => Resolver::new().unwrap(),
    }
}

/// `true` on Windows when the `SystemRoot` environment variable is unset.
///
/// hickory-resolver locates the hosts file via
/// `std::env::var_os("SystemRoot").expect(...)`, which panics when the
/// variable is missing. Processes spawned with a minimal environment
/// (services, scheduled tasks, WMI) can lack `SystemRoot`, and the panic is
/// fatal under this crate's `panic = "abort"` release profile.
fn windows_system_root_missing() -> bool {
    cfg!(windows) && std::env::var_os("SystemRoot").is_none()
}

/// The name servers and options of the system, from the registry.
///
/// Returns an error without touching the system configuration when doing so
/// would panic inside hickory-resolver (see [`windows_system_root_missing`]).
#[cfg(windows)]
fn system_config() -> io::Result<(ResolverConfig, ResolverOpts)> {
    if windows_system_root_missing() {
        debug!("SystemRoot is not set; skipping system resolver configuration");
        return Err(io::Error::new(
            io::ErrorKind::NotFound,
            "SystemRoot environment variable is not set",
        ));
    }

    hickory_resolver::system_conf::read_system_conf().map_err(io::Error::other)
}

/// The name servers and options of the system, from `/etc/resolv.conf`.
#[cfg(unix)]
fn system_config() -> io::Result<(ResolverConfig, ResolverOpts)> {
    parse_resolv_conf(&fs::read("/etc/resolv.conf")?)
}

/// The name servers and options in the text of a `resolv.conf`. What can't be
/// read in it is left out.
#[cfg(unix)]
fn parse_resolv_conf(text: &[u8]) -> io::Result<(ResolverConfig, ResolverOpts)> {
    use hickory_resolver::proto::rr::Name;

    let (found, _) = resolv_conf::Config::parse_with_errors(text);
    let servers: Vec<_> = found
        .nameservers
        .iter()
        .map(|ip| NameServerConfig::udp_and_tcp(ip.into()))
        .collect();
    if servers.is_empty() {
        return Err(io::ErrorKind::NotFound.into());
    }
    let domain = found.get_system_domain();
    let domain = domain.and_then(|domain| Name::from_str(&domain).ok());
    let search = found.get_last_search_or_domain();
    let search = search.filter_map(|domain| Name::from_str_relaxed(domain).ok());
    let config = ResolverConfig::from_parts(domain, search.collect(), servers);

    let mut options = ResolverOpts::default();
    options.ndots = found.ndots as usize;
    options.timeout = std::time::Duration::from_secs(found.timeout.into());
    options.attempts = found.attempts as usize;
    options.edns0 = found.edns0;
    Ok((config, options))
}

/// Parses and input file of IPs for use in DNS resolution.
fn read_resolver_from_file(path: &str) -> Result<Vec<IpAddr>, std::io::Error> {
    let ips = fs::read_to_string(path)?
        .lines()
        .filter_map(|line| IpAddr::from_str(line.trim()).ok())
        .collect();

    Ok(ips)
}

#[cfg(not(tarpaulin_include))]
/// Parses an input file of IPs and adds those to the targets
fn read_targets_from_file<'a>(
    path: &std::path::Path,
    backup_resolver: &impl Fn() -> &'a Resolver,
    targets: &mut Targets,
) -> Result<(), std::io::Error> {
    let file = File::open(path)?;
    let reader = BufReader::new(file);

    for address_line in reader.lines() {
        if let Ok(address) = address_line {
            let ips = parse_address_with_resolver(&address, backup_resolver);
            targets.add(&address, ips);
        } else {
            debug!("Line in file is not valid");
        }
    }

    Ok(())
}

#[cfg(test)]
mod tests {
    use super::{
        cidr_size, host_name, parse_addresses, parse_targets_with_resolver,
        parse_targets_with_stdin, Opts, Resolver, Targets,
    };
    use std::net::{IpAddr, Ipv4Addr, UdpSocket};

    fn parse_addresses_with_resolver(
        input: &Opts,
        create_resolver: impl FnOnce() -> Resolver,
    ) -> Vec<IpAddr> {
        parse_targets_with_resolver(input, None, create_resolver).ips
    }

    fn ip(text: &str) -> IpAddr {
        text.parse().unwrap()
    }

    #[test]
    fn stdin_has_a_target_in_each_line() {
        let opts = Opts {
            addresses: vec!["192.0.2.9".to_owned(), "-".to_owned()],
            exclude_addresses: Some(vec!["192.0.2.2".to_owned()]),
            ..Default::default()
        };
        let lines = "\u{feff}192.0.2.1\r\n\n  # a comment\n\t2001:db8::1 # a router \n\
                     192.0.2.0/30\n192.0.2.1\n10.0.0.0/0\n192.0.2.8";
        let targets = parse_targets_with_resolver(&opts, Some(lines), || {
            panic!("addresses and comments must not be looked up")
        });

        let expected = [
            "192.0.2.9",
            "192.0.2.1",
            "2001:db8::1",
            "192.0.2.0",
            "192.0.2.3",
            "192.0.2.8",
        ];
        assert_eq!(targets.ips, expected.map(ip));
        assert_eq!(targets.warnings.len(), 1, "{:?}", targets.warnings);
        assert!(targets.warnings[0].contains("10.0.0.0/0"));
    }

    #[test]
    fn stdin_without_targets_is_a_warning() {
        let opts = Opts {
            addresses: vec!["-".to_owned()],
            ..Default::default()
        };
        for lines in ["", "\n", "# nothing\r\n  \n"] {
            let targets = parse_targets_with_stdin(&opts, Some(lines));
            assert!(targets.ips.is_empty());
            assert_eq!(targets.warnings, ["There are no targets on stdin."]);
        }
    }

    #[test]
    fn labels_are_what_the_user_wrote() {
        let mut targets = Targets::default();
        targets.add("192.0.2.1", vec![ip("192.0.2.1")]);
        targets.add("a.example", vec![ip("192.0.2.1")]);
        targets.add("b.example", vec![ip("192.0.2.2")]);
        targets.add("B.example:80", vec![ip("192.0.2.2")]);
        targets.add("b.example", vec![ip("192.0.2.2")]);
        targets.add("[2001:db8::1]:80", vec![ip("2001:db8::1")]);
        targets.add("c.example", vec![ip("192.0.2.5")]);
        targets.add("192.0.2.4/31", vec![ip("192.0.2.4"), ip("192.0.2.5")]);
        targets.label_addresses();

        for (address, labels) in [
            ("192.0.2.1", &["192.0.2.1", "a.example"][..]),
            ("192.0.2.2", &["b.example", "B.example"]),
            ("2001:db8::1", &["2001:db8::1"]),
            ("192.0.2.4", &["192.0.2.4"]),
            ("192.0.2.5", &["192.0.2.5", "c.example"]),
        ] {
            assert_eq!(targets.labels(ip(address)), labels, "{address}");
        }
    }

    #[test]
    fn host_names_are_told_from_addresses() {
        for address in [
            "192.0.2.1",
            "192.0.2.1:80",
            "192.0.2.0/24",
            "2001:db8::1",
            "[2001:db8::1]",
            "[2001:db8::1]:443",
        ] {
            assert_eq!(host_name(address), None, "{address}");
        }
        assert_eq!(host_name("example.com"), Some("example.com"));
        assert_eq!(host_name("example.com:443"), Some("example.com"));
    }

    #[test]
    fn targets_remember_the_first_host_name_of_an_address() {
        let ip = |last| IpAddr::from([192, 0, 2, last]);
        let mut targets = Targets::default();

        targets.add("192.0.2.1", vec![ip(1)]);
        targets.add("192.0.2.0/30", vec![ip(0), ip(1), ip(2), ip(3)]);
        targets.add("example.com", vec![ip(3), ip(4)]);
        targets.add("www.example.com", vec![ip(4)]);

        assert_eq!(targets.ips.len(), 8);
        assert_eq!(targets.hostnames.len(), 2);
        assert_eq!(targets.hostnames[&ip(3)], "example.com");
        assert_eq!(targets.hostnames[&ip(4)], "example.com");
    }

    #[test]
    fn literal_targets_and_exclusions_do_not_initialize_a_resolver() {
        let opts = Opts {
            addresses: vec![
                "192.0.2.0/30".to_owned(),
                "192.0.2.2".to_owned(),
                "2001:db8::/126".to_owned(),
                "2001:db8::3".to_owned(),
            ],
            exclude_addresses: Some(vec![
                "192.0.2.0/31".to_owned(),
                "192.0.2.3".to_owned(),
                "2001:db8::/127".to_owned(),
                "2001:db8::3".to_owned(),
            ]),
            ..Default::default()
        };

        let ips = parse_addresses_with_resolver(&opts, || {
            panic!("literal targets and exclusions must not initialize DNS")
        });

        assert_eq!(
            ips,
            [
                "192.0.2.2".parse::<IpAddr>().unwrap(),
                "2001:db8::2".parse::<IpAddr>().unwrap(),
            ]
        );
    }

    /// A name server for one name with the address 192.0.2.7. It says that
    /// there is no other.
    fn name_server() -> std::net::SocketAddr {
        let socket = UdpSocket::bind("127.0.0.1:0").unwrap();
        let address = socket.local_addr().unwrap();
        std::thread::spawn(move || {
            let mut query = [0; 512];
            while let Ok((length, client)) = socket.recv_from(&mut query) {
                // The question is after a header of 12 bytes: the name, which
                // ends with a zero, then two bytes each for type and class.
                let end = 12 + query[12..length].iter().position(|b| *b == 0).unwrap() + 5;
                let is_known = query[12..end].starts_with(b"\x04scan\x04test\0\0\x01");
                let (code, answers) = if is_known { (0x80, 1) } else { (0x83, 0) };
                let mut answer = query[..end].to_vec();
                answer[2..12].copy_from_slice(&[0x81, code, 0, 1, 0, answers, 0, 0, 0, 0]);
                if is_known {
                    answer.extend([0xc0, 12, 0, 1, 0, 1, 0, 0, 0, 60, 0, 4, 192, 0, 2, 7]);
                }
                socket.send_to(&answer, client).unwrap();
            }
        });
        address
    }

    #[test]
    fn names_are_looked_up_with_dns() {
        let address = name_server();
        let mut server = super::NameServerConfig::udp(address.ip());
        server.connections[0].port = address.port();
        let config = super::ResolverConfig::from_name_servers(vec![server]);
        let resolver = Resolver::with_config(config, Default::default()).unwrap();

        assert_eq!(resolver.lookup_ip("scan.test."), [ip("192.0.2.7")]);
        assert!(resolver.lookup_ip("other.test.").is_empty());
        assert!(resolver.lookup_ip("not a name..").is_empty());
    }

    #[cfg(unix)]
    #[test]
    fn resolv_conf_has_the_name_servers_of_the_system() {
        let text = b"# A comment\nnameserver 192.0.2.1\nnameserver fe80::1%en0\n\
            search home.test office.test\noptions ndots:2 timeout:3 nonsense\n";
        let (config, options) = super::parse_resolv_conf(text).unwrap();
        let servers: Vec<_> = config.name_servers().iter().map(|s| s.ip).collect();
        assert_eq!(servers, [ip("192.0.2.1"), ip("fe80::1")]);
        let search: Vec<_> = config.search().iter().map(|n| n.to_string()).collect();
        assert_eq!(search, ["home.test", "office.test"]);
        assert_eq!((options.ndots, options.timeout.as_secs()), (2, 3));

        assert!(super::parse_resolv_conf(b"search home.test\n").is_err());
    }

    #[test]
    fn a_resolver_without_name_servers_finds_nothing() {
        let resolver = Resolver::with_name_servers(&[]).unwrap();
        assert!(resolver.lookup_ip("scan.test.").is_empty());
    }

    #[test]
    fn empty_targets_do_not_initialize_a_resolver() {
        assert!(parse_addresses_with_resolver(&Opts::default(), || {
            panic!("empty targets must not initialize DNS")
        })
        .is_empty());
    }

    #[test]
    fn cidr_size_counts_addresses() {
        assert_eq!(cidr_size(&"10.0.0.0/24".parse().unwrap()), 1 << 8);
        assert_eq!(cidr_size(&"10.0.0.0/0".parse().unwrap()), 1 << 32);
        assert_eq!(cidr_size(&"2001:db8::/64".parse().unwrap()), 1u128 << 64);
        // A zero-length IPv6 prefix is wider than u128 can count.
        assert_eq!(cidr_size(&"::/0".parse().unwrap()), u128::MAX);
    }

    #[test]
    fn oversized_cidr_is_skipped_instead_of_aborting() {
        // Both of these used to abort the process while being expanded: the
        // IPv6 block asks for 2^64 entries and the IPv4 one for 68 GiB.
        for address in ["2001:db8::/64", "10.0.0.0/0"] {
            let opts = Opts {
                addresses: vec![address.to_owned()],
                ..Default::default()
            };

            assert!(
                parse_addresses(&opts).is_empty(),
                "{} should not be expanded",
                address
            );
        }
    }

    #[test]
    fn parse_correct_addresses() {
        let opts = Opts {
            addresses: vec!["127.0.0.1".to_owned(), "192.168.0.0/30".to_owned()],
            ..Default::default()
        };

        let ips = parse_addresses(&opts);

        assert_eq!(
            ips,
            [
                Ipv4Addr::new(127, 0, 0, 1),
                Ipv4Addr::new(192, 168, 0, 0),
                Ipv4Addr::new(192, 168, 0, 1),
                Ipv4Addr::new(192, 168, 0, 2),
                Ipv4Addr::new(192, 168, 0, 3)
            ]
        );
    }

    #[test]
    fn parse_addresses_with_address_exclusions() {
        let opts = Opts {
            addresses: vec!["192.168.0.0/30".to_owned()],
            exclude_addresses: Some(vec!["192.168.0.1".to_owned()]),
            ..Default::default()
        };
        let ips = parse_addresses(&opts);

        assert_eq!(
            ips,
            [
                Ipv4Addr::new(192, 168, 0, 0),
                Ipv4Addr::new(192, 168, 0, 2),
                Ipv4Addr::new(192, 168, 0, 3)
            ]
        );
    }

    #[test]
    fn parse_addresses_with_cidr_exclusions() {
        let opts = Opts {
            addresses: vec!["192.168.0.0/29".to_owned()],
            exclude_addresses: Some(vec!["192.168.0.0/30".to_owned()]),
            ..Default::default()
        };
        let ips = parse_addresses(&opts);

        assert_eq!(
            ips,
            [
                Ipv4Addr::new(192, 168, 0, 4),
                Ipv4Addr::new(192, 168, 0, 5),
                Ipv4Addr::new(192, 168, 0, 6),
                Ipv4Addr::new(192, 168, 0, 7),
            ]
        );
    }

    #[test]
    fn parse_addresses_with_non_canonical_cidr_exclusions() {
        // Host bits are set in both exclusions, as targets already allow.
        let opts = Opts {
            addresses: vec!["192.168.0.0/29".to_owned(), "2001:db8::/126".to_owned()],
            exclude_addresses: Some(vec![
                "192.168.0.6/30".to_owned(),
                "2001:db8::3/127".to_owned(),
            ]),
            ..Default::default()
        };

        let ips = parse_addresses_with_resolver(&opts, || {
            panic!("CIDR exclusions must not be looked up as host names")
        });

        assert_eq!(
            ips,
            [
                "192.168.0.0".parse::<IpAddr>().unwrap(),
                "192.168.0.1".parse::<IpAddr>().unwrap(),
                "192.168.0.2".parse::<IpAddr>().unwrap(),
                "192.168.0.3".parse::<IpAddr>().unwrap(),
                "2001:db8::".parse::<IpAddr>().unwrap(),
                "2001:db8::1".parse::<IpAddr>().unwrap(),
            ]
        );
    }

    #[test]
    fn spaces_around_exclusions_are_ignored() {
        // `-x "192.168.0.1, 192.168.0.4/31,"` is split at the commas only.
        let opts = Opts {
            addresses: vec!["192.168.0.0/29".to_owned()],
            exclude_addresses: Some(
                ["192.168.0.1", " 192.168.0.4/31", "\t192.168.0.7 ", " ", ""]
                    .map(str::to_owned)
                    .to_vec(),
            ),
            ..Default::default()
        };

        let targets = parse_targets_with_resolver(&opts, None, || {
            panic!("addresses with spaces must not be looked up as host names")
        });

        let expected = ["192.168.0.0", "192.168.0.2", "192.168.0.3", "192.168.0.6"];
        assert_eq!(targets.ips, expected.map(ip));
        assert!(targets.warnings.is_empty(), "{:?}", targets.warnings);
    }

    #[test]
    fn exclusions_that_cannot_be_resolved_are_a_warning() {
        let wrong = ["192.168.0.0/33", "192.168.0.1-2"];
        let mut exclusions = wrong.map(str::to_owned).to_vec();
        exclusions.push("192.168.0.3".to_owned());
        let opts = Opts {
            addresses: vec!["192.168.0.0/30".to_owned()],
            exclude_addresses: Some(exclusions),
            ..Default::default()
        };

        // Without name servers, nothing is sent.
        let targets =
            parse_targets_with_resolver(&opts, None, || Resolver::with_name_servers(&[]).unwrap());

        // The exclusion that can be read still counts.
        let expected = ["192.168.0.0", "192.168.0.1", "192.168.0.2"];
        assert_eq!(targets.ips, expected.map(ip));
        assert_eq!(targets.warnings.len(), 2, "{:?}", targets.warnings);
        for (warning, address) in targets.warnings.iter().zip(wrong) {
            assert!(warning.contains(address), "{}", warning);
            assert!(warning.contains("not excluded"), "{}", warning);
        }
    }

    #[test]
    fn parse_addresses_with_incorrect_address_exclusions() {
        let opts = Opts {
            addresses: vec!["192.168.0.0/30".to_owned()],
            exclude_addresses: Some(vec!["192.168.0.1".to_owned()]),
            ..Default::default()
        };
        let ips = parse_addresses(&opts);

        assert_eq!(
            ips,
            [
                Ipv4Addr::new(192, 168, 0, 0),
                Ipv4Addr::new(192, 168, 0, 2),
                Ipv4Addr::new(192, 168, 0, 3)
            ]
        );
    }

    #[test]
    fn parse_duplicate_cidrs() {
        let opts = Opts {
            addresses: vec!["79.98.104.0/21".to_owned(), "79.98.104.0/24".to_owned()],
            ..Default::default()
        };

        let ips = parse_addresses(&opts);

        assert_eq!(ips.len(), 2_048);
    }

    #[test]
    fn parse_overspecific_cidr() {
        // a canonical CIDR string has 0 in all host bits, but we want to treat any CIDR-like string as CIDR
        let opts = Opts {
            addresses: vec!["192.128.1.1/24".to_owned()],
            ..Default::default()
        };

        let ips = parse_addresses(&opts);

        assert_eq!(ips.len(), 256);
    }

    #[test]
    fn parse_non_canonical_cidr_mid_block() {
        // 192.168.1.13/29: .13 = 0000 1101, mask clears last 3 bits → .8 = 0000 1000
        // network is 192.168.1.8/29, spanning .8 through .15
        let opts = Opts {
            addresses: vec!["192.168.1.13/29".to_owned()],
            ..Default::default()
        };
        let ips = parse_addresses(&opts);
        assert_eq!(
            ips,
            [
                Ipv4Addr::new(192, 168, 1, 8),
                Ipv4Addr::new(192, 168, 1, 9),
                Ipv4Addr::new(192, 168, 1, 10),
                Ipv4Addr::new(192, 168, 1, 11),
                Ipv4Addr::new(192, 168, 1, 12),
                Ipv4Addr::new(192, 168, 1, 13),
                Ipv4Addr::new(192, 168, 1, 14),
                Ipv4Addr::new(192, 168, 1, 15),
            ]
        );
    }

    #[test]
    fn parse_non_canonical_cidr_last_in_block() {
        // 192.168.1.15/29: last address in the block, should still resolve to same .8–.15 network
        let opts = Opts {
            addresses: vec!["192.168.1.15/29".to_owned()],
            ..Default::default()
        };
        let ips = parse_addresses(&opts);
        assert_eq!(
            ips,
            [
                Ipv4Addr::new(192, 168, 1, 8),
                Ipv4Addr::new(192, 168, 1, 9),
                Ipv4Addr::new(192, 168, 1, 10),
                Ipv4Addr::new(192, 168, 1, 11),
                Ipv4Addr::new(192, 168, 1, 12),
                Ipv4Addr::new(192, 168, 1, 13),
                Ipv4Addr::new(192, 168, 1, 14),
                Ipv4Addr::new(192, 168, 1, 15),
            ]
        );
    }

    #[test]
    fn parse_non_canonical_cidr_crosses_third_octet() {
        // 192.168.1.5/23: host bits span into the third octet
        // .1.5 in 23-bit context → network is 192.168.0.0/23, spanning .0.0 through .1.255 (512 addresses)
        let opts = Opts {
            addresses: vec!["192.168.1.5/23".to_owned()],
            ..Default::default()
        };
        let ips = parse_addresses(&opts);
        assert_eq!(
            ips.first(),
            Some(&IpAddr::V4(Ipv4Addr::new(192, 168, 0, 0)))
        );
        assert_eq!(
            ips.last(),
            Some(&IpAddr::V4(Ipv4Addr::new(192, 168, 1, 255)))
        );
        assert_eq!(ips.len(), 512);
    }

    #[test]
    fn parse_non_canonical_cidr_slash30() {
        // 10.0.0.7/30: .7 = 0000 0111, mask clears last 2 bits → .4 = 0000 0100
        // network is 10.0.0.4/30, spanning .4 through .7
        let opts = Opts {
            addresses: vec!["10.0.0.7/30".to_owned()],
            ..Default::default()
        };
        let ips = parse_addresses(&opts);
        assert_eq!(
            ips,
            [
                Ipv4Addr::new(10, 0, 0, 4),
                Ipv4Addr::new(10, 0, 0, 5),
                Ipv4Addr::new(10, 0, 0, 6),
                Ipv4Addr::new(10, 0, 0, 7),
            ]
        );
    }
}
