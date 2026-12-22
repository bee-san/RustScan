//! Provides functions to parse input IP addresses, CIDRs or files.
use std::cell::LazyCell;
use std::collections::{BTreeSet, HashMap};
use std::fs::{self, File};
use std::io::{prelude::*, BufReader};
use std::net::{IpAddr, SocketAddr, ToSocketAddrs};
use std::path::Path;
use std::str::FromStr;

use cidr_utils::cidr::{IpCidr, IpInet};
use hickory_resolver::{
    config::{NameServerConfig, Protocol, ResolverConfig, ResolverOpts},
    Resolver,
};
use log::debug;

use crate::input::Opts;
use crate::warning;

/// The addresses to scan.
#[derive(Debug, Default, Clone, PartialEq, Eq)]
pub struct Targets {
    /// Without duplicates and excluded addresses.
    pub ips: Vec<IpAddr>,
    /// The host names the user gave, by the address they resolved to. If
    /// several names have the same address, this is the first of them.
    pub hostnames: HashMap<IpAddr, String>,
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
        self.ips.extend(ips);
    }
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
/// This function blocks: it reads files and resolves host names, and
/// hickory's synchronous [`Resolver`] runs a Tokio runtime of its own, which
/// Tokio refuses to drop inside an asynchronous context. Call it before you
/// start your runtime (as the `rustscan` binary does) or from
/// `tokio::task::spawn_blocking`, not directly from async code.
pub fn parse_addresses(input: &Opts) -> Vec<IpAddr> {
    parse_targets(input).ips
}

/// Like [`parse_addresses`], but keeps the host names. It blocks as well.
pub fn parse_targets(input: &Opts) -> Targets {
    parse_targets_with_resolver(input, || get_resolver(&input.resolver))
}

fn parse_targets_with_resolver(
    input: &Opts,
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
            warning!(
                format!(
                    "Host {address:?} spans {} addresses, more than the \
                     {MAX_CIDR_ADDRESSES} RustScan expands; split the block up.",
                    cidr_size(&net_addr)
                ),
                input.greppable,
                input.accessible
            );

            continue;
        }

        let file_path = Path::new(address);

        if !file_path.is_file() {
            warning!(
                format!("Host {file_path:?} could not be resolved."),
                input.greppable,
                input.accessible
            );

            continue;
        }

        if read_targets_from_file(file_path, &resolver, &mut targets).is_err() {
            warning!(
                format!("Host {file_path:?} could not be resolved."),
                input.greppable,
                input.accessible
            );
        }
    }

    let excluded_cidrs = parse_excluded_networks_with_resolver(&input.exclude_addresses, &resolver);

    // Remove duplicated/excluded IPs.
    let mut seen = BTreeSet::new();
    targets
        .ips
        .retain(|ip| seen.insert(*ip) && !excluded_cidrs.iter().any(|cidr| cidr.contains(ip)));

    targets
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
/// # use rustscan::address::parse_address;
/// # use hickory_resolver::Resolver;
/// let ips = parse_address("127.0.0.1", &Resolver::default().unwrap());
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
    } else if let Ok(addrs) = backup_resolver().lookup_ip(source) {
        ips.extend(addrs.iter());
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
/// # use rustscan::address::parse_excluded_networks;
/// # use hickory_resolver::Resolver;
/// let resolver = Resolver::default().unwrap();
/// let excluded = parse_excluded_networks(&Some(vec!["192.168.0.0/24".to_owned()]), &resolver);
/// ```
pub fn parse_excluded_networks(
    exclude_addresses: &Option<Vec<String>>,
    resolver: &Resolver,
) -> Vec<IpCidr> {
    parse_excluded_networks_with_resolver(exclude_addresses, &|| resolver)
}

fn parse_excluded_networks_with_resolver<'a>(
    exclude_addresses: &Option<Vec<String>>,
    resolver: &impl Fn() -> &'a Resolver,
) -> Vec<IpCidr> {
    exclude_addresses
        .iter()
        .flatten()
        .flat_map(|addr| parse_single_excluded_address(addr, resolver))
        .collect()
}

/// Parses a single address into an IpCidr, handling CIDR notation, IP addresses, and hostnames.
fn parse_single_excluded_address<'a>(
    addr: &str,
    resolver: &impl Fn() -> &'a Resolver,
) -> Vec<IpCidr> {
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
            let mut config = ResolverConfig::new();
            let resolver_ips = match read_resolver_from_file(r) {
                Ok(ips) => ips,
                Err(_) => r
                    .split(',')
                    .filter_map(|r| IpAddr::from_str(r).ok())
                    .collect::<Vec<_>>(),
            };
            for ip in resolver_ips {
                config.add_name_server(NameServerConfig::new(
                    SocketAddr::new(ip, 53),
                    Protocol::Udp,
                ));
            }
            Resolver::new(config, resolver_opts()).unwrap()
        }
        None => match system_resolver() {
            Ok(resolver) => resolver,
            Err(_) => Resolver::new(ResolverConfig::cloudflare_tls(), resolver_opts()).unwrap(),
        },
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

/// Derives a resolver from the system configuration, e.g. `/etc/resolv.conf`
/// on *nix or the registry on Windows.
///
/// Returns an error without touching the system configuration when doing so
/// would panic inside hickory-resolver (see [`windows_system_root_missing`]).
fn system_resolver() -> std::io::Result<Resolver> {
    if windows_system_root_missing() {
        debug!("SystemRoot is not set; skipping system resolver configuration");
        return Err(std::io::Error::new(
            std::io::ErrorKind::NotFound,
            "SystemRoot environment variable is not set",
        ));
    }

    Resolver::from_system_conf()
}

/// Resolver options that are safe to use in the current environment.
///
/// hickory-resolver eagerly loads the hosts file when `use_hosts_file` is set
/// (the default), which hits the same missing-`SystemRoot` panic described in
/// [`windows_system_root_missing`]; disable it in that case.
fn resolver_opts() -> ResolverOpts {
    let mut opts = ResolverOpts::default();
    if windows_system_root_missing() {
        opts.use_hosts_file = false;
    }
    opts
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
    use super::{cidr_size, parse_addresses, parse_targets_with_resolver, Opts, Targets};
    use hickory_resolver::Resolver;
    use std::net::{IpAddr, Ipv4Addr};

    fn parse_addresses_with_resolver(
        input: &Opts,
        create_resolver: impl FnOnce() -> Resolver,
    ) -> Vec<IpAddr> {
        parse_targets_with_resolver(input, create_resolver).ips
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
