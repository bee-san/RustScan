#![deny(clippy::all)]
#![warn(clippy::pedantic)]
#![allow(clippy::doc_markdown, clippy::if_not_else, clippy::non_ascii_literal)]

use rustscan::benchmark::{Benchmark, NamedTimer};
use rustscan::cdn::{CdnTable, Limited};
use rustscan::discovery::Discovery;
use rustscan::input::{self, Config, Opts, ScanOrder, ScanType, ScriptsOutput, ScriptsRequired};
use rustscan::output::printable;
use rustscan::port_strategy::PortStrategy;
use rustscan::scanner::{
    check_syn_scan, ports_for, HostScan, PortStatus, Proxy, ScanEvent, Scanner,
};
use rustscan::scripts::{
    init_scripts, list_nse_scripts, list_scripts, Host, NucleiTemplates, RunnerOptions,
    ScriptRunner, SelectedScripts,
};
use rustscan::shard::{Shard, ShardSplit, SplitBy};
use rustscan::tui::{banner_gradient, print_colored_or_plain, println_safe};
use rustscan::{detail, funny_opening, warning};

use std::collections::{HashMap, HashSet};
use std::net::{IpAddr, SocketAddr};
use std::num::NonZeroUsize;
use std::string::ToString;
use std::sync::Arc;
use std::time::Duration;

use rustscan::address::{parse_targets_with_stdin, Targets, STDIN_TARGET};

extern crate dirs;

#[cfg(feature = "tui")]
mod interactive;
mod report;
mod stdin;

use report::Outputs;

// Average value for Ubuntu
#[cfg(unix)]
const DEFAULT_FILE_DESCRIPTORS_LIMIT: usize = 8000;
// Safest batch size based on experimentation
#[cfg(unix)]
const AVERAGE_BATCH_SIZE: usize = 3000;

// Where the two banner gradients start on the colour wheel, in degrees.
const GREEN_HUE: f32 = 120.0;
const YELLOW_HUE: f32 = 60.0;

#[macro_use]
extern crate log;

#[cfg(not(tarpaulin_include))]
#[allow(clippy::too_many_lines)]
/// Faster Nmap scanning with Rust
/// If you're looking for the actual scanning, check out the module Scanner
fn main() {
    #[cfg(not(unix))]
    let _ = ansi_term::enable_ansi_support();

    env_logger::init();
    let mut benchmarks = Benchmark::init();
    let mut rustscan_bench = NamedTimer::start("RustScan");

    let mut opts: Opts = Opts::read();
    let config = if opts.prints_only_ports() {
        Config::try_read(opts.config_path.clone()).unwrap_or_else(|e| exit_with_error(e.trim_end()))
    } else {
        Config::read(opts.config_path.clone())
    };
    opts.merge(&config);

    let valid = opts
        .validate_platform()
        .and(opts.validate_proxy())
        .and(opts.validate_nse())
        .and(opts.validate_nuclei())
        .and(opts.validate_tui())
        .and(opts.validate_stdin())
        .and(opts.validate_host_port())
        .and(opts.validate_outputs())
        .and(opts.validate_discovery())
        .and(opts.validate_list_hosts())
        .and(opts.validate_cdn())
        .and(opts.validate_list_cdn())
        .and(opts.validate_host_limit())
        .and(opts.validate_shard());
    if let Err(message) = valid {
        eprintln!("error: {message}");
        std::process::exit(2);
    }
    // `--list-hosts` and `--list-cdn` print for other programs, on stdout and
    // nothing else.
    if opts.list_hosts || opts.list_cdn {
        opts.greppable = true;
    }

    debug!("Main() `opts` arguments are {opts:?}");

    if opts.nse_list || opts.scripts == ScriptsRequired::List {
        let list = if opts.nse_list {
            list_nse_scripts(&opts)
        } else {
            list_scripts(&opts)
        };
        match list {
            Ok(list) => println_safe(format_args!("{list}")),
            Err(e) => exit_with_error(&e.to_string()),
        }
        return;
    }

    #[cfg(feature = "tui")]
    if opts.tui && !opts.accessible {
        if let Err(message) = interactive::run(opts) {
            exit_with_error(&message);
        }
        return;
    }
    if opts.tui {
        warning!(
            "--tui does not work with screen readers, so --accessible turns it off.",
            opts.greppable,
            opts.accessible
        );
    }

    let outputs = Outputs::new(&opts).unwrap_or_else(|e| exit_with_error(&format!("{e:#}")));
    let json = opts.scripts_output == ScriptsOutput::Json && !opts.greppable;
    let wants_scripts = opts.runs_scripts();
    // From here on, this silences everything else on stdout, which is what
    // JSON and `--host-port` need too.
    let only_ports = opts.prints_only_ports();
    opts.greppable |= json || only_ports;

    let nuclei = opts.nuclei.as_deref().map(|path| {
        NucleiTemplates::load(path).unwrap_or_else(|e| exit_with_error(&format!("{e:#}")))
    });

    // `--list-cdn` only looks addresses up: it runs no scripts, so it has no
    // reason to ask for Nmap.
    let mut selected = if wants_scripts && !opts.list_cdn {
        match init_scripts(&opts) {
            Ok(selected) => selected,
            Err(e) if json => exit_with_error(&format!("Initiating scripts failed!\n{e}")),
            Err(e) => {
                warning!(
                    format!("Initiating scripts failed!\n{e}"),
                    opts.greppable,
                    opts.accessible
                );
                std::process::exit(1);
            }
        }
    } else {
        SelectedScripts::default()
    };
    selected
        .warnings
        .extend(nuclei.as_ref().map(NucleiTemplates::summary));
    // Without any, this is the same as `--scripts none`.
    let run_scripts = !selected.scripts.is_empty() || nuclei.is_some();

    if !opts.greppable && !opts.accessible && !opts.no_banner {
        print_opening(&opts);
    }

    for message in &selected.warnings {
        if json {
            eprintln!("warning: {message}");
        } else {
            warning!(message, opts.greppable, opts.accessible);
        }
    }

    let lines = read_stdin_targets(&mut opts).unwrap_or_else(|e| exit_with_error(&e));
    let targets = parse_targets_with_stdin(&opts, lines.as_deref());
    // `--greppable` hides these, but a list from another program is not
    // something that the user has seen.
    let to_stderr =
        only_ports || opts.list_hosts || opts.list_cdn || (opts.greppable && lines.is_some());
    for message in &targets.warnings {
        if to_stderr {
            eprintln!("warning: {message}");
        } else {
            warning!(message, opts.greppable, opts.accessible);
        }
    }
    let ips = &targets.ips;

    if ips.is_empty() {
        if json || to_stderr {
            exit_with_error("No IPs could be resolved, aborting scan.");
        }
        warning!(
            "No IPs could be resolved, aborting scan.",
            opts.greppable,
            opts.accessible
        );
        std::process::exit(1);
    }

    // `--list-cdn`: which CDN or WAF each address belongs to, and no scan.
    if opts.list_cdn {
        list_cdns(&opts, &targets);
        return;
    }

    // The ports of the whole scan, in scan order.
    let full_strategy = PortStrategy::pick(&opts.range, opts.ports.clone(), opts.scan_order);

    // `--shard`: this machine's share of the addresses and the ports, dealt
    // out after the exclusions. See docs/sharding.md.
    let split = opts.shard.map(|shard| {
        let ports = ports_for(
            &full_strategy,
            opts.exclude_ports.as_deref().unwrap_or_default(),
        );
        (shard, shard.split(ips, &ports))
    });
    let shard_ips: Vec<IpAddr> = match &split {
        Some((_, split)) => split.ips.clone(),
        None => ips.clone(),
    };
    let full_strategy = match &split {
        Some((_, split)) => PortStrategy::Manual(split.ports.clone()),
        None => full_strategy,
    };
    let ips = &shard_ips;
    if let Some((shard, split)) = &split {
        print_shard_summary(&opts, *shard, split);
    }

    // Host discovery: which hosts are up, before any port is scanned.
    let discovery = if opts.discovers_hosts() {
        let found = discover_hosts(&opts, ips).unwrap_or_else(|e| exit_with_error(&e));
        if opts.list_hosts {
            print_live_hosts(&targets, &found.live);
            return;
        }
        Some(found)
    } else {
        None
    };
    // Without host discovery every address is scanned; with it, only the
    // hosts that answered.
    let scan_ips: Vec<IpAddr> = match &discovery {
        Some(found) => found.live.clone(),
        None => ips.clone(),
    };

    // `--cdn-http-only`: which addresses are behind a CDN or WAF, and the
    // ports of 80 and 443 that the scan would use anyway.
    let cdn = if opts.cdn_http_only {
        let narrow: Vec<u16> = ports_for(
            &full_strategy,
            opts.exclude_ports.as_deref().unwrap_or_default(),
        )
        .into_iter()
        .filter(|port| matches!(port, 80 | 443))
        .collect();
        let table = cdn_table(&opts).unwrap_or_else(|e| exit_with_error(&e));
        Some(table.limited_hosts(&scan_ips, &narrow))
    } else {
        None
    };
    let behind_cdn: HashSet<IpAddr> = cdn
        .as_ref()
        .map_or_default(|limited| limited.hosts.iter().map(|host| host.ip).collect());
    let normal_ips: Vec<IpAddr> = scan_ips
        .iter()
        .copied()
        .filter(|ip| !behind_cdn.contains(ip))
        .collect();
    let cdn_ips: Vec<IpAddr> = scan_ips
        .iter()
        .copied()
        .filter(|ip| behind_cdn.contains(ip))
        .collect();

    // Hosts whose scripts can run at the same time. A single host has no scan
    // left to run next to its scripts.
    let parallel_hosts = usize::from(opts.scripts_parallel).clamp(1, scan_ips.len().max(1));
    let scripts_during_scan = if run_scripts && scan_ips.len() > 1 {
        parallel_hosts
    } else {
        0
    };
    // To stderr, so that it also shows in greppable mode.
    let warn = |message| eprintln!("warning: {message}");
    let syn_scan = can_syn_scan(&opts, &scan_ips, warn);
    // The open file limit does not matter to a SYN scan, which sends every
    // probe over the same socket.
    let batch_size = if syn_scan {
        opts.batch_size
    } else {
        effective_batch_size(&opts, scripts_during_scan)
    };
    debug!("Effective batch size: {batch_size}");
    let proxy = match &opts.proxy {
        Some(url) => {
            let wait = Duration::from_millis(opts.timeout.into());
            Some(
                scan_runtime()
                    .and_then(|runtime| runtime.block_on(url.find(wait)))
                    .unwrap_or_else(|e| {
                        exit_with_error(&format!("could not use the proxy at {url}: {e}"))
                    }),
            )
        }
        None => None,
    };
    // The scanner of the hosts that are not behind a CDN, which get every
    // port. It is built even when there are no such hosts, for the scan
    // description in the output formats.
    let scanner = build_scanner(
        &opts,
        &normal_ips,
        full_strategy,
        batch_size,
        syn_scan,
        proxy.clone(),
        opts.stop_after,
        scripts_during_scan,
    );

    let runner = (json || run_scripts).then(|| {
        ScriptRunner::start(
            selected.scripts,
            RunnerOptions {
                parallel: parallel_hosts,
                timeout: (opts.scripts_timeout > 0)
                    .then(|| Duration::from_secs(opts.scripts_timeout)),
                output: opts.scripts_output,
                accessible: opts.accessible,
                nuclei: nuclei.map(Arc::new),
            },
        )
    });
    let mut on_host_done = |host: HostScan| {
        // Scripts never run against closed ports, but JSON lists them.
        let is_wanted = json || !host.open_ports.is_empty();
        if let Some(runner) = runner.as_ref().filter(|_| is_wanted) {
            runner.submit(Host {
                ip: host.ip,
                hostname: targets.hostnames.get(&host.ip).cloned(),
                open_ports: host.open_ports,
                closed_ports: opts.closed.then_some(host.closed_ports),
                stopped: host.stopped,
            });
        }
    };

    let mut host_port = opts.host_port.then(|| HostPortLines::new(&targets));
    let mut report = outputs.map(|outputs| {
        outputs.start(
            &scanner,
            ips.len(),
            &targets,
            discovery.as_ref(),
            cdn.as_ref(),
        )
    });
    // Ports that a host discovery probe found open are results too, when they
    // are among the ports that this scan scans.
    let scan_ports = scanner.ports();
    if let Some(found) = &discovery {
        for socket in &found.open_ports {
            if !scan_ports.contains(&socket.port()) {
                continue;
            }
            let status = PortStatus::Open(*socket);
            if let Some(lines) = &mut host_port {
                lines.print(status);
            }
            if let Some(report) = &mut report {
                report.add(status);
            }
        }
    }
    // Hosts that were stopped at the open-port limit, for the message at the
    // end. The events are also how they are counted.
    let wants_events =
        host_port.is_some() || report.is_some() || opts.max_open_ports_per_host.is_some();
    let mut stopped_hosts: Vec<IpAddr> = Vec::new();
    let mut on_event = |event| match event {
        ScanEvent::Scanned {
            status: Some(status),
            ..
        } => {
            if let Some(lines) = &mut host_port {
                lines.print(status);
            }
            if let Some(report) = &mut report {
                report.add(status);
            }
        }
        ScanEvent::HostStopped { ip, open_ports } => {
            stopped_hosts.push(ip);
            if let Some(report) = &mut report {
                report.host_stopped(ip, open_ports);
            }
        }
        _ => {}
    };

    let mut portscan_bench = NamedTimer::start("Portscan");
    let scan_result = run_scan(
        &scanner,
        runner.is_some().then_some(&mut on_host_done),
        wants_events.then_some(&mut on_event),
    );
    let mut scan_result = match scan_result {
        Ok(scan_result) => scan_result,
        Err(e) => {
            eprintln!("error: could not start the scan: {e}");
            std::process::exit(1);
        }
    };
    // The hosts behind a CDN or WAF come after the others, on ports 80 and
    // 443 only. `--stop-after` then has that many open ports left to find.
    if let Some(limited) = &cdn {
        let found = scan_result
            .iter()
            .filter(|status| matches!(status, PortStatus::Open(_)))
            .count();
        let remaining = opts
            .stop_after
            .map(|count| count.get().saturating_sub(found));
        if remaining != Some(0) && !limited.ports.is_empty() && !cdn_ips.is_empty() {
            let strategy =
                PortStrategy::pick(&None, Some(limited.ports.clone()), ScanOrder::Serial);
            let scanner = build_scanner(
                &opts,
                &cdn_ips,
                strategy,
                batch_size,
                syn_scan,
                proxy,
                remaining.and_then(NonZeroUsize::new),
                scripts_during_scan,
            );
            match run_scan(
                &scanner,
                runner.is_some().then_some(&mut on_host_done),
                wants_events.then_some(&mut on_event),
            ) {
                Ok(more) => scan_result.extend(more),
                Err(e) => {
                    eprintln!("error: could not start the scan: {e}");
                    std::process::exit(1);
                }
            }
        }
    }
    portscan_bench.end();
    benchmarks.push(portscan_bench);

    let mut ports_per_ip: HashMap<IpAddr, Vec<u16>> = HashMap::new();
    let mut closed_ports_per_ip: HashMap<IpAddr, Vec<u16>> = HashMap::new();

    for status in scan_result {
        let (map, socket) = match status {
            PortStatus::Open(socket) => (&mut ports_per_ip, socket),
            PortStatus::Closed(socket) => (&mut closed_ports_per_ip, socket),
        };
        map.entry(socket.ip()).or_default().push(socket.port());
    }
    // A port that host discovery found open belongs in the list too, also
    // when the scan of the host ended before it got there.
    if let Some(found) = &discovery {
        for socket in &found.open_ports {
            if !scan_ports.contains(&socket.port()) {
                continue;
            }
            let ports = ports_per_ip.entry(socket.ip()).or_default();
            if !ports.contains(&socket.port()) {
                ports.push(socket.port());
            }
        }
    }

    // When every address was cut down to two ports, the hint about high batch
    // sizes has nothing to say.
    let all_behind_cdn = !scan_ips.is_empty() && scan_ips.iter().all(|ip| behind_cdn.contains(ip));
    if !scan_ips.is_empty() && !all_behind_cdn {
        if let Some(x) =
            no_open_ports_warning(&scan_ips, &ports_per_ip, &closed_ports_per_ip, batch_size)
        {
            warn_about_scan(&opts, &x);
        }
    }

    // Before the wait for the scripts, which can take long.
    let is_saved = report.is_none_or(|report| report.finish(&opts));

    // The scripts started during the scan; this is the time left for them.
    let mut script_bench = NamedTimer::start("Scripts");
    if let Some(runner) = runner {
        runner.finish();
    } else if !only_ports {
        print_ports(&ports_per_ip);
    }

    if opts.closed && !json && !only_ports {
        println_safe(format_args!("closed ports:"));
        print_ports(&closed_ports_per_ip);
    }

    if let Some(found) = &discovery {
        print_discovery_summary(&opts, ips.len(), found);
    }
    if let Some(limited) = &cdn {
        print_cdn_summary(&opts, scan_ips.len(), limited);
    }
    print_stopped_summary(&opts, scan_ips.len(), &stopped_hosts);

    // To use the runtime benchmark, run the process as: RUST_LOG=info ./rustscan
    script_bench.end();
    benchmarks.push(script_bench);
    rustscan_bench.end();
    benchmarks.push(rustscan_bench);
    debug!("Benchmarks raw {benchmarks:?}");
    info!("{}", benchmarks.summary());

    if !is_saved {
        std::process::exit(1);
    }
}

/// Prints an error that must not be lost in greppable or JSON output.
fn exit_with_error(message: &str) -> ! {
    eprintln!("error: {message}");
    std::process::exit(1);
}

/// Prints a warning about the scan. `--greppable` and the JSON output of
/// scripts hide it. If stdout is only for the ports, it goes to stderr.
fn warn_about_scan(opts: &Opts, message: &str) {
    if opts.prints_only_ports() {
        eprintln!("warning: {}", message.trim_end());
    } else {
        warning!(message, opts.greppable, opts.accessible);
    }
}

/// Runs host discovery for `ips`: which hosts are up, and the open ports the
/// probes found. The error is for the user: none of these mean a host is down.
fn discover_hosts(opts: &Opts, ips: &[IpAddr]) -> Result<Discovery, String> {
    let timeout = Duration::from_millis(opts.timeout.into());
    let found = scan_runtime()
        .map_err(|e| format!("could not start host discovery: {e}"))?
        .block_on(rustscan::discovery::discover(
            ips,
            &opts.discovery_ports(),
            timeout,
            discovery_batch_size(opts),
        ))
        .map_err(|e| e.to_string())?;
    debug!(
        "Host discovery found {} of {} hosts up (ICMP: {}): {:?}",
        found.live.len(),
        ips.len(),
        found.icmp,
        found
    );
    Ok(found)
}

/// How many hosts host discovery probes at the same time: at most a batch of
/// file descriptors, as the scan is.
fn discovery_batch_size(opts: &Opts) -> usize {
    #[cfg(unix)]
    {
        use rlimit::Resource;
        use std::convert::TryInto;

        let limit: usize = Resource::NOFILE.get().map_or(usize::MAX, |(soft, _)| {
            soft.try_into().unwrap_or(usize::MAX)
        });
        // The same room that `effective_batch_size` leaves.
        opts.batch_size.min(limit.saturating_sub(64)).max(1)
    }
    #[cfg(not(unix))]
    {
        opts.batch_size.max(1)
    }
}

/// Prints the hosts that answered host discovery, for `--list-hosts`: the
/// name that the user gave, or the address, one per line.
fn print_live_hosts(targets: &Targets, live: &[IpAddr]) {
    let mut printed = HashSet::new();
    for ip in live {
        for label in targets.labels(*ip).iter() {
            let text = match label.parse::<IpAddr>() {
                Ok(address) => address.to_string(),
                Err(_) => printable(label),
            };
            if printed.insert(text.clone()) {
                println_safe(format_args!("{text}"));
            }
        }
    }
}

/// Says how many hosts host discovery skipped, and which ones, so that nobody
/// thinks they were scanned. `--greppable` and the formats for other programs
/// leave no room for a message on stdout: there it goes to stderr.
fn print_discovery_summary(opts: &Opts, total: usize, discovery: &Discovery) {
    let Some(message) = skipped_hosts_message(total, discovery) else {
        let message = if total == 1 {
            "Host discovery: the host answered.".to_owned()
        } else {
            format!("Host discovery: all {total} hosts answered.")
        };
        detail!(message, opts.greppable, opts.accessible);
        return;
    };
    if opts.greppable {
        eprintln!("warning: {message}");
    } else {
        warning!(message, false, opts.accessible);
    }
}

/// The message about the hosts that host discovery skipped, or `None` when
/// every host answered.
fn skipped_hosts_message(total: usize, discovery: &Discovery) -> Option<String> {
    if discovery.skipped.is_empty() {
        return None;
    }
    let skipped: Vec<String> = discovery.skipped.iter().map(ToString::to_string).collect();
    // A /16 has 65,000 addresses: name the first few, and count the rest. The
    // output formats have a record for each of them.
    let named = if skipped.len() > SKIPPED_HOSTS_NAMED {
        format!(
            "{} and {} more",
            skipped[..SKIPPED_HOSTS_NAMED].join(", "),
            skipped.len() - SKIPPED_HOSTS_NAMED
        )
    } else {
        skipped.join(", ")
    };
    let (hosts, they) = if total == 1 {
        ("host", "it was")
    } else {
        ("hosts", "they were")
    };
    Some(format!(
        "{} of {total} {hosts} did not answer the host discovery probes, so {they} not \
         scanned: {named}",
        skipped.len()
    ))
}

/// How many of the skipped hosts the message at the end names.
const SKIPPED_HOSTS_NAMED: usize = 10;

/// Says which hosts were stopped after they reached the open-port limit of
/// `--max-open-ports-per-host`, and what they probably are. `--greppable`,
/// `--host-port` and the formats for other programs leave no room for a
/// message on stdout: there it goes to stderr. `total` is how many hosts were
/// scanned.
fn print_stopped_summary(opts: &Opts, total: usize, stopped: &[IpAddr]) {
    let Some(limit) = opts.max_open_ports_per_host else {
        return;
    };
    let Some(message) = stopped_message(total, stopped, limit) else {
        let message = format!("Open-port limit: no host reached {limit} open ports.");
        detail!(message, opts.greppable, opts.accessible);
        return;
    };
    if opts.greppable {
        eprintln!("warning: {message}");
    } else {
        warning!(message, false, opts.accessible);
    }
}

/// The message about the hosts that were stopped at the open-port limit, or
/// `None` when no host reached it.
fn stopped_message(total: usize, stopped: &[IpAddr], limit: NonZeroUsize) -> Option<String> {
    if stopped.is_empty() {
        return None;
    }
    let named: Vec<String> = stopped.iter().map(ToString::to_string).collect();
    let listed = if named.len() > SKIPPED_HOSTS_NAMED {
        format!(
            "{} and {} more",
            named[..SKIPPED_HOSTS_NAMED].join(", "),
            named.len() - SKIPPED_HOSTS_NAMED
        )
    } else {
        named.join(", ")
    };
    let hosts = if total == 1 { "host" } else { "hosts" };
    let was = if stopped.len() == 1 { "was" } else { "were" };
    Some(format!(
        "{} of {total} {hosts} {was} stopped after {limit} open ports, probably a firewall \
         that answers on all ports: {listed}",
        stopped.len()
    ))
}

/// Says which shard of a split scan this run is: how many of the addresses it
/// scans, or how many of the ports. `--greppable`, `--host-port` and the
/// formats for other programs leave no room for the message on stdout, so
/// there it is not printed.
fn print_shard_summary(opts: &Opts, shard: Shard, split: &ShardSplit) {
    detail!(shard_message(shard, split), opts.greppable, opts.accessible);
}

/// The message about the shard: what this run scans out of the whole scan.
fn shard_message(shard: Shard, split: &ShardSplit) -> String {
    let (index, total) = (shard.index(), shard.total());
    let ports = plural(split.all_ports, "port", "ports");
    match split.by {
        SplitBy::Addresses => format!(
            "Shard {index} of {total}: {} of {} addresses, {ports} each.",
            split.ips.len(),
            split.all_ips
        ),
        SplitBy::Ports => format!(
            "Shard {index} of {total}: {}, on {} of {} ports.",
            addresses(split.all_ips),
            split.ports.len(),
            split.all_ports
        ),
    }
}

/// `1` as "the address", `2` as "the 2 addresses".
fn addresses(count: usize) -> String {
    match count {
        1 => "the address".to_owned(),
        count => format!("the {count} addresses"),
    }
}

/// `1` as "1 port", `2` as "2 ports".
fn plural(count: usize, one: &str, many: &str) -> String {
    format!("{count} {}", if count == 1 { one } else { many })
}

/// Reads the list of targets from stdin if the user asked for it with `-a -`,
/// or named no targets and piped something into RustScan. Adds the target `-`
/// in the second case.
///
/// # Errors
///
/// Returns an error if there is nothing to read.
fn read_stdin_targets(opts: &mut Opts) -> Result<Option<String>, String> {
    if opts.has_stdin_target() {
        stdin::read().map(Some)
    } else if opts.addresses.is_empty() && stdin::is_piped() {
        opts.addresses.push(STDIN_TARGET.to_owned());
        stdin::read_if_used().map(Some)
    } else {
        Ok(None)
    }
}

/// Lists the ports of each host, separated by commas without spaces as Nmap
/// wants them.
fn print_ports(ports_per_ip: &HashMap<IpAddr, Vec<u16>>) {
    for (ip, ports) in ports_per_ip {
        let ports: Vec<String> = ports.iter().map(ToString::to_string).collect();
        println_safe(format_args!("{ip} -> [{}]", ports.join(",")));
    }
}

/// Builds the hint printed when the scan found no open ports.
///
/// A host without open ports is normal when another host answered (a subnet
/// sweep for one port): replies got through at this batch size and timeout,
/// so batch size and timeout are unlikely to be the cause. The hint is printed
/// once, and only when no host answered with an open or, under `--closed`, a
/// closed port.
fn no_open_ports_warning(
    ips: &[IpAddr],
    ports_per_ip: &HashMap<IpAddr, Vec<u16>>,
    closed_ports_per_ip: &HashMap<IpAddr, Vec<u16>>,
    batch_size: usize,
) -> Option<String> {
    if !ports_per_ip.is_empty() || !closed_ports_per_ip.is_empty() {
        return None;
    }

    let target = match ips {
        [ip] => format!("for {ip:?}"),
        _ => format!("on any of the {} addresses", ips.len()),
    };
    Some(format!("Looks like I didn't find any open ports {}. This is usually caused by a high batch size.
        \n*I used {} batch size, consider lowering it with {} or a comfortable number for your system.
        \n Alternatively, increase the timeout if your ping is high. Rustscan -t 2000 for 2000 milliseconds (2s) timeout.\n",
        target,
        batch_size,
        "'rustscan -b <batch_size> -a <ip address>'"))
}

/// Builds the scanner for one part of the scan: `ips`, scanned on the ports of
/// `strategy`. The batch size and whether to use SYN probes are the same for
/// every part; `proxy` is the proxy when the user gave one, and `stop_after`
/// the number of open ports this part may still find.
#[allow(clippy::too_many_arguments)]
fn build_scanner(
    opts: &Opts,
    ips: &[IpAddr],
    strategy: PortStrategy,
    batch_size: usize,
    syn_scan: bool,
    proxy: Option<Proxy>,
    stop_after: Option<NonZeroUsize>,
    scripts_during_scan: usize,
) -> Scanner {
    let mut scanner = Scanner::new(
        ips,
        batch_size,
        Duration::from_millis(opts.timeout.into()),
        opts.tries,
        opts.greppable,
        strategy,
        opts.accessible,
        opts.exclude_ports.clone().unwrap_or_default(),
        opts.udp,
    )
    .with_host_group(host_group(opts, batch_size, scripts_during_scan))
    .with_open_port_output();
    if let Some(count) = opts.max_open_ports_per_host {
        scanner = scanner.with_max_open_ports_per_host(count);
    }
    if opts.closed {
        scanner = scanner.with_closed_ports();
    }
    if opts.interval > 0 {
        scanner = scanner.with_interval(Duration::from_millis(opts.interval));
    }
    if let Some(count) = stop_after {
        scanner = scanner.with_stop_after(count);
    }
    if let Some(proxy) = proxy {
        scanner = scanner.with_proxy(proxy);
    }
    if syn_scan {
        scanner = scanner.with_syn_scan();
    }
    if opts.adaptive {
        scanner = scanner.with_adaptive_timing();
    }
    debug!("Scanner finished building: {scanner:?}");
    scanner
}

/// The ranges of the CDNs and WAFs: the ones shipped with RustScan, and the
/// file of `--cdn-ranges` when the user gave one.
fn cdn_table(opts: &Opts) -> Result<CdnTable, String> {
    match &opts.cdn_ranges {
        Some(path) => CdnTable::from_file(path),
        None => Ok(CdnTable::builtin().clone()),
    }
}

/// Prints each address and the CDN or WAF it belongs to, for `--list-cdn`.
/// A target that the user gave by name is printed with that name.
fn list_cdns(opts: &Opts, targets: &Targets) {
    let table = cdn_table(opts).unwrap_or_else(|e| exit_with_error(&e));
    let mut printed = HashSet::new();
    for ip in &targets.ips {
        let cdn = printable(table.lookup(*ip).unwrap_or("none"));
        for label in targets.labels(*ip).iter() {
            let text = match label.parse::<IpAddr>() {
                Ok(address) => address.to_string(),
                Err(_) => printable(label),
            };
            let line = format!("{text} {cdn}");
            if printed.insert(line.clone()) {
                println_safe(format_args!("{line}"));
            }
        }
    }
}

/// Says which hosts were cut down to ports 80 and 443 because they are behind
/// a CDN or WAF, and why. `--greppable` and the formats for other programs
/// leave no room for a message on stdout: there it goes to stderr.
fn print_cdn_summary(opts: &Opts, total: usize, limited: &Limited) {
    let Some(message) = cdn_limited_message(total, limited) else {
        let message = if total == 1 {
            "CDN addresses: the host is not behind a known CDN.".to_owned()
        } else {
            format!("CDN addresses: none of the {total} hosts are behind a known CDN.")
        };
        detail!(message, opts.greppable, opts.accessible);
        return;
    };
    if opts.greppable {
        eprintln!("warning: {message}");
    } else {
        warning!(message, false, opts.accessible);
    }
}

/// The message about the hosts that were cut down to ports 80 and 443, or
/// `None` when no host is behind a CDN or WAF.
fn cdn_limited_message(total: usize, limited: &Limited) -> Option<String> {
    if limited.hosts.is_empty() {
        return None;
    }
    let named: Vec<String> = limited
        .hosts
        .iter()
        .map(|host| format!("{} ({})", host.ip, printable(&host.cdn)))
        .collect();
    // A /16 can have thousands of them: name the first few, and count the
    // rest. The output formats have a record for each of them.
    let listed = if named.len() > SKIPPED_HOSTS_NAMED {
        format!(
            "{} and {} more",
            named[..SKIPPED_HOSTS_NAMED].join(", "),
            named.len() - SKIPPED_HOSTS_NAMED
        )
    } else {
        named.join(", ")
    };
    let count = limited.hosts.len();
    let (hosts, it, is, them, were) = if total == 1 {
        ("host", "it", "is", "it", "was")
    } else {
        ("hosts", "they", "are", "them", "were")
    };
    if limited.ports.is_empty() {
        return Some(format!(
            "{count} of {total} {hosts} {is} behind a CDN or WAF, and none of the ports you \
             named is 80 or 443, so {it} {were} not scanned: {listed}"
        ));
    }
    // "port 80 was scanned on it", "ports 80 and 443 were scanned on them".
    let scanned = match limited.ports.as_slice() {
        [port] => format!("port {port} was"),
        _ => format!("{} were", port_words(&limited.ports)),
    };
    Some(format!(
        "{count} of {total} {hosts} {is} behind a CDN or WAF, so only {scanned} scanned on \
         {them}: {listed}"
    ))
}

/// `80` as "port 80", `[80, 443]` as "ports 80 and 443", and more as
/// "ports 80, 443 and 8080".
fn port_words(ports: &[u16]) -> String {
    let numbers: Vec<String> = ports.iter().map(ToString::to_string).collect();
    match numbers.as_slice() {
        [one] => format!("port {one}"),
        [one, two] => format!("ports {one} and {two}"),
        many => format!(
            "ports {} and {}",
            many[..many.len() - 1].join(", "),
            many[many.len() - 1]
        ),
    }
}

/// Builds the scanner for a scan that runs on its own, as `--tui` does in
/// its scan thread. The command line builds its scanners with
/// [`build_scanner`], because it needs the same proxy and batch size for the
/// hosts behind a CDN.
///
/// # Errors
///
/// Returns an error if the proxy can't be used.
#[cfg(feature = "tui")]
fn set_up_scanner(
    opts: &Opts,
    ips: &[IpAddr],
    scripts_during_scan: usize,
    warn: impl FnOnce(String),
) -> Result<(Scanner, usize), String> {
    let syn_scan = can_syn_scan(opts, ips, warn);
    // The open file limit does not matter to a SYN scan, which sends every
    // probe over the same socket.
    let batch_size = if syn_scan {
        opts.batch_size
    } else {
        effective_batch_size(opts, scripts_during_scan)
    };
    debug!("Effective batch size: {batch_size}");
    let proxy = match &opts.proxy {
        Some(url) => {
            let wait = Duration::from_millis(opts.timeout.into());
            Some(
                scan_runtime()
                    .and_then(|runtime| runtime.block_on(url.find(wait)))
                    .map_err(|e| format!("could not use the proxy at {url}: {e}"))?,
            )
        }
        None => None,
    };
    let strategy = PortStrategy::pick(&opts.range, opts.ports.clone(), opts.scan_order);
    let scanner = build_scanner(
        opts,
        ips,
        strategy,
        batch_size,
        syn_scan,
        proxy,
        opts.stop_after,
        scripts_during_scan,
    );
    Ok((scanner, batch_size))
}

/// Whether to run a SYN scan: the user asked for one and the system allows it.
/// Calls `warn` when it has to fall back to a connect scan.
fn can_syn_scan(opts: &Opts, ips: &[IpAddr], warn: impl FnOnce(String)) -> bool {
    if opts.scan_type != ScanType::Syn || opts.udp {
        return false;
    }
    match check_syn_scan(ips) {
        Ok(()) => true,
        Err(e) => {
            warn(format!(
                "no SYN scan possible: {e}. Running a connect scan instead."
            ));
            false
        }
    }
}

/// Determines the actual batch size used by the scanner.
///
/// Unix systems may reduce the requested batch size according to the process
/// file-descriptor limit. Other platforms, including Windows, use the batch
/// size explicitly requested by the user.
fn effective_batch_size(opts: &Opts, scripts_during_scan: usize) -> usize {
    #[cfg(unix)]
    {
        let ulimit = adjust_ulimit_size(opts);
        let batch_size = infer_batch_size(opts, ulimit);
        leave_room_for_scripts(batch_size, ulimit, scripts_during_scan)
    }

    #[cfg(not(unix))]
    {
        let _ = scripts_during_scan;
        opts.batch_size
    }
}

/// Lowers the batch size if scripts that run during the scan would otherwise
/// run into the file descriptor limit, which also ends the scan.
#[cfg(unix)]
fn leave_room_for_scripts(batch_size: usize, ulimit: usize, scripts_during_scan: usize) -> usize {
    // RustScan's own files, and the pipes of each script while it starts.
    const OWN_FILES: usize = 32;
    const FILES_PER_SCRIPT: usize = 8;

    if scripts_during_scan == 0 {
        return batch_size;
    }
    let reserved = OWN_FILES + FILES_PER_SCRIPT * scripts_during_scan;
    batch_size.min(ulimit.saturating_sub(reserved)).max(1)
}

/// How many hosts to scan at a time, where 0 means all of them.
///
/// The scanner goes through all hosts for one port before the next port, so
/// they would all be done at the very end, and so would the scripts. If scripts
/// run during the scan, keep to as many hosts as the batch can be spread over
/// without opening more connections to each than most devices can take.
fn host_group(opts: &Opts, batch_size: usize, scripts_during_scan: usize) -> usize {
    const CONNECTIONS_PER_HOST: usize = 256;

    match opts.host_group {
        Some(hosts) => hosts,
        // Each group would wait for the interval on its own.
        None if opts.interval > 0 => 0,
        None if scripts_during_scan == 0 => 0,
        None => batch_size
            .div_ceil(CONNECTIONS_PER_HOST)
            .max(scripts_during_scan),
    }
}

/// Runs the scan to completion on a current-thread Tokio runtime.
///
/// The scanner drives every socket from a single future and never spawns
/// tasks, so one thread is all it can use: a current-thread runtime runs the
/// scan, the I/O driver and the timers on the calling thread, without the
/// worker threads and cross-thread wake-ups of a multi-threaded runtime.
///
/// The runtime only exists for the duration of the scan. Address resolution
/// (blocking DNS lookups and file reads) happens before it is created, so it
/// can never stall the scan, and scripts run on threads of their own.
///
/// `on_host_done` is called as soon as the scan of a host is done, and
/// `on_event` as soon as the scan of a port is done.
fn run_scan(
    scanner: &Scanner,
    on_host_done: Option<&mut (impl FnMut(HostScan) + Send)>,
    on_event: Option<&mut (impl FnMut(ScanEvent) + Send)>,
) -> std::io::Result<Vec<PortStatus>> {
    let runtime = scan_runtime()?;
    Ok(match (on_host_done, on_event) {
        (Some(on_host_done), Some(on_event)) => {
            runtime.block_on(scanner.run_with_hosts_and_events(on_host_done, on_event))
        }
        (Some(on_host_done), None) => runtime.block_on(scanner.run_with_hosts(on_host_done)),
        (None, Some(on_event)) => runtime.block_on(scanner.run_with_events(on_event)),
        (None, None) => runtime.block_on(scanner.run_with_status()),
    })
}

/// Prints every open port as `host:port`, for `--host-port`.
struct HostPortLines<'t> {
    targets: &'t Targets,
    /// A host name can have several addresses.
    printed: HashSet<String>,
}

impl<'t> HostPortLines<'t> {
    fn new(targets: &'t Targets) -> Self {
        Self {
            targets,
            printed: HashSet::new(),
        }
    }

    fn print(&mut self, status: PortStatus) {
        let PortStatus::Open(socket) = status else {
            return;
        };
        for line in host_port_lines(self.targets, socket) {
            if !self.printed.contains(&line) {
                println_safe(format_args!("{line}"));
                self.printed.insert(line);
            }
        }
    }
}

/// An open port as `host:port`, once for each thing that the user called the
/// host.
fn host_port_lines(targets: &Targets, socket: SocketAddr) -> Vec<String> {
    let port = socket.port();
    targets
        .labels(socket.ip())
        .iter()
        .map(|label| match label.parse::<IpAddr>() {
            // This has the brackets that IPv6 needs.
            Ok(ip) => SocketAddr::new(ip, port).to_string(),
            // It can be printed on a terminal.
            Err(_) => format!("{}:{port}", printable(label)),
        })
        .collect()
}

fn scan_runtime() -> std::io::Result<tokio::runtime::Runtime> {
    tokio::runtime::Builder::new_current_thread()
        .enable_io()
        .enable_time()
        .build()
}

/// Prints the opening title of RustScan
#[allow(clippy::items_after_statements, clippy::needless_raw_string_hashes)]
fn print_opening(opts: &Opts) {
    debug!("Printing opening");
    let s = r#".----. .-. .-. .----..---.  .----. .---.   .--.  .-. .-.
| {}  }| { } |{ {__ {_   _}{ {__  /  ___} / {} \ |  `| |
| .-. \| {_} |.-._} } | |  .-._} }\     }/  /\  \| |\  |
`-' `-'`-----'`----'  `-'  `----'  `---' `-'  `-'`-' `-'
The Modern Day Port Scanner."#;

    print_colored_or_plain(banner_gradient(s, GREEN_HUE), s);
    let info = r#"_____________________________________________
: https://characterdictionary.tokyo/discord :
: https://github.com/RustScan/RustScan      :
 --------------------------------------------"#;
    print_colored_or_plain(banner_gradient(info, YELLOW_HUE), info);
    funny_opening!();

    let config_path = opts
        .config_path
        .clone()
        .unwrap_or_else(input::default_config_path);

    detail!(
        format!("The config file is expected to be at {config_path:?}"),
        opts.greppable,
        opts.accessible
    );

    if opts.config_path.is_none() {
        let old_config_path = input::old_default_config_path();
        detail!(
            format!(
                "For backwards compatibility, the config file may also be at {old_config_path:?}"
            ),
            opts.greppable,
            opts.accessible
        );
    }
}

#[cfg(unix)]
fn adjust_ulimit_size(opts: &Opts) -> usize {
    use rlimit::Resource;
    use std::convert::TryInto;

    if let Some(limit) = opts.ulimit {
        let limit = limit as u64;
        if Resource::NOFILE.set(limit, limit).is_ok() {
            detail!(
                format!("Automatically increasing ulimit value to {limit}."),
                opts.greppable,
                opts.accessible
            );
        } else {
            warn_about_scan(opts, "ERROR. Failed to set ulimit value.");
        }
    }

    let (soft, _) = Resource::NOFILE.get().unwrap();
    // On 32-bit targets the soft limit (e.g. RLIM_INFINITY) may not fit in a
    // usize. Fall back to the conservative default rather than usize::MAX,
    // which would skip every batch-size adjustment in infer_batch_size.
    soft.try_into().unwrap_or(DEFAULT_FILE_DESCRIPTORS_LIMIT)
}

#[cfg(unix)]
fn infer_batch_size(opts: &Opts, ulimit: usize) -> usize {
    let mut batch_size = opts.batch_size;

    // Adjust the batch size when the ulimit value is lower than the desired batch size
    if ulimit < batch_size {
        warn_about_scan(opts, "File limit is lower than default batch size. Consider upping with --ulimit. May cause harm to sensitive servers");

        // When the OS supports high file limits like 8000, but the user
        // selected a batch size higher than this we should reduce it to
        // a lower number.
        if ulimit < AVERAGE_BATCH_SIZE {
            // ulimit is smaller than average batch size
            // user must have very small ulimit
            // decrease batch size to half of ulimit
            warn_about_scan(opts, "Your file limit is very small, which negatively impacts RustScan's speed. Use the Docker image, or up the Ulimit with '--ulimit 5000'. ");
            info!("Halving batch_size because ulimit is smaller than average batch size");
            batch_size = ulimit / 2;
        } else if ulimit > DEFAULT_FILE_DESCRIPTORS_LIMIT {
            info!("Batch size is now average batch size");
            batch_size = AVERAGE_BATCH_SIZE;
        } else {
            batch_size = ulimit - 100;
        }
    }
    // When the ulimit is higher than the batch size let the user know that the
    // batch size can be increased unless they specified the ulimit themselves.
    // With a proxy, the proxy is the limit.
    else if ulimit + 2 > batch_size && opts.ulimit.is_none() && opts.proxy.is_none() {
        detail!(format!("File limit higher than batch size. Can increase speed by increasing batch size '-b {}'.", ulimit - 100),
        opts.greppable, opts.accessible);
    }

    batch_size
}

#[cfg(test)]
mod tests {
    #[cfg(windows)]
    use super::effective_batch_size;
    #[cfg(unix)]
    use super::{adjust_ulimit_size, infer_batch_size, leave_room_for_scripts};
    use super::{host_group, no_open_ports_warning, print_opening, Opts};
    use std::collections::HashMap;
    use std::net::IpAddr;

    fn hosts(n: u8) -> Vec<IpAddr> {
        (1..=n).map(|i| IpAddr::from([192, 0, 2, i])).collect()
    }

    #[test]
    fn no_open_ports_silent_when_another_host_answered() {
        // Sweeping a subnet for one port: one host has it open, the rest do not.
        let ips = hosts(254);
        let ports_per_ip = HashMap::from([(ips[0], vec![22])]);

        assert!(no_open_ports_warning(&ips, &ports_per_ip, &HashMap::new(), 4500).is_none());
    }

    #[test]
    fn no_open_ports_silent_when_a_host_answered_closed() {
        // With --closed, a refused connection also proves replies get through.
        let ips = hosts(254);
        let closed_ports_per_ip = HashMap::from([(ips[0], vec![443])]);

        assert!(no_open_ports_warning(&ips, &HashMap::new(), &closed_ports_per_ip, 4500).is_none());
    }

    #[test]
    fn no_open_ports_warns_once_when_nothing_found() {
        let warning = no_open_ports_warning(&hosts(254), &HashMap::new(), &HashMap::new(), 4500);

        let warning = warning.expect("one hint when nothing was found");
        assert!(warning.contains("on any of the 254 addresses."));
        assert!(warning.contains("4500 batch size"));
    }

    #[test]
    fn no_open_ports_names_the_single_host() {
        let warning = no_open_ports_warning(&hosts(1), &HashMap::new(), &HashMap::new(), 4500);

        let warning = warning.expect("one hint for the single host");
        assert!(warning.contains("for 192.0.2.1."));
    }

    #[test]
    fn the_hosts_that_were_skipped_are_named_with_the_count() {
        let skipped: Vec<IpAddr> =
            vec!["192.0.2.9".parse().unwrap(), "192.0.2.10".parse().unwrap()];
        let found = super::Discovery {
            live: vec!["192.0.2.1".parse().unwrap()],
            skipped,
            open_ports: Vec::new(),
            icmp: true,
        };
        let message =
            super::skipped_hosts_message(3, &found).expect("a message when hosts were skipped");
        assert!(message.contains("2 of 3 hosts"), "{}", message);
        assert!(message.contains("192.0.2.9, 192.0.2.10"), "{}", message);
        assert!(message.contains("not scanned"), "{}", message);

        let all_up = super::Discovery {
            live: vec!["192.0.2.1".parse().unwrap()],
            skipped: Vec::new(),
            open_ports: Vec::new(),
            icmp: false,
        };
        assert_eq!(super::skipped_hosts_message(1, &all_up), None);
    }

    #[test]
    fn one_host_is_one_host() {
        let found = super::Discovery {
            live: Vec::new(),
            skipped: vec!["192.0.2.7".parse().unwrap()],
            open_ports: Vec::new(),
            icmp: false,
        };
        let message = super::skipped_hosts_message(1, &found).unwrap();
        assert_eq!(
            message,
            "1 of 1 host did not answer the host discovery probes, so it was not scanned: 192.0.2.7"
        );
    }

    #[test]
    fn a_long_list_of_skipped_hosts_is_counted_out() {
        let skipped: Vec<IpAddr> = (1..=12)
            .map(|last| IpAddr::from([192, 0, 2, last]))
            .collect();
        let found = super::Discovery {
            live: Vec::new(),
            skipped,
            open_ports: Vec::new(),
            icmp: false,
        };
        let message = super::skipped_hosts_message(12, &found).unwrap();
        assert!(message.contains("12 of 12 hosts"), "{}", message);
        assert!(message.contains("192.0.2.10"), "{}", message);
        assert!(message.contains("and 2 more"), "{}", message);
        assert!(!message.contains("192.0.2.11"), "{}", message);
    }

    #[test]
    #[cfg(unix)]
    fn batch_size_lowered() {
        let opts = Opts {
            batch_size: 50_000,
            ..Default::default()
        };
        let batch_size = infer_batch_size(&opts, 120);

        assert!(batch_size < opts.batch_size);
    }

    #[test]
    #[cfg(unix)]
    fn batch_size_lowered_average_size() {
        let opts = Opts {
            batch_size: 50_000,
            ..Default::default()
        };
        let batch_size = infer_batch_size(&opts, 9_000);

        assert_eq!(batch_size, 3_000);
    }
    #[test]
    #[cfg(unix)]
    fn batch_size_equals_ulimit_lowered() {
        // because ulimit and batch size are same size, batch size is lowered
        // to ULIMIT - 100
        let opts = Opts {
            batch_size: 50_000,
            ..Default::default()
        };
        let batch_size = infer_batch_size(&opts, 5_000);

        assert_eq!(batch_size, 4_900);
    }
    #[test]
    #[cfg(unix)]
    fn batch_size_adjusted_2000() {
        // ulimit == batch_size
        let opts = Opts {
            batch_size: 50_000,
            ulimit: Some(2_000),
            ..Default::default()
        };
        let batch_size = adjust_ulimit_size(&opts);

        assert_eq!(batch_size, 2_000);
    }

    #[test]
    #[cfg(unix)]
    fn batch_size_leaves_room_for_scripts() {
        // Far below the limit, or no scripts during the scan: no change.
        assert_eq!(leave_room_for_scripts(4_500, 8_000, 4), 4_500);
        assert_eq!(leave_room_for_scripts(5_000, 5_000, 0), 5_000);

        assert_eq!(leave_room_for_scripts(5_000, 5_000, 4), 4_936);
        assert_eq!(leave_room_for_scripts(20, 40, 4), 1);
    }

    #[test]
    fn hosts_are_scanned_in_groups_if_scripts_run_during_the_scan() {
        let opts = Opts::default();
        assert_eq!(host_group(&opts, 4_500, 4), 18);
        assert_eq!(host_group(&opts, 100, 4), 4);
        assert_eq!(host_group(&opts, 4_500, 0), 0);

        let opts = Opts {
            interval: 100,
            ..Default::default()
        };
        assert_eq!(host_group(&opts, 4_500, 4), 0);

        let opts = Opts {
            host_group: Some(2),
            ..opts
        };
        assert_eq!(host_group(&opts, 4_500, 0), 2);
    }

    #[test]
    #[cfg(unix)]
    fn test_high_ulimit_no_greppable_mode() {
        let opts = Opts {
            batch_size: 10,
            greppable: false,
            ..Default::default()
        };

        let batch_size = infer_batch_size(&opts, 1_000_000);

        assert_eq!(batch_size, opts.batch_size);
    }

    #[test]
    fn the_hosts_that_were_cut_down_by_a_cdn_are_named_with_their_cdn() {
        use super::{cdn_limited_message, port_words};
        use rustscan::cdn::{Limited, LimitedHost};

        let host = |ip: &str, cdn: &str| LimitedHost {
            ip: ip.parse().unwrap(),
            cdn: cdn.to_owned(),
        };
        let two = Limited {
            hosts: vec![host("192.0.2.7", "cloudflare"), host("192.0.2.8", "fastly")],
            ports: vec![80, 443],
        };
        assert_eq!(
            cdn_limited_message(3, &two).unwrap(),
            "2 of 3 hosts are behind a CDN or WAF, so only ports 80 and 443 were scanned on \
             them: 192.0.2.7 (cloudflare), 192.0.2.8 (fastly)"
        );

        // One host, one port, and a name of the user's.
        let one = Limited {
            hosts: vec![host("192.0.2.7", "my-waf")],
            ports: vec![443],
        };
        assert_eq!(
            cdn_limited_message(1, &one).unwrap(),
            "1 of 1 host is behind a CDN or WAF, so only port 443 was scanned on it: \
             192.0.2.7 (my-waf)"
        );

        // None of the ports the user named was 80 or 443: nothing was scanned
        // on them, and the message says so.
        let none = Limited {
            hosts: vec![host("192.0.2.7", "cloudflare")],
            ports: Vec::new(),
        };
        assert_eq!(
            cdn_limited_message(4, &none).unwrap(),
            "1 of 4 hosts are behind a CDN or WAF, and none of the ports you named is 80 or \
             443, so they were not scanned: 192.0.2.7 (cloudflare)"
        );

        // A long list is counted out, like the skipped hosts.
        let many = Limited {
            hosts: (1..=12)
                .map(|last| host(&format!("192.0.2.{last}"), "cloudflare"))
                .collect(),
            ports: vec![80, 443],
        };
        let message = cdn_limited_message(20, &many).unwrap();
        assert!(message.contains("12 of 20 hosts"), "{}", message);
        assert!(message.contains("192.0.2.10 (cloudflare)"), "{}", message);
        assert!(message.contains("and 2 more"), "{}", message);
        assert!(!message.contains("192.0.2.11"), "{}", message);

        // No host behind a CDN is no message at all.
        let empty = Limited::default();
        assert_eq!(cdn_limited_message(5, &empty), None);

        assert_eq!(port_words(&[80]), "port 80");
        assert_eq!(port_words(&[80, 443]), "ports 80 and 443");
        assert_eq!(port_words(&[80, 443, 8080]), "ports 80, 443 and 8080");
    }

    #[test]
    fn the_hosts_that_were_stopped_at_the_open_port_limit_are_named() {
        use super::stopped_message;
        use std::num::NonZeroUsize;

        let limit = NonZeroUsize::new(100).unwrap();
        assert_eq!(stopped_message(3, &[], limit), None);

        let one = hosts(1);
        assert_eq!(
            stopped_message(1, &one, limit).unwrap(),
            "1 of 1 host was stopped after 100 open ports, probably a firewall that answers on \
             all ports: 192.0.2.1"
        );
        assert_eq!(
            stopped_message(3, &one, limit).unwrap(),
            "1 of 3 hosts was stopped after 100 open ports, probably a firewall that answers on \
             all ports: 192.0.2.1"
        );
        let two = hosts(2);
        assert!(stopped_message(2, &two, limit)
            .unwrap()
            .starts_with("2 of 2 hosts were stopped after 100 open ports"));

        // A long list is counted out, like the skipped hosts.
        let many = hosts(12);
        let message = stopped_message(20, &many, limit).unwrap();
        assert!(
            message.contains("12 of 20 hosts were stopped"),
            "{}",
            message
        );
        assert!(message.contains("192.0.2.10"), "{}", message);
        assert!(message.contains("and 2 more"), "{}", message);
        assert!(!message.contains("192.0.2.11"), "{}", message);
    }

    #[test]
    fn test_print_opening_no_panic() {
        let opts = Opts::default();
        // print opening should not panic
        print_opening(&opts);
    }

    #[test]
    #[cfg(windows)]
    fn windows_batch_size_uses_requested_value() {
        let opts = Opts {
            batch_size: 50,
            ..Default::default()
        };

        assert_eq!(effective_batch_size(&opts, 4), 50);
    }

    #[test]
    #[cfg(windows)]
    fn windows_batch_size_preserves_large_requested_value() {
        let opts = Opts {
            batch_size: 12_345,
            ..Default::default()
        };

        assert_eq!(effective_batch_size(&opts, 4), 12_345);
    }

    #[test]
    #[cfg(windows)]
    fn windows_batch_size_preserves_single_connection() {
        let opts = Opts {
            batch_size: 1,
            ..Default::default()
        };

        assert_eq!(effective_batch_size(&opts, 4), 1);
    }
}
