//! The `1-22,661-669,8888` port format, followed from the command line, the
//! config file and the library to the ports a scan would visit. These tests
//! don't scan anything.
use clap::Parser;
use rustscan::input::{Config, Opts, PortRanges, ScanOrder};
use rustscan::port_strategy::PortStrategy;
use std::process::Command;

const SPEC: &str = "1-3,661-663,8888,2-4";
const PORTS: [u16; 8] = [1, 2, 3, 661, 662, 663, 8888, 4];

fn ports_to_scan(opts: Opts) -> Vec<u16> {
    PortStrategy::pick(&opts.range, opts.ports, opts.scan_order).order()
}

#[test]
fn command_line_options_take_ports_and_ranges() {
    for flag in ["-p", "--ports", "-r", "--range"] {
        let opts = Opts::parse_from(["rustscan", "-a", "127.0.0.1", flag, SPEC]);
        assert_eq!(ports_to_scan(opts), PORTS, "{flag}");

        let opts = Opts::parse_from([
            "rustscan",
            "-a",
            "127.0.0.1",
            flag,
            SPEC,
            "--scan-order",
            "random",
        ]);
        let mut ports = ports_to_scan(opts);
        ports.sort_unstable();
        assert_eq!(ports, [1, 2, 3, 4, 661, 662, 663, 8888], "{flag}");
    }
}

#[test]
fn config_file_takes_ports_and_ranges() {
    let config: Config = toml::from_str(&format!(
        "ports = \"{SPEC}\"\nexclude_ports = [80, \"8000-8002\"]"
    ))
    .unwrap();
    let mut opts = Opts::parse_from(["rustscan", "-a", "127.0.0.1", "--top"]);
    opts.merge(&config);

    assert_eq!(opts.exclude_ports, Some(vec![80, 8000, 8001, 8002]));
    assert_eq!(ports_to_scan(opts), PORTS);

    let config: Config = toml::from_str(&format!("range = \"{SPEC}\"")).unwrap();
    let mut opts = Opts::parse_from(["rustscan", "-a", "127.0.0.1"]);
    opts.merge(&config);

    assert_eq!(ports_to_scan(opts), PORTS);
}

#[test]
fn library_parses_ports_and_ranges() {
    let ranges: PortRanges = SPEC.parse().unwrap();

    assert_eq!(ranges.ports(), PORTS);
    assert_eq!(
        PortStrategy::pick(&Some(ranges), None, ScanOrder::Serial).order(),
        PORTS
    );
}

#[test]
fn binary_names_the_invalid_port() {
    for flag in ["-p", "-r", "-e"] {
        for bad in ["0", "65536", "22-1"] {
            let output = Command::new(env!("CARGO_BIN_EXE_rustscan"))
                .args(["-a", "127.0.0.1", flag, &format!("80,{bad},443")])
                .output()
                .unwrap();
            let stderr = String::from_utf8_lossy(&output.stderr);

            assert_eq!(output.status.code(), Some(2), "{flag} {bad}: {stderr}");
            assert!(
                stderr.contains(&format!("invalid port or range `{bad}`")),
                "{} {}: {}",
                flag,
                bad,
                stderr
            );
        }
    }
}
