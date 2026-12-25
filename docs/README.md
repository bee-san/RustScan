# RustScan's docs

## Using it

- [Install](install.md): Cargo, optional extras, downloads, package managers, Docker
- [Usage](usage.md): targets, ports, passing options to Nmap, going faster or slower, "too many open files"
- [Config file](config.md): set your defaults once
- [Nmap's NSE scripts](nse.md): `--nse`, choosing scripts, running your own `.nse` files
- [Your own scripts](scripting.md): any language, with time limits and JSON output
- [Exporting Nmap reports](exporting-nmap-reports.md): `-oA`, `-oX` and friends
- [Accessibility](accessibility.md): screen readers and colours

## More ways to scan

- [Adaptive timing](adaptive-timing.md): less waiting for firewalls
- [SYN scan](syn-scan.md): Linux, as root
- [Scanning through a proxy](proxies.md): SOCKS5
- [Interactive mode](interactive-mode.md): `--tui`, an optional extra
- [MCP server](mcp.md): let your AI assistant run scans

## Good to know

- [Speed](speed.md): how we check it, and how the numbers in the README were measured
- [Antivirus warnings](antivirus-warnings.md): why RustScan gets flagged, and how to check your download
- [ARM support](arm-support.md)

## The project

- [Contributing](../contributing.md) and the [code of conduct](../CODE_OF_CONDUCT.md)
- [Contributors](contributors.md)
- [Changelog](../CHANGELOG.md)
- [Rust library](https://docs.rs/rustscan) on docs.rs
- [Wiki](https://github.com/bee-san/RustScan/wiki): older notes, some written for earlier versions
- [Discord](http://discord.skerritt.blog)

Notes from development: [running NSE scripts without Nmap](nse-native-feasibility.md), the [port exclusion](port-exclusion-benchmark.md) and [DNS](lazy-dns-benchmark.md) benchmarks, and the [design of the interactive mode](proposals/interactive-tui-design.md).
