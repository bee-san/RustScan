# Changelog

Releases before 3.0.0 are described on the [releases page](https://github.com/bee-san/RustScan/releases).

## 4.0.1 (2026-12-27)

**Please update if you use `--nuclei`.** Nothing else changed.

- `--nuclei` limits how much extracted text is kept: 16 KB for each finding.
- Answers that end too early are looked at as far as they arrived, as nuclei does. Before, they were dropped, so findings could be missed. (#1012)
- The body of a compressed answer no longer gives false findings. Only templates that need nothing but the status and the headers look at such an answer, and `error` counts the others. (#1012)
- Templates with a few unusual patterns, which meant something else than in nuclei, are now skipped and counted. (#1012)

## 4.0.0 (2026-12-27)

The number is 4 because the Rust library changed. On the command line nothing from 3.0.0 was removed.

### Security

- **Please update if you scan hosts by name.** RustScan asks a DNS server itself when your system can't resolve a name. A hostile DNS server, or someone who can change its answers, could make 3.0.0 and older hang or use a lot of memory. Scans of IP addresses, and of names that your system resolves, don't use that code. The DNS and TLS libraries (hickory, rustls) are now versions without the known holes. (#1009)

### New

- Targets can be piped in, one per line: `cat hosts.txt | rustscan`, or `-a -`. See [docs/pipes.md](docs/pipes.md). (#1005)
- `--host-port` prints each open port as `host:port` as soon as it is found, and nothing else, for the next program in a pipe. A host given by name is printed with its name. (#1005)
- `--output-json`, `--output-csv` and `--output-xml` save the ports that were found, without running a script. The XML is for programs that read `nmap -oX`. With `-` as the file, the results are printed. See [docs/saving-results.md](docs/saving-results.md). (#1006, #213, #90)
- `--nuclei` runs nuclei's simple HTTP templates on the open ports, without nuclei. Templates that need more are skipped and counted. See [docs/nuclei.md](docs/nuclei.md). (#1008)

### If you use the Rust library

- `address::parse_address` and `address::parse_excluded_networks` take RustScan's own `address::Resolver` instead of hickory's. Write `Resolver::new()?` where you had `Resolver::default()?`, and `Resolver::with_name_servers(&[ip])?` to choose the DNS servers. (#1009)
- `Opts`, `RunnerOptions` and `ScriptResult` have new public fields. Code that lists every field has to add them. (#1005, #1006, #1008)

## 3.0.0 (2026-12-25)

### Check these before you update

- **Custom scripts:** a script now runs if it has *all* the tags in `~/.rustscan_scripts.toml`. Before, it ran if the file had all of the script's tags. If your file lists tags from different scripts, such as `tags = ["web", "db"]`, keep only one that they share. RustScan warns if no script is selected, and `rustscan --scripts list` shows which ones run, and why. (#963, #994, @rudycelekli)
- **The command line now always wins** over the config file. (#947)
- **On Windows, `--batch-size` now works.** It was always 3,000 before, so a small number in your command or config file makes scans slower than they were. `--ulimit` is an error there, because it never did anything. (#921, @DanHouseman)
- **Config file:** `ports` is now a list, `ports = [80, 443, "8000-8100"]`. The old `[ports]` table still works. The file is looked for in `~/.config/rustscan/config.toml` first (or the same folder on your system), and `~/.rustscan.toml` still works too. (#792, #839, #904, #1003, @NewBieCoderXD, @h-sigma, @ChrisJr404)
- **The Rust library** runs on Tokio instead of async-std, and `PortRanges` replaces `PortRange`. Other parts of its API changed as well. The [documentation](https://docs.rs/rustscan) has an example. (#951, #852)

### New

**Nmap**
- `--nse` runs Nmap's own scripts on the ports RustScan finds: `--nse default`, `--nse 'vuln and safe'`, or your own `.nse` files. `--nse-list` shows them. It uses the Nmap you have installed. (#997)
- Without Nmap, `rustscan -a host` now warns and lists the open ports. (#1000)
- The help now says plainly that the normal scan runs Nmap without scripts. For Nmap's default scripts, use `--nse default`. (#1000)
- With `--scripts-timeout`, Nmap stops only the script that is too slow and still shows the results of the others. (#1002)

**Your own scripts**
- Scripts start on a host as soon as it is scanned, on several hosts at a time, and work on Windows. (#994)
- `--scripts-output json` prints one JSON object per host, with the results of Nmap's scripts as data. Your own `-oX` and `-oA` reports are still written. (#994, #1001)
- Time limits with `--scripts-timeout`, and a script folder you can choose. (#994, #758)

**Scanning**
- `--scan-type syn`, a SYN scan for Linux. It needs root. (#993)
- `--adaptive` adjusts the timing to how fast the target answers. (#995, idea from #33)
- `--proxy` scans through a SOCKS5 proxy. (#992)
- `--interval` waits between ports. (#713, @onsali)
- `--stop-after` ends the scan after a number of open ports. (#990)
- `--closed` also lists closed ports. (#736, @fabianbees)
- Ports and ranges can be mixed: `-p 22,80,8000-8100`. The same goes for ports to leave out and for the config file. (#852, #983, #991, @arithmeticmean, @kwaadrat)

**Optional parts, not in the normal build**
- An interactive mode, `--tui`: `cargo install rustscan --features tui`. (#998, design by @delaysystem in #972)
- `rustscan-mcp`, a server that lets AI assistants run scans: `cargo install rustscan --features mcp`. (#999)

### Fixed

- A scan of your own computer sometimes listed a port as open that wasn't, because RustScan's connection had reached itself. (#1003)
- `NO_COLOR` is respected, and the banner can be read on light terminals. (#970, #989, @delaysystem)
- The long hint about finding no open ports is printed once, and only if nothing was found. (#960, @demrom)
- Address ranges such as `10.0.0.5/24` work, also in the list of excluded addresses. Ranges too large to scan are refused. (#789, #987, #974, @zombiepigdragon, @farisbasha, @qianeric-backup)
- `--top` no longer overrides the ports you give. (#969, @delaysystem)
- A script whose program is missing is reported before the scan, and errors from scripts say what went wrong. (#965, #973, @qianeric-backup, @delaysystem)
- RustScan ends quietly if its output is closed, for example by `| head`. (#941, @Mathjk)
- Some UDP probes were sent with the wrong bytes. (#938, @kydallaboutlearning)
- Batch sizes and limits above 65,535 are accepted. (#811, @koloiyolo)
- `no_banner` works in the config file. (#847, @defigli)

### Faster

- Large lists of excluded addresses and ports take much less time. (#787, #954, @mikhail5555)
- Less memory and work per port. (#945, #886, @syed-ghufran-hassan, @c0pp3rdru1d)
- The scanner now runs on Tokio, because async-std is no longer maintained. (#951)

### Downloads

- Ready-made programs for Linux, macOS and Windows, new for Windows on ARM, with a list of SHA-256 checksums. (#858, #984, #988, @gizmoguy, @MugundanMCW)

Thanks also to @herbenderbler, @MRSKYWAY, @0xxreacher, @Nicceboy, @Bortlesboat, @JayPokale, @rezamqds, @woodsb02, @melroy12, @scuba-sec and @supakornn for tests, CI, docs and clean-ups.
