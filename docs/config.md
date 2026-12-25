# The config file

Options you always use can go in a [TOML](https://toml.io) file. Anything on the command line goes before the file.

RustScan uses the first of these that exists:

1. `~/.config/rustscan/config.toml` on Linux, `~/Library/Application Support/rustscan/config.toml` on macOS, `%APPDATA%\rustscan\config.toml` on Windows
2. `.rustscan.toml` in the same config folder (`~/.config` on Linux)
3. `~/.rustscan.toml`

`--config-path FILE` uses another file, and `--no-config` none at all.

## Example

```toml
batch_size = 1000
timeout = 1000
tries = 2
adaptive = true
nse = "default and safe"
```

## Settings

| Setting | Same as | Example |
| :--- | :--- | :--- |
| `addresses` | `-a` | `["127.0.0.1", "192.168.0.0/30"]` |
| `exclude_addresses` | `-x` | `["192.168.0.1"]` |
| `range` | `-r` | `"1-22,661-669,8888"` |
| `exclude_ports` | `-e` | `"80,443"` or `[80, 443, "8000-8090"]` |
| `ports` | The list for `--top` | `[80, 443, "8000-8090"]` |
| `batch_size`, `timeout`, `tries` | `-b`, `-t`, `--tries` | `1000` |
| `ulimit` | `--ulimit` | `5000` |
| `scan_order` | `--scan-order` | `"Serial"` or `"Random"` |
| `scan_type` | [`--scan-type`](syn-scan.md) | `"connect"` or `"syn"` |
| `adaptive` | [`--adaptive`](adaptive-timing.md) | `true` |
| `interval` | `--interval` | `100` |
| `stop_after` | `--stop-after` | `1` |
| `udp`, `closed` | `--udp`, `--closed` | `false` |
| `proxy` | [`--proxy`](proxies.md) | `"socks5://127.0.0.1:1080"` |
| `resolver` | `--resolver` | `"1.1.1.1"` |
| `command` | Everything after `--` | `["-A"]` |
| `nse`, `nse_args`, `nse_path` | [`--nse` and friends](nse.md) | `"default and safe"` |
| `scripts` | [`--scripts`](scripting.md) | `"default"`, `"none"` or `"custom"` |
| `scripts_config`, `scripts_parallel`, `scripts_timeout`, `scripts_output`, `host_group` | The options of the [same names](scripting.md) | |
| `greppable`, `accessible`, `no_banner` | `-g`, `--accessible`, `--no-banner` | `true` |

<a id="ports"></a>

## The most common ports

`--top` scans the ports in your `ports` list. [`config.toml`](../config.toml) in this repository has a list of the 1,000 most common ones. Copy it to one of the places above, or use it once:

```sh
rustscan -a 192.168.1.1 --config-path config.toml --top
```

If you leave out `--top`, a `ports` list also decides what is scanned when you name no ports.
