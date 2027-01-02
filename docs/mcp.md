# MCP server

`rustscan-mcp` is a [Model Context Protocol](https://modelcontextprotocol.io) server, so an AI
assistant can run RustScan for you. It speaks MCP over stdin and stdout, and runs the scan in
its own process through the RustScan library.

## Building it

It is not part of the normal build, because it makes RustScan bigger. Build it with the feature
`mcp`:

```sh
cargo install rustscan --features mcp
```

This installs `rustscan-mcp` next to `rustscan`, in `~/.cargo/bin`. In a clone of the repository,
`cargo build --release --features mcp` builds both in `target/release`. If the folder is not on
your `PATH`, give the full path in the client configuration.

## Adding it to a client

Add it to your MCP client's configuration (Claude Desktop, Kiro, ...):

```json
{
  "mcpServers": {
    "rustscan": {
      "command": "rustscan-mcp"
    }
  }
}
```

The server takes no arguments.

## Tools

| Tool | What it does |
| :--- | :--- |
| `scan` | Scans hosts for open ports, and optionally runs the scripting engine on the hosts with open ports. |
| `list_scripts` | Lists the scripts the scripting engine knows: the built-in Nmap call and the scripts in `~/.rustscan_scripts.toml`'s folder. |
| `version` | The version of RustScan the server was built from. |

### `scan`

Arguments:

| Argument | Default | What it does |
| :--- | :--- | :--- |
| `hosts` | (required) | IP addresses, CIDR blocks or host names, as a list or one comma-separated string. Not `-`, because stdin is for MCP. |
| `ports` | `1-1000` | Ports to scan, as comma-separated ports or start-end ranges, such as `80,443,8000-8090`. |
| `batch_size` | `4500` | How many ports to scan at a time. Lowered to fit the open-file limit of the system. |
| `timeout_ms` | `1500` | Milliseconds to wait for each port before calling it closed. |
| `tries` | `1` | How many times to try a port that gave no answer. |
| `scan_order` | `serial` | `serial`, `random`, or `manual` (the ports in the order given). |
| `scripts` | `none` | `none`, `default` (Nmap on the open ports, without NSE scripts) or `custom` (the scripts selected by `~/.rustscan_scripts.toml`). See [the scripting guide](scripting.md). |
| `greppable` | `false` | Only return the open ports and run no scripts, like `--greppable`. |
| `exclude_ports` | none | Ports to leave out, in the same format as `ports`. |
| `udp` | `false` | Scan UDP ports instead of TCP. |
| `scan_timeout_secs` | `30` | How long the port scan may take. |
| `script_timeout_secs` | `30` | How long each script may run. |
| `host_discovery` | `false` | Find out which hosts are up before scanning their ports, like `--host-discovery`. Skipped hosts are in `skipped_hosts`. |
| `discovery_ports` | `22,80,443` | Ports that host discovery connects to. Needs `host_discovery`. |
| `cdn_http_only` | `false` | Scan only ports 80 and 443 on addresses that belong to a CDN or WAF, like `--cdn-http-only`. The hosts it cut down are in `cdn_limited_hosts`. |
| `cdn_ranges` | none | More address ranges for `cdn_http_only`, as lines of `<cidr> <name>`, the format of the file `--cdn-ranges` takes. The shipped ranges are used as well. Needs `cdn_http_only`. |
| `max_open_ports_per_host` | none | Stop scanning a host after this many of its ports were found open, like `--max-open-ports-per-host`: no more of its ports are scanned, its connections in flight are dropped and no scripts run on it. The hosts it stopped are in `stopped_hosts`. |
| `shard` | none | Scan one shard of a split scan, as `INDEX/TOTAL` counted from 1 such as `"1/4"`, like `--shard`: scans with different shards cover every address and port once. The report lists the addresses of this shard, and `ports_per_host` is the ports of this shard. See [Split a scan over machines](sharding.md). |

Limits:

- At most **256 addresses** per scan, after CIDR blocks and host names are resolved.
- At most **65535 ports** (the whole port space).
- `batch_size` from 1 to 65535, `timeout_ms` from 1 to 60000, `tries` from 1 to 10.
- `scan_timeout_secs` from 1 to 120, `script_timeout_secs` from 1 to 300.
- `max_open_ports_per_host` from 1 to 65535.
- `shard`: `INDEX/TOTAL` with `1 <= INDEX <= TOTAL`, such as `1/4`. `0/4`, `5/4` and `1/0` are refused.

The answer has:

- `hosts`: every host with at least one open port, in address order, each with its `ip`, its
  `hostname` (when the caller gave one), its `open_ports` in ascending order, and the `scripts`
  that ran on it.
- `options`: the options the scan ran with, including the batch size it actually used and the
  `shard` when one was given.
- `addresses`: the addresses that were scanned, in order. With `host_discovery` these are the
  hosts that answered it. With `shard` these are the addresses of this shard, or all of them
  when the ports were split.
- `skipped_hosts`: with `host_discovery`, the addresses that it skipped because no probe proved
  that they are up. They were not scanned. Empty otherwise.
- `cdn_limited_hosts`: with `cdn_http_only`, the addresses that are behind a CDN or WAF, each
  with its `ip` and `cdn` (such as `cloudflare`, `fastly` or `cloudfront`). Only ports 80 and
  443 of the ports asked for were scanned on them. Empty otherwise.
- `stopped_hosts`: with `max_open_ports_per_host`, the addresses that reached the limit, each
  with its `ip` and its `open_ports`: how many open ports were found on it when the scan of it
  stopped. No scripts ran on them, and their `open_ports` in `hosts` are only the ones found
  before that. Empty otherwise.
- `ports_per_host`: how many ports were tried on each address that is not in `cdn_limited_hosts`.
  With `shard`, the ports this shard scans.
- `warnings`: targets that could not be resolved, scripts that were skipped, and why.
- `timed_out`: `true` when the port scan stopped at `scan_timeout_secs`. `hosts` then has the
  hosts that finished before the time ran out.
- `duration_ms`: how long the scan took.

The port scan goes through the hosts one at a time, so the hosts that finish first are in the
answer even when the scan runs out of time. Scripts run after the port scan, on each host with
open ports in turn. If the script's program is not installed (Nmap, for `scripts: "default"`),
`warnings` says so and the open ports are still returned.

Example: scan a host for the top 1000 ports.

```json
{
  "name": "scan",
  "arguments": {
    "hosts": "192.168.0.10",
    "ports": "1-1000"
  }
}
```

```json
{
  "hosts": [
    {
      "ip": "192.168.0.10",
      "open_ports": [22, 80, 443]
    }
  ],
  "options": {
    "hosts": ["192.168.0.10"],
    "ports": "1-1000",
    "batch_size": 4500,
    "timeout_ms": 1500,
    "tries": 1,
    "scan_order": "serial",
    "scripts": "none",
    "greppable": false,
    "exclude_ports": [],
    "udp": false,
    "scan_timeout_secs": 30,
    "script_timeout_secs": 30
  },
  "addresses": ["192.168.0.10"],
  "ports_per_host": 1000,
  "warnings": [],
  "timed_out": false,
  "duration_ms": 412
}
```

Example: scan a subnet and run Nmap on what is found.

```json
{
  "name": "scan",
  "arguments": {
    "hosts": "192.168.0.0/29",
    "ports": "22,80,443",
    "scripts": "default",
    "script_timeout_secs": 60
  }
}
```

### `list_scripts`

Lists the scripts the scripting engine knows, without running any:

- `default`: the built-in Nmap call that `scripts: "default"` runs.
- `custom`: the scripts in the folder named by `~/.rustscan_scripts.toml`, each with its tags,
  ports, command, whether `scripts: "custom"` selects it, and why not. A config that can't be
  read is reported in `custom.warnings`.

### `version`

```json
{
  "name": "rustscan",
  "version": "4.0.1"
}
```

## Notes

- The scan runs in the server process through the RustScan library, not by starting the
  `rustscan` binary. The server reads no config file: pass the options in the call.
- The `scan` tool does not use `--nse`, `--proxy`, `--tui`, `--adaptive` or a SYN scan; it is a
  connect scan (or a UDP scan with `udp: true`).
- `host_discovery` works as on the command line: ICMP echo where the system allows it, then TCP
  connections to `discovery_ports`. A host behind a firewall that drops them is skipped, so it
  is off unless the caller asks.
- `cdn_http_only` works as on the command line, with the shipped Cloudflare, Fastly and
  CloudFront ranges and any in `cdn_ranges`. The server reads no file, so `--cdn-ranges`' file
  is given as text there. A host behind a CDN with nothing open on ports 80 and 443 is in
  `cdn_limited_hosts` but not in `hosts`, which lists only hosts with open ports.
- A scan of hosts you do not own may be logged by them.
