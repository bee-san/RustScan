# MCP server

`rustscan-mcp` is a [Model Context Protocol](https://modelcontextprotocol.io) server, so an AI
assistant can run RustScan for you. It runs on your computer, speaks MCP over stdin and stdout, and
runs the scan in its own process through the RustScan library.

If your AI can run commands (Claude Code, Codex, Kiro and friends), paste this to it:

```text
Install the RustScan MCP server for me:
https://github.com/bee-san/RustScan/blob/master/docs/mcp.md
```

To do it yourself: [install it](#install-rustscan-mcp), then [add it to your app](#add-it-to-your-app).
What it can do is under [Tools](#tools).

## Steps for an AI assistant

1. Work out which app you are running in. If you can't tell, ask the user.
2. If you can't run commands or edit files on the user's computer, say so, and give them the steps
   to do themselves.
3. [Install `rustscan-mcp`](#install-rustscan-mcp). It is built from source, so this takes a few
   minutes: give the command at least 15 minutes, or run it in the background. If Rust is missing,
   ask the user before you install it.
4. [Add it to the app](#add-it-to-your-app) for this user, for all projects, unless they asked for
   one project. Use the full path of the program. Keep every other MCP server that is already set up.
5. Run the [check](#check-that-it-works). Don't scan anything else to test it.
6. Tell the user what you installed and where, and that they have to start a new session (or restart
   the app) before the tools show up.

No step needs `sudo`, an account or an API key.

When you use the tools later: only scan hosts that the user names and that they own or have
permission to test. If that isn't clear, ask first.

## Install `rustscan-mcp`

You need [Rust](https://rustup.rs) and a C compiler. On Debian or Ubuntu, the compiler is in the package `build-essential`; on macOS,
`xcode-select --install` installs it.

```sh
cargo install rustscan --features mcp --bin rustscan-mcp
```

This puts `rustscan-mcp` in `~/.cargo/bin` (`%USERPROFILE%\.cargo\bin` on Windows). A `rustscan`
that is already there stays as it is. In a clone of the repository,
`cargo build --release --features mcp` builds both in `target/release`.

It is not part of the normal build, because it makes RustScan bigger.

## Add it to your app

**Claude Code**

```sh
claude mcp add --scope user rustscan -- "$HOME/.cargo/bin/rustscan-mcp"
```

**Codex**

```sh
codex mcp add rustscan -- "$HOME/.cargo/bin/rustscan-mcp"
```

**Kiro**

```sh
kiro-cli mcp add --name rustscan --command "$HOME/.cargo/bin/rustscan-mcp"
```

**Claude Desktop and other apps**

Most take this entry in their MCP configuration. In Claude Desktop, open Settings → Developer → Edit
Config, and restart the app afterwards. Use the full path, because an app may not see your shell's
`PATH`.

```json
{
  "mcpServers": {
    "rustscan": {
      "command": "/home/you/.cargo/bin/rustscan-mcp"
    }
  }
}
```

The server takes no arguments.

## Check that it works

The list of your app's servers should have `rustscan`: `claude mcp list` in Claude Code,
`codex mcp list` in Codex, `kiro-cli mcp list` in Kiro.

Then start a new session and ask for a scan of your own computer:

```text
Use RustScan to find the open ports of this computer, 127.0.0.1
```

No open ports is a fine answer. Chats on a website, such as claude.ai, can't start a program on your
computer, so this doesn't work there.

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
| `hosts` | (required) | IP addresses, CIDR blocks or host names, as a list or one comma-separated string. |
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

Limits:

- At most **256 addresses** per scan, after CIDR blocks and host names are resolved.
- At most **65535 ports** (the whole port space).
- `batch_size` from 1 to 65535, `timeout_ms` from 1 to 60000, `tries` from 1 to 10.
- `scan_timeout_secs` from 1 to 120, `script_timeout_secs` from 1 to 300.

The answer has:

- `hosts`: every host with at least one open port, in address order, each with its `ip`, its
  `hostname` (when the caller gave one), its `open_ports` in ascending order, and the `scripts`
  that ran on it.
- `options`: the options the scan ran with, including the batch size it actually used.
- `addresses`: the addresses that were scanned, in order.
- `ports_per_host`: how many ports were tried on each address.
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
  "version": "3.0.0"
}
```

## Notes

- The scan runs in the server process through the RustScan library, not by starting the
  `rustscan` binary. The server reads no config file: pass the options in the call.
- The `scan` tool does not use `--nse`, `--proxy`, `--tui`, `--adaptive` or a SYN scan; it is a
  connect scan (or a UDP scan with `udp: true`).
- A scan of hosts you do not own may be logged by them.
