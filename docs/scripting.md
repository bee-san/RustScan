# Scripting guide

RustScan can run your own scripts on the hosts and ports it finds. A script can
be written in any language, and can also be a single command.

For the `.nse` scripts of Nmap, see [Nmap's NSE scripts](nse.md).

- [Choosing what runs](#choosing-what-runs)
- [Your first script](#your-first-script)
- [The script config](#the-script-config)
- [The script header](#the-script-header)
- [Placeholders](#placeholders)
- [When scripts run](#when-scripts-run)
- [Time limits](#time-limits)
- [JSON output](#json-output)
- [Examples](#examples)
- [Windows](#windows)
- [If a script does not run](#if-a-script-does-not-run)

## Choosing what runs

| Option | What it does |
| :--- | :--- |
| `--scripts default` | Runs `nmap -vvv -p {{port}} -{{ipversion}} {{ip}}`, which runs no Nmap scripts. This is the default. |
| `--scripts none` | Runs nothing, and lists the open ports. |
| `--scripts custom` | Runs your own scripts. |
| `--scripts list` | Shows which scripts `custom` would run, and why. Does not scan. |
| [`--nse vuln`](nse.md) | Runs Nmap with the NSE scripts you choose, instead of the default Nmap call. |

The "default" in `--scripts default` is RustScan's default, and not the set of
scripts that Nmap calls `default`:

| You want | Use |
| :--- | :--- |
| Nmap on the open ports, without scripts | Nothing, or `--scripts default` |
| Nmap with its default scripts | `--nse default`, or `-- -sC` |
| Nmap with the scripts you choose | `--nse 'vuln and safe'`, for example |

Without Nmap, `--scripts default` warns you and lists the open ports. `--nse` is
an error then.

Everything after `--` is added to the end of the command, for Nmap as well as
for your own scripts. Placeholders work there too, for example to save a report
for each host:

```sh
rustscan -a 10.0.0.0/24 -- -sCV -oN 'report-{{ip}}.txt'
```

With `--greppable`, scripts never run. With [`--proxy`](proxies.md), they only
run if you add `--scripts default` or `--scripts custom`, because they connect
directly and not through the proxy.

## Your first script

1. Create the config `~/.rustscan_scripts.toml`. It selects scripts by tag:

   ```toml
   tags = ["mine"]
   ```

2. Create the folder `~/.rustscan_scripts`, and in it the script `hello.sh`:

   ```sh
   #!/bin/sh
   #tags = ["mine"]
   #call_format = "sh {{script}} {{ip}} {{port}}"

   echo "Hello $1, your open ports are $2"
   ```

3. Check that it is selected, then scan:

   ```console
   $ rustscan --scripts list
   $ rustscan -a 127.0.0.1 --scripts custom
   Open 127.0.0.1:22
   Open 127.0.0.1:80
   [~] Starting Script(s) on 127.0.0.1
   [>] Running script "sh /home/you/.rustscan_scripts/hello.sh 127.0.0.1 22,80" on ip 127.0.0.1
   Depending on the complexity of the script, results may take some time to appear.
   [~] Hello 127.0.0.1, your open ports are 22,80
   ```

Scripts run with your rights, so only put scripts in the folder that you trust.

## The script config

RustScan reads `~/.rustscan_scripts.toml`, or the file given with
`--scripts-config FILE`.

| Key | Meaning |
| :--- | :--- |
| `tags` | A script is selected if it has all of these tags. It may have more. `[]` selects every script that has tags. Without this key, nothing is selected. |
| `ports` | Leaves out scripts that are for other ports only. Scripts that don't name a port stay selected. Example: `["80", "8000-8100"]` |
| `directory` | The folder with the scripts, instead of `~/.rustscan_scripts`. It can start with `~/`. |

This file is only for selecting scripts. The command line options on this page
can be set in RustScan's own config file, as `scripts`, `scripts_config`,
`scripts_parallel`, `scripts_timeout`, `scripts_output` and `host_group`.

## The script header

The header is made of comments at the top of the script, with one
[TOML](https://toml.io) setting per line. It starts at the first comment that
sets one of the keys below, and ends at the first line that is not a comment.
Only empty lines and other comments can be above it, apart from the first line
of the file, which can be anything.

Comments can start with `#`, `--`, `//`, `::` or `rem`.

| Key | Meaning |
| :--- | :--- |
| `call_format` | The command to run, with [placeholders](#placeholders). Required. |
| `tags` | A list of tags, for the script config to select. |
| `port` | Run only if one of these ports is open: `"80"`, `"80,443"` or `"8000-8100"`. `ports` and `trigger_port` mean the same. |
| `services` | Like `port`, but with names: `["http", "https"]`. |
| `ports_separator` | What to put between ports. `","` by default. |
| `timeout` | Stop the script after this many seconds. `0` means never. |
| `developer` | Who wrote it. Not used. |

A script with both `port` and `services` runs if any of them is open. A script
with neither runs on every host with an open port.

`services` stands for the ports a service usually listens on. RustScan does not
check what is really there, so a web server on port 9999 is not `http`. The
names are in [`services.rs`](../src/scripts/services.rs).

The command runs in `sh`, or in `cmd.exe` on Windows, so pipes and redirection
work. The file with the header does not have to be a script. This one only calls
another program:

```sh
# Nmap's version detection, for web servers only.
#tags = ["web"]
#services = ["http", "https"]
#call_format = "nmap -sV -p {{port}} {{ip}}"
```

## Placeholders

| Placeholder | Value | Example |
| :--- | :--- | :--- |
| `{{script}}` | Full path of the script, quoted if needed | `/home/you/.rustscan_scripts/a.py` |
| `{{ip}}` | Address of the host | `192.0.2.7` |
| `{{ipversion}}` | `4` or `6` | `4` |
| `{{hostname}}` | The host name you gave RustScan, or the address if you gave none | `example.com` |
| `{{ports}}` | The open ports the script is for. `{{port}}` means the same. | `80,443` |
| `{{each_port}}` | One of those ports. The script runs once for each. | `80` |
| `{{service}}` | Usual service on `{{each_port}}`, or on each of `{{ports}}`. `unknown` if there is none. | `http` |
| `{{open_port_count}}` | Number of open ports on the host, including those the script is not for | `3` |

A `call_format` with any other placeholder is an error.

## When scripts run

Scripts start on a host as soon as all its ports are scanned, while RustScan
goes on with the next hosts.

- `--scripts-parallel N` sets on how many hosts scripts run at the same time.
  The default is 4. On one host, scripts run one after another, sorted by file
  name.
- `--host-group N` sets how many hosts are scanned at a time. With fewer hosts,
  the first scripts start sooner, but each host gets more connections at once.
  If scripts are going to run, the default is one host for every 256
  connections of the batch size, which is 18 hosts for a batch size of 4500.
  `--host-group 0` scans all hosts together. That is also the default with
  `--interval`, or if no scripts run.

## Time limits

There is no time limit unless you set one. `--scripts-timeout SECONDS` sets it
for all scripts. A `timeout` in the header of a script goes before that.

For the default Nmap call and `--nse`, it is the limit for each of Nmap's own
scripts, and not for Nmap as a whole. See
[Nmap's NSE scripts](nse.md#scripts-that-take-too-long).

RustScan stops the script and the programs it started, and keeps what was
printed until then.

## JSON output

This is for the results of scripts. To save only the ports that RustScan finds, see
[Saving the results](saving-results.md).

With `--scripts-output json`, RustScan prints one JSON object per line for each
host with open ports, as soon as its scripts are done. It prints nothing else to
stdout. Scripts that are skipped because of a broken header are named on stderr.

```sh
rustscan -a 192.0.2.7 --scripts custom --scripts-output json | jq .
```

```json
{
  "ip": "192.0.2.7",
  "hostname": null,
  "open_ports": [22, 80],
  "scripts": [
    {
      "script": "http_title.py",
      "command": "python3 /home/you/.rustscan_scripts/http_title.py 192.0.2.7 80",
      "ports": [80],
      "exit_code": 0,
      "timed_out": false,
      "duration_ms": 127,
      "stdout": "192.0.2.7 port 80: 200 'Welcome'\n",
      "stderr": "",
      "error": null
    }
  ]
}
```

- `hostname` is `null` if you gave an address.
- `exit_code` is `null` if the script was stopped or did not start. `error` then
  says why. It is also set if the exit code is not 0.
- With `--closed` there is also a list `closed_ports`, and hosts that only have
  closed ports are listed too.
- With `--scripts none`, `scripts` is empty.
- For the default Nmap call and `--nse`, there is also a list
  [`nse`](nse.md#json-output) with the result of each NSE script, and `stdout` is
  Nmap's XML output. Your own `-oX` or `-oA` after `--` still
  [writes its files](exporting-nmap-reports.md#together-with-json-output).

## Examples

These are in [`examples/scripts`](../examples/scripts). To try them, copy them
to `~/.rustscan_scripts` and set `tags = ["example"]` in the script config.

| Script | Language | What it does |
| :--- | :--- | :--- |
| [`http_title.py`](../examples/scripts/http_title.py) | Python | Prints the status and title of web pages |
| [`banner.sh`](../examples/scripts/banner.sh) | Shell (bash) | Prints the first line that SSH, FTP and SMTP servers send |
| [`redis_open.pl`](../examples/scripts/redis_open.pl) | Perl | Finds Redis servers without a password |

This is the Perl one:

```perl
#!/usr/bin/env perl
#tags = ["redis", "example"]
#services = ["redis"]
#call_format = "perl {{script}} {{ip}} {{each_port}}"

# Finds Redis servers that answer without a password.
use strict;
use warnings;
use IO::Socket::IP;

my ($ip, $port) = @ARGV;
my $socket = IO::Socket::IP->new(PeerHost => $ip, PeerPort => $port, Timeout => 5)
    or die "$ip port $port: $@\n";

print $socket "PING\r\n";
my $answer = <$socket> // "";
$answer =~ s/\s+$//;
print "$ip port $port: ", $answer eq "+PONG" ? "open to everyone" : "protected ($answer)", "\n";
```

## Windows

- The config is `C:\Users\you\.rustscan_scripts.toml` and the scripts go in
  `C:\Users\you\.rustscan_scripts`.
- Write paths in the config in single quotes, because TOML reads a backslash in
  double quotes as the start of an escape: `directory = 'D:\my scripts'`.
- A `call_format` that starts with `python3` or `python` works with the Python
  from python.org too, which has no `python3.exe`. RustScan uses the `py`
  launcher if it has to.
- For a PowerShell script, use
  `call_format = "powershell -ExecutionPolicy Bypass -File {{script}} {{ip}} {{port}}"`.
- For a batch file, write the header like this:

  ```bat
  @echo off
  :: tags = ["mine"]
  :: call_format = "{{script}} {{ip}} {{port}}"

  echo Hello %1, your open ports are %2
  ```

  `cmd.exe` splits arguments at commas as well as spaces. Use `%*`, or
  `{{each_port}}`, if there can be more than one port.

## If a script does not run

`rustscan --scripts list` shows every file in the folder and why it is left out:

```text
Config: /home/you/.rustscan_scripts.toml
Folder: /home/you/.rustscan_scripts
Selected: scripts with the tag example

Will run with --scripts custom:
  http_title.py
    when: open: http (port 80,8000,8008,8080,8888)
    command: python3 {{script}} {{hostname}} {{each_port}}

Will not run:
  hello.sh: it does not have the tag example
  notes.txt: it has no script header
  old.py: its header is invalid: line 2: invalid type: string "http", expected a sequence (the header is `key = value` lines, up to the first line that is not a comment)
```

`RUST_LOG=debug rustscan ...` also prints the exact commands.
