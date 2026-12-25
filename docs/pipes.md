# RustScan between other programs

RustScan can take its targets from one program and give the open ports to the
next one:

```sh
cat hosts.txt | rustscan --host-port -p 80,443,8000-8090 | httpx
```

## Targets in

```sh
cat hosts.txt | rustscan          # Something is piped in, and there is no -a
rustscan < hosts.txt              # The same with a file
cat hosts.txt | rustscan -a -     # Always reads stdin
cat hosts.txt | rustscan -a -,192.0.2.7
```

Write one target on each line: an IP address, a CIDR block or a host name.
Empty lines are skipped, and so is everything from a `#` to the end of the line.

```text
# Web servers
192.0.2.10
192.0.2.16/28     # the new ones
2001:db8::7
www.example.com
```

A line that can't be scanned, such as a name that doesn't exist, gives a warning.
The other lines are still scanned. If there is no target at all, RustScan ends
with an error and exit code 1.

Good to know:

- **The scan starts when the list is complete.** RustScan reads all of stdin and
  looks up all names first.
- **With `-a`, stdin is only read for `-`.** The same goes for `addresses` in the
  config file. So `cat hosts.txt | rustscan` scans the addresses from the config
  file if there are any; use `-a -` to scan the list.
- **Without `-a`, RustScan does not wait for ever.** Some programs start others
  with a pipe that they never use. If nothing arrives within 60 seconds,
  RustScan ends with an error. If the program before it needs longer until its
  first line, use `-a -`, which waits for as long as it takes.
- **In cron jobs, systemd services and containers** there is usually nothing on
  stdin, and RustScan does not wait for it.
- **Docker** only passes stdin on with `-i`:
  `cat hosts.txt | docker run -i --rm rustscan/rustscan -a - --host-port`
- `--tui` needs stdin for the keyboard and does not work with `-a -`. The MCP
  server does not take targets from stdin either.

## Ports out

`--host-port` prints each open port as soon as it is found, and nothing else:

```console
$ rustscan --host-port -p 22,443 -a 192.0.2.10,2001:db8::7,www.example.com
192.0.2.10:22
www.example.com:443
[2001:db8::7]:443
```

Warnings and errors go to stderr. You can also set `host_port = true` in the
config file.

**Hosts are printed the way you gave them**, because the next program often needs
the name, for example to get the right website from a server that has several.

- A name is printed as that name, an address or CIDR block as addresses.
- If two names have the same address, it is scanned once, and each open port is
  printed for both names.
- If you give a name and also its address, alone or in a CIDR block, you get a
  line for each of them.

To see which address a name has, use [`--output-json -`](saving-results.md), which
prints both.

The order of the lines is the order in which the ports were found. Add `| sort`
if you need another one.

### With other options

| Option | With `--host-port` |
| :--- | :--- |
| `--scan-type syn`, `--proxy`, `--adaptive`, `--stop-after`, `--interval` | Work as usual. |
| `--udp` | Works. The lines look the same as for TCP. |
| `--output-json`, `--output-csv`, `--output-xml` | Works with a file. Error with `-`, because both print. |
| `--greppable`, `--scripts-output`, `--closed`, `--tui` | Error, because they print something else. |
| `--nse`, `--scripts default`, `--scripts custom`, arguments after `--` | Error, because no scripts run, and neither does Nmap. |

If one of these is on the command line and the other one in the config file, the
command line wins.

### Ending early

If the next program ends, as in `rustscan --host-port ... | head -1`, RustScan
ends without an error when it finds the next port. To end the scan right after
the first open port, use `--stop-after 1`.
