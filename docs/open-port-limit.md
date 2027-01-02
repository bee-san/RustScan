# Stop on a host that answers on every port

Some firewalls, load balancers and "catch-all" hosts answer on every port, so
a port scan of them finds 65,535 open ports and everything else says those
ports are open. With `--max-open-ports-per-host`, RustScan stops scanning a
host once it has found that many open ports on it and goes on with the other
hosts:

```sh
rustscan -a 192.168.1.0/24 --max-open-ports-per-host 100
```

- [Off by default](#off-by-default)
- [What a stopped host looks like](#what-a-stopped-host-looks-like)
- [Why 100](#why-100)
- [The message at the end](#the-message-at-the-end)
- [In the output formats](#in-the-output-formats)
- [The count stops at the limit](#the-count-stops-at-the-limit)
- [Scripts, Nmap and nuclei](#scripts-nmap-and-nuclei)
- [With other options](#with-other-options)
- [In the config file](#in-the-config-file)
- [Limits](#limits)

## Off by default

Without `--max-open-ports-per-host` every port is scanned on every host, as
before. The option is for the scan of a network where some hosts are like
this: a host with a few open ports is scanned to the end, so the option only
cuts off the ones that would fill the scan with ports that are probably made
up.

## What a stopped host looks like

When a host reaches the limit:

- no more of its ports are **started**;
- the connections to it that are already on their way are **dropped**, and no
  more tries are made for them;
- the open ports that were found before that **stay** in the results;
- the other hosts go on, each with its own count.

A host that has fewer open ports than the limit is scanned completely, as
always. The count is of open ports: closed ports (`--closed`) and ports that
did not answer (filtered, timed out) do not count towards it.

A host that reached the limit is marked as stopped: it says so in the text
output, in `--greppable` and `--host-port` as a warning on stderr, and in the
formats for other programs as a record of its own (below).

## Why 100

A normal server has a handful of open ports: SSH, maybe DNS, a database, a web
server, a load balancer. Even a busy machine stays in the tens. A firewall that
answers on every port reaches 100 on the first 100 ports of the scan, so the
limit ends its scan almost at once.

100 is the number to try; anything from 20 to a few hundred works. A limit
below 10 can stop a real host that happens to run a lot of services, so leave
room. The limit is a guess about what a regular host looks like: a host with
more open ports than the limit is treated like the firewall, its ports found so
far kept.

## The message at the end

RustScan says which hosts were stopped and why:

```text
1 of 3 hosts was stopped after 100 open ports, probably a firewall that answers on all ports: 192.168.1.5
```

When more than ten hosts were stopped, the message names the first ten and
counts the rest (`and 54 more`). When no host reached the limit, a line says
that too (`Open-port limit: no host reached 100 open ports.`). With
`--greppable`, `--host-port` or a format on stdout, the message is a warning on
stderr, so stdout stays for the program that reads it.

## In the output formats

The [output formats](saving-results.md) have a record for a host that was
stopped, in addition to the ports it found:

```json
{"ip":"192.168.1.5","hostnames":[],"port":22,"protocol":"tcp","state":"open","time":"2027-01-01T07:00:00.000Z"}
{"ip":"192.168.1.5","hostnames":[],"state":"stopped","stopped_after":100,"time":"2027-01-01T07:00:00.000Z"}
```

`state: "stopped"` means "the scan of this host stopped after `stopped_after`
open ports; it probably answers on every port", and `stopped_after` is how many
open ports were found when it stopped. Its `open_ports` are only the ones found
before it stopped. In CSV the option adds the last column, `stopped_after`. In
XML the host gets `<hostscript><script id="stopped" output="stopped after 100
open ports, probably a firewall that answers on all ports"/></hostscript>`, and
the summary in `<finished>` counts them: `... , 1 stopped after 100 open ports`.
The scripts JSON output adds `"stopped": true` to the host (`--scripts-output
json`).

When stdout is a format, a host's record comes before its ports; in a file it
comes right after the host's ports, in address order.

## The count stops at the limit

The answer that reaches the limit stops the host at once: every connection to
it that is still in flight is dropped, and an answer that was on its way is
not counted. A stopped host therefore has exactly the number of open ports the
limit says, which is its `stopped_after`, the count in the message and the
number of ports in its `open_ports`. There is no overshoot, also with many
hosts at a time: the lab found exactly 50 open ports with a limit of 50 at
batches of 100, 1,000 and 4,500, and exactly 100 with a limit of 100 over the
whole port space at batch 4,500.

A port that was in flight when the host was stopped is not in the results,
even if it would have answered: the host is treated as lying, so its answers
after the stop are of no use. With `--host-group` each host keeps its own
count across the groups, and stopping one host leaves the others in the batch
alone.

## Scripts, Nmap and nuclei

Nothing runs on a host that was stopped: no script, no Nmap, no NSE script and
no nuclei. The ports found there are probably made up, and a script would only
report on ports that do not exist. A stopped host is still in the scripts JSON
output, with its `open_ports` and no scripts, so a program that reads it knows
it was cut off. The text output says so when it would have run scripts:

```text
No scripts run on 192.168.1.5: the scan stopped there after too many open ports.
```

The other hosts get their scripts as usual. `--scripts list` and `--nse list`
are unaffected: they scan nothing.

## With other options

| Option | With `--max-open-ports-per-host` |
| :--- | :--- |
| `-p`, `-r`, `-e`, `--top` | Works. The limit is a count of open ports, whatever ports are scanned. |
| `--udp` | Works. An answering UDP port is an open port, and counts. |
| `--scan-type syn` | Works. The SYN scan stops a host at the same limit, and its probes in flight are dropped. |
| `--proxy` | Works. The connections through the proxy are dropped with the rest. |
| `--adaptive` | Works. The host's tries that are waiting for their next try are dropped too, and its timing learns of it. |
| `--tries` | Works. A retry of a stopped host's port does not happen. |
| `--closed` | Works. Closed ports are reported as they were found and do not count towards the limit. |
| `--host-group` | Works. Each host keeps its own count across the groups. |
| `--stop-after` | Works. `--stop-after` counts the open ports of the whole scan: when it is reached first, the scan ends. One port can reach both; the scan then ends and the host is reported as stopped. |
| `--greppable`, `--host-port`, the output formats | Work. Warnings go to stderr; the formats have the records described above. |
| `--scripts`, `--nse`, `--nuclei` | Work. Nothing runs on a stopped host, scripts on the other hosts go on. |
| `--tui` | Error: the interactive mode has no room for the message and the stopped hosts. |
| `--host-discovery` | Works. Only hosts that discovery found are scanned and counted. |
| `--list-hosts`, `--list-cdn` | Do not scan, so the option has nothing to stop. It is ignored with them. |
| `--cdn-http-only` | Works. A CDN address is scanned on two ports only and cannot reach the limit. |
| `rustscan-mcp` | Supported: the `scan` tool takes `max_open_ports_per_host`, and its report lists `stopped_hosts`. See [MCP server](mcp.md). |
| `--shard` | Works. Where the addresses are split, one host's ports are in one shard and the limit is exact. Where the ports are split across shards, each shard counts its own open ports for the host. See [Split a scan over machines](sharding.md). |

## In the config file

```toml
max_open_ports_per_host = 100
```

The command line wins over the config file. On the command line the value is a
positive number; `0` is refused.

## Limits

- A host with more open ports than the limit, but real, is cut off too. Its
  ports that were found stay; the rest are not scanned. Raise the limit for
  such a network, or leave the option off.
- The limit is per host and per scan run: with `--host-group` a host keeps its
  count across the groups, but a script that calls RustScan again starts fresh.
- All connections of a host that were open at the time are closed from this
  side: the host may see connections that are reset shortly after they were
  accepted.
- The option only stops scanning; it does not tell a firewall that answers on
  every port from a real host that answers on many ports.
- The stopped host's list of ports is what was found before the stop, not what the host answers: see [The count stops at the limit](#the-count-stops-at-the-limit).
