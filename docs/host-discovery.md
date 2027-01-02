# Finding the hosts that are up first

On a big network most addresses are not switched on, and scanning all 65,535
ports of each of them is mostly waiting. With `--host-discovery` RustScan first
asks each address whether anything is there, and scans only the hosts that
answer:

```sh
rustscan -a 10.0.0.0/16 --host-discovery
```

- [Off by default](#off-by-default)
- [What counts as an answer](#what-counts-as-an-answer)
- [Choosing the probe ports](#choosing-the-probe-ports)
- [Listing the hosts](#listing-the-hosts)
- [The hosts that were skipped](#the-hosts-that-were-skipped)
- [Time, and when this does not help](#time-and-when-this-does-not-help)
- [Errors that are ours](#errors-that-are-ours)
- [With other options](#with-other-options)
- [Limits](#limits)

## Off by default

A host behind a firewall that drops the probes looks dead, and gets skipped.
So the option is off unless you ask for it, and without it a scan does exactly
what it did before: every address is scanned.

## What counts as an answer

For each address:

1. **ICMP echo**, where this system lets RustScan send it: on Linux, when the
   process may open an ICMP socket (as root, or as a user in the range of
   `/proc/sys/net/ipv4/ping_group_range`). An echo reply proves that the host
   is up. Other systems use the TCP probes only.
2. **TCP connections** to the probe ports (below). An **open** port proves that
   the host is up, and so does a **refused** connection: the host answered with
   a reset. A probe that gets no answer within `--timeout` (1,500 ms by
   default) proves nothing.

A host that has answered is not probed again: the later probe ports are tried
only on the addresses that have not.

ARP is not probed on the local network. It needs a different raw socket on
every system, and only reaches this network's own addresses; ICMP echo reaches
as far as TCP does. A host that answers ARP but drops every packet still looks
dead here.

The ports that a probe finds open are kept: if they are in the ports you scan,
they are in the results like any other open port, once.

## Choosing the probe ports

The probes connect to `22`, `80` and `443` unless you name others:

```sh
rustscan -a 10.0.0.0/16 --host-discovery --discovery-ports 80,8080,3389
```

`--discovery-ports` takes the same text as `-p`: ports, ranges, or both. It
needs `--host-discovery` or `--list-hosts`, and is an error without them. In the
config file it is `discovery_ports`, and the command line wins:

```toml
host_discovery = true
discovery_ports = [22, 80, 443]
```

Fewer probe ports cost fewer timeouts on hosts that never answer. A port that
something listens on is the cheapest proof, so a port many hosts run (80, 443,
22, 445, 3389) is a good first choice.

## Listing the hosts

`--list-hosts` prints the hosts that answer, one on each line, and scans
nothing:

```sh
rustscan -a 10.0.0.0/24 --list-hosts
```

```text
10.0.0.1
10.0.0.17
gateway.example.com
```

An address given by name is printed with that name. The probes are the same as
with `--host-discovery`, and `--discovery-ports` and `--host-discovery` work
with it. Other options that would scan or print results (ports, scripts, the
output formats, `--closed`, `--host-port`, `--tui`) are an error, because they
would do nothing. Only the hosts that answered are on stdout: nothing was
skipped, because nothing else was to be done. Warnings go to stderr.

## The hosts that were skipped

At the end of the scan, RustScan says how many hosts were skipped and names
them, in the text output and as a warning on stderr with `--greppable` and the
output formats:

```text
1 of 64 hosts did not answer the host discovery probes, so they were not scanned: 10.0.0.53
```

When there are more than ten, the message names the first ten and counts the
rest (`and 54 more`).

The output formats have a record for each host as a whole too: one for each
host that was skipped, and one for each host that answered but had no open
port to report. It is the same record in every format (see
[Saving the results](saving-results.md#hosts-without-ports)):

```json
{"ip":"10.0.0.53","hostnames":[],"state":"skipped","time":"2026-12-31T22:31:00.000Z"}
```

## Time, and when this does not help

A dead address costs up to one `--timeout` for each probe port, plus one for
the ICMP echo where it runs. With the defaults that is about 6 seconds for
every dead address that never answers anything. Live hosts cost a round trip.
So it pays when the scan of a host is much bigger than the probes: a network
with many dead addresses, or a large port range, or both.

It does not help, and costs a little, when:

- every address is up;
- the port range is as small as the probe ports (`-p 80` scans what the probes
  already asked);
- the hosts are behind a firewall that drops the probes, which skips hosts you
  wanted.

When the scan does not need it, leave it off. Otherwise run it once and then
scan the list it gives you:

```sh
rustscan -a 10.0.0.0/16 --list-hosts > up.txt
rustscan -a - -p 1-65535 < up.txt
```

A TCP probe opens a connection to a port. Firewalls and logs see it, as they do
a port scan.

## Errors that are ours

Some failures say nothing about the hosts, and host discovery stops with an
error rather than skipping them:

- **The network is unreachable** for an address (no route): the hosts of that
  network would all look dead. A broadcast address of a network this computer
  is on (a CIDR block has one in it) is not that: it is skipped like a dead
  address.
- **Too many open files**: raise the limit with `--ulimit` or lower
  `--batch-size`.
- Any other failure to open a probe socket.

## With other options

| Option | With `--host-discovery` |
| :--- | :--- |
| `-p`, `-r`, `-e`, `--top` | Works. The probes are separate from the ports scanned. |
| `--udp`, `--scan-type syn`, `--adaptive`, `--closed`, `--host-port`, the output formats, `--scripts`, `--nse`, `--`, `--scripts-output`, `--stop-after`, `--interval` | Works. The probes are TCP connections; `--adaptive` changes the timeout after discovery, not its probes. |
| `--proxy` | Error: probes would go through the proxy, which cannot tell a dead host from a blocked one. |
| `--tui` | Error: the interactive mode has no place to say which hosts were skipped. `--accessible` turns the interactive mode off, and then it works. |
| `--shard` | Works. Each shard probes only the addresses it scans. See [Split a scan over machines](sharding.md). |

`rustscan-mcp` has `host_discovery` and `discovery_ports`, and returns the
skipped hosts in `skipped_hosts`.

## Limits

- On systems other than Linux there are no ICMP probes: only the TCP probes
  decide, so a host that answers ICMP but refuses or drops every probe port is
  skipped.
- On Windows a refused connection is reported later than on other systems
  (about two seconds in practice), so with the default `--timeout` a host whose
  probe ports are all closed looks dead there: raise `--timeout` (for example
  `--timeout 3000`) or name a port that is likely open with `--discovery-ports`.
- A host whose ports are all filtered by a firewall looks dead, unless it
  answers ICMP and the probes may use it.
- The probes are sent before the scan starts, all at once, each batch of them
  as big as `--batch-size`.
