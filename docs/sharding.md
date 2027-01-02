# Split a scan over several machines

`--shard INDEX/TOTAL` scans one shard of a scan. Several machines run the same
command with different shards and don't have to talk to each other; together
their results cover every address and port **exactly once**.

```sh
# On each of four machines, with the same targets and port options:
rustscan -a 192.168.1.0/24 --output-json shard-1.jsonl --shard 1/4
rustscan -a 192.168.1.0/24 --output-json shard-2.jsonl --shard 2/4
rustscan -a 192.168.1.0/24 --output-json shard-3.jsonl --shard 3/4
rustscan -a 192.168.1.0/24 --output-json shard-4.jsonl --shard 4/4
```

`INDEX` is counted from 1 and goes up to `TOTAL`. `0/4`, `5/4` and `1/0` are
refused with an error before anything is scanned. `1/1` scans everything, the
same as no `--shard`.

- [What is split](#what-is-split)
- [How a shard is worked out](#how-a-shard-is-worked-out)
- [Excluded addresses and ports](#excluded-addresses-and-ports)
- [Host names and DNS](#host-names-and-dns)
- [Joining the results](#joining-the-results)
- [With other options](#with-other-options)
- [In the config file](#in-the-config-file)
- [Limits](#limits)

## What is split

What a shard gets depends on how many addresses the scan covers:

- **At least as many addresses as shards** (for example a `/24` over 4
  shards): each shard scans **whole addresses**, on every port. Shard 1 gets
  64 of the 256 addresses, all 65,535 ports of each.
- **Fewer addresses than shards** (for example one host with 65,535 ports
  over 4 shards): every shard scans every address, on **its share of the
  ports**. Shard 1 scans the host on 16,384 ports, shard 2 on 16,384, shard 3
  on 16,384 and shard 4 on 16,383.

Splitting by address while there are enough keeps one host's open ports in
one shard, so Nmap, the scripts, host discovery and `--max-open-ports-per-host`
see each host whole, as they would in a scan without `--shard`: a script runs
once per host on all its open ports, and the open-port limit counts all of
them. Splitting the ports when there are fewer addresses is what makes a
single host with 65,535 ports possible to share out.

The message at the start says which case this shard is:

```text
[~] Shard 1 of 4: 64 of 256 addresses, 65535 ports each.
[~] Shard 1 of 4: the address, on 16384 of 65535 ports.
```

With `--greppable`, `--host-port` or a format on stdout this message is not
printed, so stdout holds only the results.

## How a shard is worked out

Nothing is random or hashed, and nothing depends on the machine:

- **Addresses** are sorted by value (IPv4 addresses first, then IPv6) and
  dealt out in turn: shard 1 gets the 1st, (TOTAL+1)th, (2·TOTAL+1)th, ... and
  shard 2 the 2nd, (TOTAL+2)th, and so on. With 12 addresses over 4 shards,
  shard 1 gets the 1st, 5th and 9th address of the sorted list.
- **Ports** are sorted by number and dealt out the same way: shard 1 gets the
  1st, 5th, 9th, ... port of the sorted port list. Over all 65,535 ports in 4
  shards, shard 1 gets 1, 5, 9, ... 65533.

So the split depends only on which addresses and which ports the scan covers,
not on:

- the order of the targets on the command line, in a file or on stdin;
- the order of the ports, or the ranges they were written as;
- `--scan-order random`: the random order changes the order a shard scans its
  ports in, not which shard a port belongs to;
- the machine, the operating system or the version of RustScan or of any
  library. There is no hash function in it to change under you.

Every machine must be given the **same targets and the same port options**
(including `-x`, `-e` and `--top`), or the lists they cut up differ: a port or
address can then be scanned by two shards or by none.

## Excluded addresses and ports

`-x`/`--exclude-addresses` and `-e`/`--exclude-ports` are taken out **before**
the split. A port left out with `-e` is not one of the port positions the
shards are cut from, so the shards share the remaining ports evenly, e.g.
1-65535 without 22 over 4 shards gives shard 1 16,384 ports and shard 4
16,383, and no shard tries port 22. The same for addresses.

## Host names and DNS

The split is made from the **addresses to scan**, after host names are
resolved and the excluded ones are removed. Two things follow:

- A host name that resolves on two machines to different addresses, or to a
  different number of addresses, changes the address list those machines cut
  up. Pairs can then be skipped or scanned twice. Give numeric addresses, or
  make sure every machine gets the same answer for each name (same resolver,
  `--resolver`, or resolve once and pass the addresses). A CNAME or round-robin
  DNS answer that changes between the machines' runs is the same problem.
- `--host-discovery` probes only the addresses in the shard's list: where
  addresses are split, each address is probed on one machine; where ports are
  split, every machine probes every address.

## Joining the results

No pair is in two shards and none is in no shard, so joining is putting the
files together. Name them so that they sort in shard order (`shard-1`, ...).

JSON lines (see [Saving the results](saving-results.md)):

```sh
cat shard-*.jsonl | jq -s -c 'sort_by(.ip, .port)[]' > scan.jsonl
```

CSV: every file starts with the header line, so keep one of them:

```sh
awk 'FNR == 1 && NR != 1 { next } 1' shard-*.csv > scan.csv
```

XML: each file is an `nmaprun` document of its own; merge the hosts by their
address, adding the ports of the hosts that appear in more than one file (a
host's ports are split between shards only when there were fewer addresses
than shards):

```sh
python3 merge-xml.py shard-*.xml > scan.xml
```

```python
# merge-xml.py: joins the XML files of a split scan. For ports that were
# split, a host is in several files; its <port> elements are put together.
import sys
import xml.etree.ElementTree as ET

runs = [ET.parse(name).getroot() for name in sys.argv[1:]]
out = ET.Element("nmaprun", runs[0].attrib)
hosts = {}
for run in runs:
    for host in run.findall("host"):
        addr = host.find("address").get("addr")
        kept = hosts.get(addr)
        if kept is None:
            hosts[addr] = host
            out.append(host)
            continue
        ports = kept.find("ports")
        if ports is None:
            ports = ET.SubElement(kept, "ports")
        ports.extend(host.findall("ports/port"))
        for script in host.findall("hostscript/script"):
            scripts = kept.find("hostscript")
            if scripts is None:
                scripts = ET.SubElement(kept, "hostscript")
            scripts.append(script)
ET.ElementTree(out).write(sys.stdout.buffer, encoding="utf-8", xml_declaration=True)
```

The merged files don't say which shard a result came from; the shards are
meant to be the same scan. If you need that, keep the per-shard files.

With `--scan-order random` the ports of a host are in each shard's file in
that shard's random order; joined JSON sorted as above is in address and port
order either way.

## With other options

| Option | With `--shard` |
| :--- | :--- |
| `-p`, `-r`, `-e`, `--top` | Works. The shards share the ports that are left after exclusions. |
| `-x`, `--exclude-addresses` | Works. The shards share the addresses that are left after exclusions. |
| `--udp` | Works. UDP ports are shared out the same way. |
| `--scan-type syn` | Works. A shard uses SYN probes as the whole scan would. |
| `--proxy` | Works. Each shard scans its share through the proxy. |
| `--adaptive` | Works. Each shard adapts to its own targets. |
| `--greppable`, `--host-port`, `--output-json`, `--output-csv`, `--output-xml` | Work. Stdout holds only this shard's results; the shard message is not printed then. |
| `--scripts`, `--nse`, `--nuclei` | Work. Where addresses are split, a host's scripts run whole, as in a scan without `--shard`; where ports are split, each shard runs them on the ports it found, so a host's scripts run once per shard on part of its ports. |
| `--host-discovery` | Works. Each shard probes the addresses in its list: its own addresses where addresses are split, every address where ports are split (see [Host names and DNS](#host-names-and-dns)). |
| `--cdn-http-only` | Works. Where addresses are split, a CDN address is in one shard; where ports are split, only the shards that have port 80 or 443 scan a CDN address. |
| `--max-open-ports-per-host` | Works. Where addresses are split, a host's open ports are one shard's, so the limit is exact as without `--shard`. Where ports are split, each shard counts the open ports it finds on its ports, so a host can be stopped at the limit in each shard. |
| `--stop-after` | Counts the open ports this shard finds: the whole scan can find up to TOTAL times as many before the shards stop. |
| `--closed`, `--interval`, `--tries`, `--timeout`, `--batch-size`, `--host-group`, `--scripts-*` | Work, per shard. |
| `--tui` | Error: the interactive mode has no room for the shard message. `--accessible` turns it off and the scan works. |
| `--list-hosts`, `--list-cdn` | Error: they scan nothing, so there is nothing to split. |
| `rustscan-mcp` | Supported: the `scan` tool takes `shard`, such as `"1/4"`, and its `options.shard` says what it ran. See [MCP server](mcp.md). |

## In the config file

```toml
shard = "1/4"
```

The command line wins over the config file. A bad value in the config file is
refused like one on the command line.

## Limits

- **The shards must agree on the targets and ports.** Same targets, same
  resolver answers, same `-p`/`-r`/`-e`/`-x`/`--top`, same CDN ranges. A
  machine with a different list splits a different scan.
- **Nothing checks that every shard ran.** If shard 3 never ran, its addresses
  or ports are missing from the joined results and nothing says so.
- **Ports split: scripts and the open-port limit see part of a host.** A
  script that needs all of a host's port context, or one that runs once per
  host, runs once per shard. Use enough addresses and shards so that addresses
  are split, or run the scripts after joining with Nmap.
- **Ports split: `--max-open-ports-per-host` is per shard**, as above.
- **`--stop-after` is per shard.** It doesn't stop the other machines.
- **Host discovery probes the addresses of the shard's list**, so a name that
  resolves differently changes the partition (see [Host names and
  DNS](#host-names-and-dns)); and where ports are split, every shard probes
  every address.
- **A shard with nothing to scan** (more shards than addresses after
  exclusions, and fewer ports than shards) scans nothing and finds nothing.
- **Joining is yours**: RustScan writes each shard's results separately. See
  [Joining the results](#joining-the-results).
