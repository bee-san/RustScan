# Only 80 and 443 on CDN addresses

A site behind Cloudflare, Fastly or CloudFront is not served from the address
you look up: the address belongs to the CDN, and the ports that answer on it
are the CDN's, not the server's. Scanning all 65,535 ports of it mostly scans
Cloudflare. With `--cdn-http-only`, RustScan recognises those addresses from
the ranges the providers publish and scans only ports 80 and 443 on them:

```sh
rustscan -a hosts.txt --cdn-http-only
```

- [Off by default](#off-by-default)
- [Which addresses count](#which-addresses-count)
- [What is scanned on them](#what-is-scanned-on-them)
- [Saying which hosts were cut down](#saying-which-hosts-were-cut-down)
- [Listing which CDN an address is in](#listing-which-cdn-an-address-is-in)
- [Your own ranges](#your-own-ranges)
- [Refreshing the ranges](#refreshing-the-ranges)
- [With other options](#with-other-options)
- [Limits](#limits)

## Off by default

Without `--cdn-http-only` every address is scanned on every port, as before,
and no lookup is needed. A host can also be behind a CDN that is not in the
ranges, or behind a proxy that is not a CDN at all; the option only knows the
addresses in its lists.

## Which addresses count

The ranges come from the lists the providers publish themselves, are compiled
into RustScan with the date they were fetched, and are looked up in the binary:
a scan never uses the network for them.

| Name | Source |
| :--- | :--- |
| `cloudflare` | [Cloudflare's IP ranges](https://www.cloudflare.com/ips/) (`ips-v4`, `ips-v6`), the page Cloudflare calls the definitive source of its current ranges. |
| `fastly` | [Fastly's public IP list](https://api.fastly.com/public-ip-list), the list Fastly publishes for firewall rules. |
| `cloudfront` | AWS's [ip-ranges.json](https://ip-ranges.amazonaws.com/ip-ranges.json), the entries with `"service": "CLOUDFRONT"`. The ranges under `CLOUDFRONT_ORIGIN_FACING` are left out: those are the addresses CloudFront connects to your origin from, not addresses your visitors reach. |

Only these three services are in the list. **Not all of AWS, Google or Azure
counts**: normal servers live in their address space, and cutting every EC2
instance or GCE machine down to ports 80 and 443 would lose the ports you are
looking for. A provider is added only when it publishes a list of the addresses
of its CDN or WAF itself.

Both IPv4 and IPv6 are matched. A range covers its whole interval: a lookup
takes a binary search over the merged ranges, so thousands of addresses against
thousands of ranges cost milliseconds.

## What is scanned on them

Every address that is in one of the ranges is scanned on ports **80 and 443
only**; every other address is scanned on every port, as usual. The scan of the
two groups runs one after the other: the other addresses first, then the ones
behind a CDN on their two ports.

**If you name ports, the ports you named win, limited to 80 and 443.** Only the
ones of 80 and 443 that are in the ports you named are scanned on the CDN
addresses:

| Command | Ports on addresses not behind a CDN | Ports on addresses behind one |
| :--- | :--- | :--- |
| no `-p` / `-r` | 1 to 65535 | 80, 443 |
| `-p 22,80,443,8080` | 22, 80, 443, 8080 | 80, 443 |
| `-p 443` | 443 | 443 |
| `-r 1-100` | 1 to 100 | 80 |
| `-p 22,8080` | 22, 8080 | none: those addresses are not scanned |
| `-e 443` | 1 to 65535 without 443 | 80 |
| `--top` | the top ports from the config file | the ones of 80 and 443 in that list |

`--exclude-ports` applies first, so `-e 443` leaves port 80. When none of the
ports you named is 80 or 443, nothing is scanned on the addresses behind a CDN
and the warning at the end says so.

`--stop-after` counts over both groups: the other addresses are scanned first,
and the CDN addresses only while the count has not been reached. When the count
is reached in the first group, the CDN addresses are not scanned at all; they
still get their record, which says which CDN they are behind.

## Saying which hosts were cut down

At the end of the scan, RustScan says which hosts were cut down and why:

```text
2 of 3 hosts are behind a CDN or WAF, so only ports 80 and 443 were scanned on them: 203.0.113.10 (cloudflare), 203.0.113.11 (fastly)
```

When there are more than ten, the message names the first ten and counts the
rest (`and 54 more`). When no host is behind a CDN, a line says that too. With
`--greppable`, `--host-port` or a format on stdout, the message is a warning on
stderr, so stdout stays for the program that reads it.

The [output formats](saving-results.md) have a record for each such host, with
a state of its own, in addition to its ports:

```json
{"ip":"203.0.113.10","hostnames":["web.example"],"state":"limited","cdn":"cloudflare","time":"2027-01-01T07:00:00.000Z"}
```

`state: "limited"` means "behind a CDN or WAF; only ports 80 and 443 (of the
ports you named) were scanned on it", and `cdn` names the CDN or WAF. In CSV
the option adds the last column, `cdn`. In XML the host gets
`<hostscript><script id="cdn" output="cloudflare"/></hostscript>`, and a host
with nothing open on its two ports has `<status state="up"
reason="cdn-limited"/>` and an empty `<ports/>`. The summary in the XML counts
them: `... , 2 cut down by a CDN`. See [Saving the results](saving-results.md).

When stdout is a format, a host's record comes before its ports; in a file it
comes right after the host's ports, in address order.

## Listing which CDN an address is in

`--list-cdn` prints each address and the CDN or WAF it belongs to, one per
line, and scans nothing, so it makes no connections:

```sh
rustscan -a 203.0.113.10,203.0.113.20,web.example --list-cdn
```

```text
203.0.113.10 cloudflare
203.0.113.20 none
web.example cloudflare
```

A target that you gave by name is printed with that name (`web.example`, not
the address it resolves to), as with `--host-port`. An address that is in no
range is printed with `none`.

Options that would scan or print results do not fit: `--host-discovery`,
`--list-hosts`, `--cdn-http-only`, `--host-port`, `--closed`, `--tui`,
`--scripts-output json`, `--nse`, `--nuclei`, arguments after `--`, and the
output formats are an error with it. Ports may be given and are ignored.

## Your own ranges

`--cdn-ranges FILE` adds ranges of your own. The file has the same format as
the list that ships with RustScan: one range per line, then the name, separated
by spaces. Blank lines and lines that start with `#` are ignored.

```text
# my ranges
203.0.113.0/24 my-cdn
198.51.100.7 my-waf
2001:db8:1::/48 my-cdn
```

- A range is an IPv4 or IPv6 CIDR block, or a single address (which is the same
  as `/32` or `/128`). Bits below the prefix length are ignored.
- A name is one word, without spaces, and is printed as you wrote it.
- A line that is not a range, has no name or has more than one name stops the
  scan before it starts, with its line number.
- The file's ranges are used **together with** the ones that ship with
  RustScan, for both `--cdn-http-only` and `--list-cdn`.
- Where two ranges cover an address, the **narrower** one wins; when both are
  just as narrow, the later line wins, so your file overrides a shipped range
  of the same size and the same name or a name of your own.
- A file that can't be read is an error, as is `--cdn-ranges` on the command
  line without `--cdn-http-only` or `--list-cdn`. In the config file it is left
  alone while neither option is on.

In the config file the three options are `cdn_http_only`, `list_cdn` and
`cdn_ranges`:

```toml
cdn_http_only = true
cdn_ranges = "/home/you/cdn-ranges.txt"
```

## Refreshing the ranges

The ranges that ship are in [`cdn-ranges.txt`](../cdn-ranges.txt), with the
sources and the date they were fetched in its header.
[`scripts/refresh-cdn-ranges.py`](../scripts/refresh-cdn-ranges.py) fetches the
three lists again and rewrites the file:

```sh
python3 scripts/refresh-cdn-ranges.py
```

It prints how many ranges each provider has. Commit the new file when a
provider announces new ranges. Each of the three lists is published by its
provider for exactly this use: Cloudflare's page is the definitive source of
its ranges, Fastly's list is for firewall rules that let Fastly reach an origin,
and AWS's file is for identifying and allowing traffic from its services.

## With other options

| Option | With `--cdn-http-only` |
| :--- | :--- |
| `-p`, `-r`, `-e`, `--top` | Works. Only the ports of 80 and 443 that you named are scanned on CDN addresses. |
| `--udp` | Error: only the TCP ports 80 and 443 are left. |
| `--scan-type syn` | Works. The same two ports, with SYN probes. |
| `--proxy` | Works. Both groups of addresses go through the proxy. |
| `--adaptive` | Works. Each group adjusts its timing to its own answers. |
| `--host-discovery` | Works. Addresses are classified after discovery, so a host that discovery skipped is not counted. |
| `--list-hosts` | Error: it scans nothing, so there is nothing to cut down. |
| `--greppable`, `--host-port`, the output formats | Work. The warning goes to stderr; the formats have the records described above. |
| `--scripts`, `--nse`, `--nuclei`, `--closed` | Work, on the ports that were scanned. |
| `--stop-after`, `--interval`, `--tries`, `--timeout`, `--batch-size` | Work. The two groups are scanned one after the other; `--stop-after` ends the first group's scan, and skips the second when it is reached. |
| `--tui` | Error: the interactive mode has nowhere to say which hosts were cut down. `--accessible` turns it off, and then it works. |
| `--shard` | Works. Addresses are classified on the shard's addresses; where the ports are split, a CDN address is scanned on port 80 or 443 only by the shards that have them. See [Split a scan over machines](sharding.md). |

`rustscan-mcp` has `cdn_http_only` and `cdn_ranges` (the ranges as text, not a
file), and lists the hosts it cut down in `cdn_limited_hosts`. See
[MCP server](mcp.md).

## Limits

- A host is only recognised when its address is in one of the ranges. A
  provider without a public list of its edge addresses, or a proxy or load
  balancer that is not a CDN, looks like any other host.
- The lists are a point in time: a provider can add ranges after the file was
  fetched. Run the refresh script, or put the new range in `--cdn-ranges`.
- A CDN address is shared by many sites, and port 80 or 443 on it may answer
  for a site that is not the one you had in mind. That is the CDN's answer, not
  the server's. The option saves the rest of the scan, and the record at the
  end says that these hosts were cut down.
- The lists say whose network an address is in, not whether the site you look
  up is actually behind that provider. An A record pointing at a Cloudflare
  address counts even if nothing is hosted there.
- Only the addresses the providers publish as their edge are matched.
  Cloudflare's DNS service at 1.1.1.1, for example, is not one of its proxy
  ranges and is not matched.
- When every address is behind a CDN and nothing was found, the hint about
  batch sizes and timeouts is left out: the scan had only two ports to try.
