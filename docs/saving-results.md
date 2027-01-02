# Saving the results

RustScan can write what it found as JSON, as CSV for spreadsheets, and as XML for
programs that read Nmap's files. One scan can write all of them:

```sh
rustscan -a 192.0.2.0/28 --output-json scan.jsonl --output-csv scan.csv --output-xml scan.xml
```

This is about the ports that RustScan finds. For what Nmap finds out about them,
see [Exporting Nmap reports](exporting-nmap-reports.md) and the
[JSON output of scripts](scripting.md#json-output).

- [The formats](#the-formats)
- [Files](#files)
- [Printing instead of saving](#printing-instead-of-saving)
- [With other options](#with-other-options)
- [Limits](#limits)

## The formats

JSON has one object on each line for each port ("JSON lines"):

```json
{"ip":"192.0.2.7","hostnames":["www.example.com"],"port":443,"protocol":"tcp","state":"open","time":"2026-12-25T21:30:00.123Z"}
```

CSV has the same fields as columns:

```csv
ip,hostnames,port,protocol,state,time
192.0.2.7,www.example.com,443,tcp,open,2026-12-25T21:30:00.123Z
```

| Field | What it is |
| :--- | :--- |
| `ip` | The address that was scanned. |
| `hostnames` | The names that you gave for this address. Empty if you gave only the address. In CSV, there is a space between two names. RustScan does not look up names for addresses. |
| `port` | The number of the port. |
| `protocol` | `tcp`, or `udp` with `--udp`. |
| `state` | `open`, or `closed` with `--closed`. In a host record (below): `up`, `skipped`, `limited` or `stopped`. |
| `time` | When the port answered, in UTC. |
| `stopped_after` | Only in the record of a host that was stopped (`--max-open-ports-per-host`): how many open ports were found on it when it stopped. |

New versions of RustScan may add fields to the JSON objects, and columns to the
end of the CSV lines. With `--cdn-http-only`, CSV has one more column at the
end, `cdn` (see below); with `--max-open-ports-per-host`, one more at the end,
`stopped_after` (see below); without them the columns are the ones above. Ports
without an answer are not in the results.

In a file, the ports are sorted by address and number.

### Hosts without ports

A host has no port to report in four cases: host discovery skipped it, it
answered host discovery and nothing was open, it is behind a CDN and
`--cdn-http-only` scanned only ports 80 and 443 on it, or it was stopped after
the open-port limit of `--max-open-ports-per-host`. The first two are in the
results when host discovery ran (`--host-discovery`, see [Finding the hosts
that are up first](host-discovery.md)), so that nobody thinks a skipped host
was scanned; the other two are records of their own, see [Only 80 and 443 on
CDN addresses](cdn.md) and [Stop on a host that answers on every
port](open-port-limit.md), which have a record also when ports were open on the
host. Their record has no `port` and no `protocol`:

```json
{"ip":"192.0.2.7","hostnames":["web.example"],"state":"skipped","time":"2026-12-31T22:31:00.000Z"}
{"ip":"192.0.2.8","hostnames":[],"state":"up","time":"2026-12-31T22:31:00.000Z"}
{"ip":"192.0.2.9","hostnames":[],"state":"limited","cdn":"cloudflare","time":"2026-12-31T22:31:00.000Z"}
{"ip":"192.0.2.10","hostnames":[],"state":"stopped","stopped_after":100,"time":"2026-12-31T22:31:00.000Z"}
```

In CSV the two cells are empty, in the same columns; with `--cdn-http-only` a
last column `cdn` names the CDN or WAF and is empty for every other row, and
with `--max-open-ports-per-host` a last column `stopped_after` holds the count
for a stopped host:

```csv
192.0.2.7,web.example,,,skipped,2026-12-31T22:31:00.000Z
192.0.2.8,,,,up,2026-12-31T22:31:00.000Z
192.0.2.9,,,,limited,2026-12-31T22:31:00.000Z,cloudflare
192.0.2.10,,,,stopped,2026-12-31T22:31:00.000Z,100
```

`up` is a host that was scanned and had no open port. `skipped` is a host that
the probes could not prove to be up: it was not scanned. `limited` is a host
behind a CDN or WAF: only ports 80 and 443 (of the ports you named) were
scanned on it, and `cdn` names which CDN or WAF. `stopped` is a host that
reached the open-port limit: `stopped_after` is how many open ports it had
then, and its `open_ports` are the ones found before that. `cdn` is left out of
the JSON when a host is not `limited`, and `stopped_after` when it is not
`stopped`.

In XML they are hosts with a `<status>`: `state="up"` with `reason="host-discovery"`
(and an empty `<ports/>`), `state="down"` with `reason="no-response"` and no
`<ports>` at all, or `state="up"` with `reason="cdn-limited"`, an empty
`<ports/>` and a `<hostscript><script id="cdn" output="cloudflare"/></hostscript>`.
A host behind a CDN that has open ports has the same `<hostscript>` in its host
element. A host stopped at the open-port limit has its ports and
`<hostscript><script id="stopped" output="stopped after 100 open ports, probably
a firewall that answers on all ports"/></hostscript>`. The counts in `<hosts>`
are `up` and `down`, and `summary` says how many were skipped, how many were
cut down by a CDN and how many were stopped at the open-port limit.

### XML

The XML has the format of `nmap -oX`. It was tested with python-libnmap,
python-nmap and Ndiff. The names, addresses, ports and states are where they are
in Nmap's files. What is different:

- `scanner` is `rustscan`, and `version` is RustScan's version. A program that
  insists on `nmap` there will not read the file.
- There are no services, versions or operating systems, because RustScan doesn't
  look for them.
- Hosts without any result are left out, unless host discovery ran: then
  `--host-discovery`'s skipped hosts are `state="down"` and hosts that answered
  with no open ports are `state="up"`, as described above.
- The format has no place for the time of a port. `endtime` of a host is the time
  of its last answer.
- `startstr` and `timestr` are in UTC.
- Like Nmap's, the file contains your command line. The login for a `--proxy` is
  left out, but nothing else.

### Text that is not safe

Lists of host names often come from somewhere else. In names, RustScan replaces
spaces, control characters and characters that change the direction of the text with
`�`.
In CSV, a name that starts with `=`, `+`, `-` or `@` gets a `'` in front, or
spreadsheets would run it as a formula.

## Files

**A file is complete or not there.** RustScan writes the files when the port scan
is over, before it waits for Nmap and other scripts. If you stop the scan before
that, there is no file. To keep what was found until then, print the results
instead:

```sh
rustscan -a 192.0.2.0/28 --output-json - > scan.jsonl
```

**Files are not replaced.** If a file already exists, RustScan ends with an error
before the scan. With `--overwrite` it replaces the file, but only when the new
results are complete.

If you redirect stdout to a file, choose a different file for each saved format.
Even with `--overwrite`, RustScan refuses to replace the file receiving stdout.
Your shell may truncate it with `>` before RustScan starts.

If a file can't be written, the others still are, and RustScan ends with exit code
1. While it writes a file, there is a `rustscan-….tmp` next to it. If somebody else
creates the file during the scan, the results stay there, and RustScan says so.

A scan that finds nothing also writes the files: JSON is empty then, and CSV only
has its header.

In the config file, the options are called `output_json`, `output_csv`,
`output_xml` and `overwrite`:

```toml
output_json = "/home/you/last-scan.jsonl"
overwrite = true
```

## Printing instead of saving

With `-` as the file, RustScan prints the results and nothing else. JSON and CSV
come as soon as a port is found, in that order. XML comes at the end.

```sh
rustscan -a 192.0.2.0/28 --output-json - | jq -r 'select(.port == 443) | .ip'
```

Nmap and other scripts don't run then, and warnings go to stderr. You can print one
format and save the others in the same scan. For lines such as `192.0.2.7:443`, see
[`--host-port`](pipes.md#ports-out).

With `--host-discovery`, the records of the skipped hosts come first, right
after the probes, and the records of hosts that answered with no open ports
come at the end; each is one line like any other result. With
`--cdn-http-only`, the record of each host behind a CDN comes first too, and
its ports follow; in a file, each host's record comes right after its ports.

## With other options

| Option | With files | With `-` |
| :--- | :--- | :--- |
| `--scan-type syn`, `--adaptive`, `--proxy`, `--stop-after`, `--interval` | Works. | Works. |
| `--udp` | Works. `protocol` is `udp`. | Works. |
| `--closed` | Works. Closed ports are in the results too. | Works. |
| `--greppable`, `--host-port` | Works. | Error, because both print. |
| `--scripts`, `--nse`, arguments after `--` | Works. What the scripts say is not in the files. | Error, because no scripts run. |
| `--scripts-output json` | Works. That JSON is about hosts and scripts, and did not change. | Error, because both print. |
| `--tui` | Error, because the interactive mode doesn't write results. | Error. |
| `--host-discovery` | Works. Skipped hosts are host records too. | Works. |
| `--cdn-http-only` | Works. Hosts behind a CDN are host records too, and CSV has the `cdn` column. | Works. |
| `--max-open-ports-per-host` | Works. Stopped hosts are host records too, and CSV has the `stopped_after` column. | Works. |

If `-` is on the command line and the other option in the config file, or the other
way round, the command line wins.

The [MCP server](mcp.md) doesn't have these options. It returns its results as JSON
and never writes files.

## Limits

- If the program that reads the output ends early, as in
  `rustscan ... --output-csv scan.csv --output-json - | head -1`, RustScan ends too,
  and doesn't write the file.
- The files don't say that a scan ended early because of `--stop-after`.
- Two RustScans that run at the same time need different files.
