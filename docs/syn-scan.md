# SYN scan

By default RustScan runs a connect scan: it asks the operating system for a
full TCP connection to each port and closes it again. A SYN scan, also called a
half-open scan, sends only the first packet of the handshake and looks at the
answer:

| Answer    | Port                               |
| --------- | ---------------------------------- |
| `SYN/ACK` | open                               |
| `RST`     | closed                             |
| nothing   | filtered, or the packets were lost |

The handshake is never completed, so the scanned service does not see a
connection.

```console
sudo rustscan -a 192.168.1.1 --scan-type syn
```

Or in the [config file](https://github.com/RustScan/RustScan/wiki/Config-File):

```toml
scan_type = "syn"
```

## Permissions

SYN scans send and receive raw packets. That needs root or the `CAP_NET_RAW`
capability. You can give the capability to the binary, but then every user who
can run it can also send raw packets:

```console
sudo setcap cap_net_raw+ep "$(command -v rustscan)"
```

In a Docker container, root has this capability unless you drop it.

Without the permission RustScan prints a warning and runs a connect scan. The
warning goes to stderr, so it is also shown with `--greppable`.

## Platforms

SYN scans work on Linux, for IPv4 and IPv6. On other systems RustScan prints the
same warning and runs a connect scan:

- macOS and the BSDs do not pass TCP packets to raw sockets.
- Windows does not send TCP packets from raw sockets. Tools like Nmap install
  the Npcap driver to get around that.

## Differences from a connect scan

- `--batch-size` is the number of ports that are waiting for an answer. It is
  not limited by the open file limit, so `--ulimit` has no effect.
- Like the operating system does for a connect scan, RustScan sends the SYN
  again if there is no answer after a second. `--timeout`, `--tries` and
  [`--adaptive`](adaptive-timing.md) work the same way as in a connect scan.
- `--udp` and `--proxy` cannot be combined with a SYN scan.
- A port that is given twice is scanned once.
- Only the port scan changes. Scripts still run on the hosts it finds, and the
  default one starts Nmap, which does connect to the open ports.

A SYN scan is not invisible. Firewalls and intrusion detection systems know it
well, and many half-open connections can look like a SYN flood.

## Speed and accuracy

These are medians of 5 to 9 runs against a container with 300 open and 2,000
filtered ports, with the default options (all 65,535 ports, batch size 4,500).
Both scan types found every open port in every run.

| Network                          | Connect | SYN    |
| -------------------------------- | ------- | ------ |
| same machine                     | 2.14 s  | 1.77 s |
| same machine, no filtered ports¹ | 0.59 s  | 0.28 s |
| 20 ms delay                      | 2.94 s  | 1.87 s |
| 20 ms delay, IPv6                | 2.85 s  | 1.90 s |
| 20 ms delay, 2% of answers lost  | 4.05 s  | 2.57 s |
| 100 ms delay                     | 2.82 s  | 2.60 s |

¹ `--range 1-19999`

Filtered ports take the whole timeout in both scan types, so a SYN scan gains
little when most ports are filtered. It also sends its packets faster. If ports
are missing from the result, lower `--batch-size` or raise `--tries`.

To check a SYN scan against a connect scan on your own machine, run the tests
that need root:

```console
cargo test --config 'target."cfg(target_os = \"linux\")".runner = "sudo"' \
    --test syn_scan -- --ignored
```
