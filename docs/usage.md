# Using RustScan

```sh
rustscan -a 192.168.1.1
```

That checks all 65,535 TCP ports, then runs Nmap on the open ones. `rustscan --help` lists every option. To keep your favourites, put them in a [config file](config.md).

**Only scan what you own or have permission to test.** RustScan opens thousands of connections at once. That can overload fragile devices, and it is easy to notice, so [slow it down](#going-slower) for anything that matters.

- [What to scan](#what-to-scan)
- [Choosing ports](#choosing-ports)
- [What happens to the open ports](#what-happens-to-the-open-ports)
- [Going faster](#going-faster)
- [Going slower](#going-slower)
- [Missing ports](#missing-ports)
- [Too many open files](#too-many-open-files)
- [Other scans](#other-scans)

## What to scan

`-a` takes addresses, host names, ranges and files, separated by commas:

```sh
rustscan -a 192.168.1.1,printer.example
rustscan -a 192.168.1.0/24
rustscan -a hosts.txt                    # One address, name or range on each line
rustscan -a 192.168.1.0/24 -x 192.168.1.1,192.168.1.128/25   # Leave some out
```

IPv6 addresses work too.

## Choosing ports

RustScan scans every port by default. Use `-p` to name ports, ranges of ports, or both:

```sh
rustscan -a 127.0.0.1 -p 1-22,661-669,8888
```

`-e` takes the same format and leaves those ports out. Ports go from 1 to 65535, and a port named twice is scanned once. `-r` accepts this format too, but can't be combined with `-p`.

`--top` scans the ports in the `ports` list of your [config file](config.md#the-most-common-ports). Without such a list, it scans every port.

`--scan-order random` scans them in a random order.

## What happens to the open ports

| You want | Use |
| :--- | :--- |
| Nmap on the open ports | Nothing, this is the default |
| Nmap with other options | Put them after `--`: `rustscan -a 192.168.1.1 -- -A` |
| [Nmap's scripts](nse.md) | `--nse default` |
| [Your own scripts](scripting.md) | `--scripts custom` |
| Only the list of ports | `--scripts none` |
| Only the list of ports, for another program | `-g`, which prints lines such as `192.168.1.1 -> [22,80]` |
| JSON | [`--scripts-output json`](scripting.md#json-output) |

To keep Nmap's own reports, see [Exporting Nmap reports](exporting-nmap-reports.md).

## Going faster

- **A target behind a firewall:** add [`--adaptive`](adaptive-timing.md).
- **A bigger batch:** `-b` sets how many ports are tried at once, 4500 by default. Raise it until ports go missing, then go back a step. Your system's limit for open files also has to allow it, see [below](#too-many-open-files).
- **A shorter timeout:** `-t` sets how long to wait for each port, 1500 milliseconds by default. Too short, and slow ports are missed.
- **As root on Linux:** try a [SYN scan](syn-scan.md).

## Going slower

For fragile devices, or to be less of a nuisance:

```sh
rustscan -a 192.168.1.1 -b 10                  # 10 ports at a time
rustscan -a 192.168.1.1 -p 1-1000 --interval 100   # Wait 100 ms after each port
```

`--stop-after 1` ends the scan at the first open port.

## Missing ports

With a big batch, your computer, the network or the target can lose some of the connections. Lower `-b`, raise `-t`, or add `--tries 2`. On a slow or lossy connection, [`--adaptive`](adaptive-timing.md#speed-and-accuracy) finds more.

## Too many open files

Every port that is being tried needs an open file, and your system limits those. RustScan uses a smaller batch if the limit is low, and tells you. macOS starts with a very low limit.

On Linux and macOS, this raises the limit for one scan:

```sh
rustscan -a 192.168.1.1 --ulimit 5000
```

If you still see "too many open files", lower `-b`, or add `--adaptive`, which carries on with a smaller batch. On Windows there is no such limit to raise, and `--ulimit` is an error.

## Other scans

| Option | What it does |
| :--- | :--- |
| `--udp` | Finds UDP ports that answer |
| [`--scan-type syn`](syn-scan.md) | SYN scan, on Linux as root |
| [`--proxy socks5://127.0.0.1:1080`](proxies.md) | Scans through a SOCKS5 proxy |
| `--closed` | Also lists ports that refused the connection |
| `--resolver 1.1.1.1` | Looks host names up with this DNS server |
| [`--tui`](interactive-mode.md) | Shows the scan while it runs. An optional extra. |
