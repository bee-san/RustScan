# Speed

- [How we check it](#how-we-check-it)
- [The numbers in the README](#the-numbers-in-the-readme)
- [Going faster](usage.md#going-faster), in the usage guide

How long a scan takes depends mostly on the target. A port that answers, even with "closed", takes a moment. A firewall that says nothing costs the whole timeout, for every batch of ports.

## How we check it

Pull requests that change the scanner run the [scan benchmark](../.github/workflows/scan-benchmark.yml). It builds RustScan with and without the change, scans the same ports with both on Linux, macOS and Windows, and compares the time, the memory and the ports they found. [Contributing](../contributing.md) says more about it.

`cargo bench` measures the small parts that need no network.

## The numbers in the README

All of them are from RustScan 3.0.0, measured on 25 December 2026.

**The test machines** (kettle, teapot, printer, fridge and fort) are containers made for this, with small, harmless services. Their web pages have silly titles, and what RustScan and Nmap say about them in the films is real. They ran on one Linux server, on a private network without internet access. So there was no real network in between, which is the best case for a scanner. The scanner had two CPU cores and a limit of 8,192 open files.

| What | Command | Times | Median |
| :--- | :--- | :--- | :--- |
| One machine, all 65,535 ports | `rustscan -a teapot.lab --scripts none` | 1.29, 1.19, 1.14, 1.28, 1.25 s | 1.2 s |
| The same, SYN scan | with `--scan-type syn` | 0.46, 0.43, 0.53, 0.46, 0.43 s | 0.5 s |
| Four machines, all ports | `rustscan -a kettle.lab,teapot.lab,printer.lab,fridge.lab --scripts none` | 4.93, 4.62, 4.84, 5.07, 5.05 s | 4.9 s |
| Behind a firewall | `rustscan -a fort.lab -b 3000 --scripts none` | 33.14, 33.16, 33.14, 33.15, 33.12 s | 33.1 s |
| The same, adaptive | with `--adaptive` | 9.76, 9.76, 9.77, 9.75, 9.74 s | 9.8 s |

The commands also had `--no-banner`. The fort drops every packet to all but four ports, like many firewalls do. Both ways found the same four. How much `--adaptive` helps depends on the target, and on some it makes no difference: [more measurements](adaptive-timing.md#speed-and-accuracy).

**In the films:**

- The first film shows the scan of four machines and its clock in real time. The answers of Nmap's scripts are from one run of the same command with `--nse http-title`, which took 5.6 seconds. They arrived almost together, so the film shows them one after another. The firewall clocks run at 15 times their real speed.
- The `--nse` film runs `rustscan -a kettle.lab --nse default -b 3000` in real time, from the first port to the answer. Nmap 7.95 did the scripts.
- `--nse 'vuln and safe'` works on the kettle too, but took 8.5 minutes there. Nearly all of that was Nmap, probably because one of those scripts, `http-slowloris-check`, waits on purpose. [Set a time limit](nse.md#scripts-that-take-too-long) if you don't want that.
- The interactive mode is in real time, with `-b 1200` to make the scan slow enough to watch.
- The three scripts in the picture are the [examples](../examples/scripts) in this repository. The fridge's Redis is a stand-in that only knows how to say hello.
