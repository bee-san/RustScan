# Adaptive timing

By default RustScan uses the same timeout and batch size for the whole scan.
With `--adaptive` it adjusts them to the answers it gets:

```console
rustscan -a 192.168.1.1 --adaptive
```

Or in the [config file](https://github.com/RustScan/RustScan/wiki/Config-File):

```toml
adaptive = true
```

It works for connect scans and [SYN scans](syn-scan.md). `--timeout` and
`--batch-size` become upper limits.

## What it does

**Shorter timeouts.** RustScan measures how long each host takes to answer, and
how much that varies, the way TCP does. Once a host has answered on one port,
open or closed, the others only get as long as an answer from that host needs:
100 ms at least, and never more than `--timeout`. A host that has not answered
yet gets the whole timeout.

**A second try.** With the default timeout of 1.5 seconds, the operating system
has the time to send a lost packet again after a second. With a shorter one it
doesn't, so RustScan does it: it tries the port again a second after the first
try, and scans other ports in between. The second try takes twice as long as the
first, and at least 300 ms. If more than 1% of the answers of a host need a
second try, its ports get a third one.

**Smaller batches.** If 10% of the answers are late, the scan may be too fast for
the target or for something on the way, such as a VPN or a home router. An answer
is late if it needs a second try, or much longer than the fastest answer of the
same host. RustScan then makes the batch a lot smaller, and doubles it again as
long as nearly all answers are in time. If a small batch does not help, the scan
was not the problem, and it goes back to the full batch.

**No more "too many open files".** Instead of stopping, the scan goes on with a
smaller batch.

Nothing is saved: every scan starts with your settings.

## When to use it

It helps the most with hosts behind a firewall that drops packets, because the
scan spends nearly all of its time waiting for ports that never answer. It also
finds more ports on slow or lossy connections.

It makes little or no difference if

- the target refuses connections to its closed ports quickly, as most hosts
  without a firewall do. There is not much to wait for then.
- a host does not answer at all, on any port.
- answers take longer than about half a second, or `--timeout` is below 400 ms.
  Two short tries would not be faster than a long one.

A scan can take longer with `--adaptive` if many answers are lost, because it
slows down to find the ports it would miss otherwise. It can take up to about
four times as long as a normal scan of a host that never answers, so 90 seconds
for all ports. A lower `--batch-size` lets it get even slower.

Leave it off if a firewall or proxy close to you answers for some of the ports of
a target that is more than 300 ms away. The timeout would be too short for the
target itself.

UDP scans and scans through a [proxy](proxies.md) can't use it. The setting in
the config file has no effect on them. On Windows it has no effect together with
`--closed` either, because Windows takes about a second to report a closed port.
