#!/usr/bin/env python3
"""Refreshes `cdn-ranges.txt` from the lists that the CDN providers publish.

Usage: python3 scripts/refresh-cdn-ranges.py

The ranges are matched by `--cdn-http-only` and `--list-cdn`. The file is
shipped in the crate, so a scan never needs the network. Run this by hand
when a provider announces new ranges, and commit the new file.

Each provider publishes its list for exactly this use: Cloudflare's page is
"the definitive source of Cloudflare's current IP ranges", Fastly's is for
firewall rules that allow Fastly to reach an origin, and AWS's ip-ranges.json
is for identifying and allowing traffic from AWS services. CloudFront's
addresses are the entries with "service": "CLOUDFRONT" in that file; the other
services (EC2 and the rest) are ordinary AWS hosts and are not included.
"""

import datetime
import ipaddress
import json
import pathlib
import urllib.request

CLOUDFLARE_V4 = "https://www.cloudflare.com/ips-v4"
CLOUDFLARE_V6 = "https://www.cloudflare.com/ips-v6"
FASTLY = "https://api.fastly.com/public-ip-list"
AWS = "https://ip-ranges.amazonaws.com/ip-ranges.json"

# Next to the crate root, whatever directory the script is run from.
OUTPUT = pathlib.Path(__file__).resolve().parent.parent / "cdn-ranges.txt"

HEADER = """\
# Address ranges of CDNs and WAFs, for --cdn-http-only and --list-cdn.
# Regenerate with scripts/refresh-cdn-ranges.py, which fetches the lists
# these providers publish. Do not edit by hand.
#
# Fetched {date}
# cloudflare  https://www.cloudflare.com/ips/ (ips-v4, ips-v6)
# fastly      https://api.fastly.com/public-ip-list
# cloudfront  https://ip-ranges.amazonaws.com/ip-ranges.json, "service": "CLOUDFRONT", created {aws_date}
#
# One range per line: <CIDR> <name>. Your own file for --cdn-ranges has the
# same format.
"""


def fetch(url):
    request = urllib.request.Request(url, headers={"User-Agent": "rustscan-cdn-ranges"})
    with urllib.request.urlopen(request, timeout=60) as response:
        return response.read().decode("utf-8")


def networks(text, source):
    """The lines of `text` that are CIDR blocks, checked and normalised."""
    found = []
    for line in text.splitlines():
        line = line.strip()
        if not line:
            continue
        try:
            found.append(ipaddress.ip_network(line, strict=True))
        except ValueError as error:
            raise SystemExit(f"{source}: not a range: {line!r} ({error})")
    return found


def cloudflare():
    return networks(fetch(CLOUDFLARE_V4), CLOUDFLARE_V4) + networks(
        fetch(CLOUDFLARE_V6), CLOUDFLARE_V6
    )


def fastly():
    data = json.loads(fetch(FASTLY))
    return networks("\n".join(data["addresses"] + data["ipv6_addresses"]), FASTLY)


def cloudfront():
    data = json.loads(fetch(AWS))
    v4 = [p["ip_prefix"] for p in data["prefixes"] if p["service"] == "CLOUDFRONT"]
    v6 = [p["ipv6_prefix"] for p in data["ipv6_prefixes"] if p["service"] == "CLOUDFRONT"]
    return networks("\n".join(v4 + v6), AWS), data["createDate"]


def sorted_ranges(found):
    """IPv4 before IPv6, each in ascending order, without duplicates."""
    unique = set(found)
    return sorted(unique, key=lambda net: (net.version, int(net.network_address), net.prefixlen))


def main():
    providers = [
        ("cloudflare", cloudflare()),
        ("fastly", fastly()),
    ]
    front, aws_date = cloudfront()
    providers.append(("cloudfront", front))

    lines = []
    counts = []
    for name, found in providers:
        ranges = sorted_ranges(found)
        counts.append(f"{name}: {len(ranges)}")
        lines.extend(f"{net} {name}" for net in ranges)

    text = HEADER.format(
        date=datetime.datetime.now(datetime.timezone.utc).strftime("%Y-%m-%d"),
        aws_date=aws_date,
    )
    text += "\n".join(lines) + "\n"
    OUTPUT.write_text(text, encoding="utf-8")
    print(", ".join(counts))
    print(f"{len(lines)} ranges -> {OUTPUT.name}")


if __name__ == "__main__":
    main()
