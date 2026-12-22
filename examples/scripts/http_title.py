#!/usr/bin/env python3
#tags = ["http", "example"]
#services = ["http", "https"]
#call_format = "python3 {{script}} {{hostname}} {{each_port}} {{service}}"
#timeout = 15

"""Prints the status and the title of a web page."""

import html
import re
import ssl
import sys
import urllib.error
import urllib.request

host, port, service = sys.argv[1:]
if ":" in host:  # An IPv6 address.
    host = f"[{host}]"
url = f"{service}://{host}:{port}/"

# Report on servers with a self-signed certificate too.
context = ssl.create_default_context()
context.check_hostname = False
context.verify_mode = ssl.CERT_NONE

try:
    response = urllib.request.urlopen(url, timeout=10, context=context)
except urllib.error.HTTPError as error:
    response = error
except OSError as error:
    sys.exit(f"{url}: {error}")

page = response.read(100_000).decode("utf-8", "replace")
title = re.search(r"<title[^>]*>(.*?)</title>", page, re.IGNORECASE | re.DOTALL)
title = html.unescape(title.group(1)).strip() if title else "no title"
print(f"{url} {response.status} {ascii(title)}")
