#!/usr/bin/env python3
#tags = ["http", "example"]
#services = ["http"]
#call_format = "python3 {{script}} {{hostname}} {{each_port}}"
#timeout = 15

"""Prints the status and the title of a web page."""

import html
import http.client
import re
import sys

host, port = sys.argv[1:]
connection = http.client.HTTPConnection(host, int(port), timeout=10)
try:
    connection.request("GET", "/")
    response = connection.getresponse()
    page = response.read(100_000).decode("utf-8", "replace")
except (OSError, http.client.HTTPException) as error:
    sys.exit(f"{host} port {port}: {error!r}")

title = re.search(r"<title[^>]*>([^<]*)", page, re.IGNORECASE)
title = html.unescape(title.group(1)).strip() if title else "no title"
print(f"{host} port {port}: {response.status} {ascii(title)}")
