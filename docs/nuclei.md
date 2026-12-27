# Nuclei templates

RustScan can run [nuclei](https://github.com/projectdiscovery/nuclei) templates
for HTTP on the open ports it finds. Nuclei does not have to be installed.

```sh
rustscan -a 192.0.2.7 --scripts none --nuclei
```

Without a path, `--nuclei` runs the templates that are [built in](#the-built-in-templates).
To run others, give it a template or a folder:

```sh
git clone --depth 1 https://github.com/projectdiscovery/nuclei-templates
rustscan -a 192.0.2.7 --scripts none --nuclei nuclei-templates/http/exposures
```

`--nuclei` runs next to what `--scripts` selects, so without `--scripts none` you
get the usual Nmap call as well.

Only scan hosts that you are allowed to scan. Many templates, built in or not,
send an exploit to see if it works, such as one that runs `id`, or that makes the
server contact a test site such as `interact.sh`. Look at what is in a folder
before you run it: some templates change things on the server.
Every open port gets a request, to see if it speaks HTTP. Some printers print
that on port 9100; leave it out with `-e 9100`.

## The built-in templates

These are about 3,900 templates from a release of
[nuclei-templates](https://github.com/projectdiscovery/nuclei-templates), which
RustScan names when it starts. They send about 5,000 requests to each port that
speaks HTTP. [templates.txt](../nuclei-templates/templates.txt) lists them.

They are the HTTP templates that RustScan can run, without

- those with the tag `intrusive`, and a few more that change something on the
  server;
- those that nuclei leaves out by default, because of their tags (`dos`, `fuzz`,
  `bruteforce` and others) or because they are unreliable.

That is about a third of nuclei's HTTP templates, and some well-known ones are
not among them. No findings does not mean that a server is safe. The templates
only change with a new version of RustScan, so for the newest ones use a folder.

They are under the [MIT licence](../nuclei-templates/LICENSE-nuclei-templates)
of ProjectDiscovery. [update.py](../nuclei-templates/update.py) puts them
together, and says how to take a newer release.

## What works

- One request with `method`, `path`, `headers` and `body`. A `path` can be a
  list, and starts with `{{BaseURL}}` or `{{RootURL}}`. `{{Hostname}}` works too.
- The matchers `status`, `size`, `word` and `regex`, with `part` (`body`,
  `header`, `all` or `response`), `condition`, `negative` and `case-insensitive`.
- `matchers-condition`, `stop-at-first-match`, and `regex` extractors.

A template that uses anything else is skipped as a whole, never run in part.
RustScan says how many it skipped and what they need:

```text
nuclei: 312 templates will run, 398 skipped because they need raw (201), dsl (80), ...
```

`RUST_LOG=debug` shows this for each file. Skipped for now are, among others:
DSL, raw requests, redirects, payloads, variables, `flow`, interactsh, JSON
extractors, and every protocol but HTTP.

## How requests are sent

- **HTTPS certificates are not checked**, so that servers with a self-signed or
  expired one can be scanned. Someone between you and the server could change
  the answers. TLS 1.2 and 1.3 work, older versions do not.
- A port gets plain HTTP requests, or HTTPS if it does not answer those
  normally. If you gave a host name, it is in the `Host` header.
- At most 8 requests run at once for each host, and `--scripts-parallel` sets
  the number of hosts. A request may take 10 seconds. After 30 failed ones in a
  row, RustScan gives up on the port and says so. `--scripts-timeout` does not
  apply.
- Only the first 10 MB of a body are looked at, and a finding keeps at most 16 KB
  of extracted text.
- If a server closes the connection too early, the part that arrived is looked
  at.
- Cookies are not kept from one request to the next.
- RustScan does not ask for compression and does not unpack it. If a server
  compresses an answer anyway, only templates that need nothing but the status
  and the headers look at it. `error` says how many requests that concerns.

`--nuclei` can't be used with `--proxy`, `--udp`, `--tui`, `--greppable` or
options that print only the ports.

## JSON

With `--scripts-output json`, each host has one more entry in `scripts`:

```json
{
  "script": "nuclei",
  "ports": [80],
  "error": null,
  "nuclei": [
    {
      "id": "git-config",
      "name": "Git Configuration - Detect",
      "severity": "medium",
      "url": "http://192.0.2.7/.git/config",
      "matchers": [],
      "extracted": []
    }
  ]
}
```

It also has the other fields of a [script](scripting.md). `ports` are those that
speak HTTP. `matchers` has the names of the matchers that matched, if they have
names and one of them is enough. `error` says if requests failed.
