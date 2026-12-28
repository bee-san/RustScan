# Nuclei templates

RustScan can run [nuclei](https://github.com/projectdiscovery/nuclei) templates
for HTTP on the open ports it finds. Nuclei does not have to be installed.
RustScan comes with no templates, so get some first:

```sh
git clone --depth 1 https://github.com/projectdiscovery/nuclei-templates
rustscan -a 192.0.2.7 --scripts none --nuclei nuclei-templates/http/exposures
```

`--nuclei` takes a template or a folder. It runs next to what `--scripts`
selects, so without `--scripts none` you get the usual Nmap call as well.

Only scan hosts that you are allowed to scan. Some templates send exploits or
change things on the server, so look at what is in a folder before you run it.
Every open port gets a request, to see if it speaks HTTP. Some printers print
that on port 9100; leave it out with `-e 9100`.

## What works

- One request with `method`, `path`, `headers` and `body`. A `path` can be a
  list, and starts with `{{BaseURL}}` or `{{RootURL}}`. `{{Hostname}}` works too.
- Whole requests from `raw:`, sent as written. No default headers are added; a
  `Host` header is added only when the request has none. `@timeout: 30s` sets
  the time limit for that request (at most a minute). A request that would go
  to another host (`@Host` other than the target, or an absolute URL), a
  `CONNECT`, or a second request line in the same request skips the template.
- The matchers `status`, `size`, `word` and `regex`, with `part` (`body`,
  `header`, `all` or `response`), `condition`, `negative` and `case-insensitive`.
- `matchers-condition`, `stop-at-first-match`, and `regex` extractors.
- `dsl` matchers and extractors, with part of nuclei's expression language:
  `contains`, `contains_all`, `contains_any`, `to_lower`, `to_upper`, `regex`,
  `len`, `compare_versions`, `md5`, `sha1`, `trim_space`, `base64_decode`,
  `base64_py`, `hex_encode`, `hex_decode`, `dec_to_hex`, `concat`, `substr`,
  `to_number`, `to_string`, `starts_with`, `split`, `json_minify`, `mmh3` and
  `replace`. Expressions read `body`, `header`, `all_headers`, `response`,
  `raw`, `status_code`, `content_length`, `content_type`, `duration`, `host`,
  `hostname`, `port`, `scheme`, `path`, `method`, `ip`, `template_id`,
  `template_name`, `severity` and `tags`. An expression is at most 8 KB, 4,096
  tokens and 64 levels deep, and a function gives back at most 1 MB.

A template that uses anything else is skipped as a whole, never run in part.
RustScan says how many it skipped and what they need:

```text
nuclei: 312 templates will run, 398 skipped because they need raw (201), dsl (80), ...
```

`RUST_LOG=debug` shows this for each file. Skipped for now are, among others:
redirects, payloads, variables, `flow`, interactsh, JSON extractors, and every
protocol but HTTP.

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
