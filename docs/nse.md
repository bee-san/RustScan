# Nmap's NSE scripts

RustScan can run scripts for the Nmap Scripting Engine (NSE), the `.nse` files,
on the open ports it finds: those that come with Nmap, and your own. Nmap runs
them, so it has to be installed.

```sh
rustscan -a 192.0.2.7 --nse default
rustscan -a 192.0.2.7 --nse 'vuln and safe'
rustscan -a 192.0.2.7 --nse ./my-scripts/
```

RustScan does not run any NSE scripts unless you ask for them. Without `--nse`, it
runs Nmap on the open ports with no scripts, and `--scripts default` means just
that. Nmap's default scripts are `--nse default`.

To write a script in another language, see the [scripting guide](scripting.md).

## Options

| Option | What it does |
| :--- | :--- |
| `--nse SCRIPTS` | Runs these scripts. Takes the same as `nmap --script`. |
| `--nse-args ARGS` | Arguments for the scripts, as for `nmap --script-args`. |
| `--nse-path DIR` | A folder with your own scripts, for `--nse` to select from as well. |
| `--nse-list` | Lists all scripts and their categories. With `--nse`, lists what that selects. Does not scan. |

In RustScan's config file, the first three are `nse`, `nse_args` and `nse_path`.

`--nse` takes the place of the default Nmap call. `--scripts custom --nse ...`
runs your [custom scripts](scripting.md) first and then the NSE scripts.

`-sC` or `-A` after `--` only adds Nmap's default scripts if there is no `--nse`.
To run them as well as others, name both: `--nse 'default or vuln'`.

As with other scripts, Nmap starts on a host as soon as its ports are scanned.
`--scripts-parallel` sets on how many hosts at a time, and everything after `--`
is added to the Nmap command.

## Choosing scripts

Separate these with commas:

| | Example |
| :--- | :--- |
| Names, also with `*` | `http-title`, `ssl-*` |
| [Categories](https://nmap.org/book/nse-usage.html#nse-categories) | `default`, `safe`, `vuln` |
| Files | `./my-check.nse` |
| Folders, with a `/` at the end | `./my-scripts/` |
| Combinations with `and`, `or`, `not` and parentheses | `(default or vuln) and not intrusive` |

RustScan asks Nmap to check this before it scans, so a mistake does not cost
you a scan. To see what would run:

```console
$ rustscan --nse 'http-* and default and safe' --nse-list
```

### Your own scripts

With `--nse-path`, your scripts can be selected by name and category too:

```sh
rustscan -a 192.0.2.7 --nse-path ~/nse --nse my-check,http-title
```

If you name a script that is in your folder and also comes with Nmap, yours
runs. Scripts in the usual places for Nmap, such as `~/.nmap/scripts` and the
folder `scripts` in `NMAPDIR`, are found by name without `--nse-path`.

### Scripts that can do harm

Many scripts in `vuln`, and all of those in `intrusive`, `dos`, `exploit` and
`brute`, can crash a service, lock accounts or break in. RustScan never runs
NSE scripts unless you ask for them, and warns you if you select any of these.
Add `and safe` to leave them out, for example `--nse 'vuln and safe'`.

### Scripts that take too long

With `--scripts-timeout 60`, Nmap stops each NSE script that runs for more than
about 60 seconds on a host or port, and still shows what the others found. It
does not say which ones it stopped, unless you add `-- -d`. This is Nmap's
`--script-timeout`, so it needs Nmap 7.30 or newer.

If Nmap itself is not done 30 seconds after that limit, 90 in this example,
RustScan stops it. The results for that host can then be missing. Use a higher
limit if you add `-- -sV` and a host has many open ports.

## If a script shows nothing

- It may have been [stopped](#scripts-that-take-too-long) by `--scripts-timeout`.
- Most scripts only run on the ports their service usually has. Add `-- -sV` to
  let Nmap find out what is listening on the others.
- A `+` in front of a name runs the script on every open port:
  `--nse +http-title`.
- Many scripts for vulnerabilities only print something if they find one.

## JSON output

With `--scripts-output json`, each host has the output described in the
[scripting guide](scripting.md#json-output). The entry for Nmap also has a list
`nse`, with what each script reported. That is the same with `--nse default` as
with the default Nmap call and `-- -sC`, and the list is empty if no script had
anything to say.

```sh
rustscan -a 192.0.2.7 --nse http-title,fcrdns --scripts-output json | jq '.scripts[].nse'
```

```json
[
  {
    "id": "fcrdns",
    "port": null,
    "protocol": null,
    "output": "\n  server.example.com: \n    status: pass\n    addresses: \n      192.0.2.7",
    "elements": {
      "server.example.com": {
        "addresses": ["192.0.2.7"],
        "status": "pass"
      }
    }
  },
  {
    "id": "http-title",
    "port": 80,
    "protocol": "tcp",
    "output": "Welcome",
    "elements": {
      "title": "Welcome"
    }
  }
]
```

- `port` and `protocol` are `null` for scripts that are about the whole host.
- `output` is the text that Nmap shows. Nmap writes characters outside of ASCII
  as `\xC3\xA9`.
- `elements` is the same as data, or `null` if the script only returns text. All
  values are strings. In a list, `{"key": "value"}` stands for a value with a
  name.
- `stdout` is Nmap's XML output, with everything else it found out.
- With `-oX` or `-oA` after `--`, Nmap writes the XML to your file instead, and
  `stdout` is the text that Nmap shows. RustScan reads `nse` from your file, so
  put `{{ip}}` in its name if you scan several hosts. There is no `nse`, and a
  warning before the scan, if RustScan can't tell the name of the file, for
  example because of a `%D` for the date, or with `--append-output`.

## What is different from `nmap --script`

- Nmap only gets the open ports, and `-Pn`, because the host is known to be up.
  With `--udp` it also gets `-sU`, which needs root.
- Nmap runs once for each host. Scripts that run before a scan, such as those in
  `broadcast`, therefore run once for each host as well.
- If you gave a host name, Nmap gets that name, because many web servers need
  it. If the name has several addresses, Nmap may pick another one than RustScan
  did. Its output shows which one, and with JSON output this is an `error`.
- With [`--proxy`](proxies.md), NSE scripts only run if `--nse` is on the command
  line. They connect directly, not through the proxy.

RustScan does not come with NSE scripts and has no engine of its own for them.
[Running NSE scripts without Nmap](nse-native-feasibility.md) explains why.
