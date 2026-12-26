# Exporting Nmap Reports

RustScan pipes the ports it finds into Nmap, and anything after `--` on the
command line is appended to that Nmap invocation. That makes it easy to keep
Nmap's own reports (XML, greppable, normal output) with `-oA` / `-oX` / `-oN` /
`-oG`.

If you only need the open ports, RustScan can write them itself, also as XML in
Nmap's format. See [Saving the results](saving-results.md).

## Local runs

Point Nmap's output flag at a path on your machine:

```sh
rustscan -a 10.1.1.2 -- -oA ./report
```

This writes `report.nmap`, `report.xml` and `report.gnmap` next to where you
ran the command.

Nmap runs once for each host, so give every host its own files if you scan more
than one. `{{ip}}` is replaced with the address of the host:

```sh
rustscan -a 10.1.1.0/24 -- -oA './report-{{ip}}'
```

See the [scripting guide](scripting.md#placeholders) for the other placeholders.

### Together with JSON output

`--scripts-output json` works with your own reports. Nmap writes them as usual,
and RustScan reads the results of Nmap's scripts from your XML file for the list
[`nse`](nse.md#json-output):

```sh
rustscan -a 10.1.1.0/24 --scripts-output json -- -sC -oA './report-{{ip}}'
```

## Docker runs

The container cannot see your filesystem unless you mount a directory into it.
Create a directory for the reports and give the container somewhere to write:

```console
mkdir -p /report
chmod 777 /report
```

Then mount it with `-v` and tell Nmap (not RustScan) to write inside the
mount. The path after `-oA` is the path *inside the container* (`/output` in
this example), while the files land in `/report` on your machine:

```console
docker run -it --rm --name rustscan -v /report:/output rustscan/rustscan:2.1.1 -a 10.1.1.2 -- -oA /output/xml
```

Notes:

- `-v /report:/output` means "make the host's `/report` appear as `/output`
  inside the container". If you create the directory somewhere else (for
  example under `$HOME`), adjust the left side of the `-v` flag; the `-oA`
  path must still point under `/output`.
- Everything after `--` is passed to Nmap, so any Nmap output flag works
  (`-oN`, `-oX`, `-oG`, `-oA`), as do the usual scan flags such as `-A` or
  `-sV`.
- If Docker itself was installed through `snap`, its confinement can block
  the write even when the mount looks right; an `apt`-installed Docker does
  not have that problem.

## Troubleshooting

- **Empty or missing report files**: double-check that the `-oA` path is
  inside the mounted directory (`/output/...` in the example above). A path
  outside the mount is written inside the container's filesystem and thrown
  away with `--rm`.
- **Permission errors**: the Nmap process inside the container must be able to
  write to the mounted directory; that is what the `chmod` step above is for.
