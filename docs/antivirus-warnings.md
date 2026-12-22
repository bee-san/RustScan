# Antivirus Warnings

Your browser or antivirus may block RustScan, most often on Windows. Port
scanners are used by administrators and by attackers, so many vendors put every
port scanner in a "hacktool", "riskware" or "potentially unwanted application"
(PUA) category. Nmap is often flagged in the same way. Names such as
`NetTool.Portscan`, `HackTool.PortScan` or `Scanner:Multi/RustScan` describe
what the program is. They do not mean that something was added to it.

A warning is still a good reason to check that you have the real file.

## Check your download

Only download RustScan from the
[releases page](https://github.com/bee-san/RustScan/releases) or your package
manager. Releases after 2.4.1 include a `SHA256SUMS` file. Compare it with the
hash of the file you downloaded.

Windows (PowerShell):

```powershell
Get-FileHash .\x86_64-windows-rustscan.zip -Algorithm SHA256
```

Linux:

```sh
sha256sum --check --ignore-missing SHA256SUMS
```

macOS:

```sh
shasum -a 256 x86_64-macos-rustscan.tar.gz
```

If the hash is different, delete the file and
[open an issue](https://github.com/bee-san/RustScan/issues).

You can also search for the hash on [VirusTotal](https://www.virustotal.com/) to
see what each vendor calls the file.

If you would rather not trust a prebuilt binary, build it yourself with
`cargo install rustscan`.

## Report a false positive

- Microsoft Defender: submit the file at
  <https://www.microsoft.com/en-us/wdsi/filesubmission> and say that it was
  detected incorrectly.
- Other vendors: most have a similar form. VirusTotal keeps a
  [list of contacts](https://docs.virustotal.com/docs/false-positive-contacts).

On a work computer, ask your IT team first. Port scanners are often blocked on
purpose.
