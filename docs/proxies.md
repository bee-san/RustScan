# Scanning Through a Proxy

RustScan can connect to the targets through a SOCKS5 proxy:

```sh
rustscan -a 10.1.1.2 --proxy socks5://127.0.0.1:1080
```

The port of the proxy is 1080 if you leave it out. If the proxy needs a login,
add it to the URL. Write special characters percent-encoded, for example `%40`
for `@`:

```sh
rustscan -a 10.1.1.2 --proxy 'socks5://user:pass%40word@proxy.example:1080'
```

You can also set it in the configuration file:

```toml
proxy = "socks5://127.0.0.1:1080"
```

HTTP and SOCKS4 proxies are not supported.

## What is different with a proxy

- **Scans are slower.** Every connection goes through the proxy, and many
  proxies can't keep thousands of them open. The default batch size is
  therefore 250 instead of 4500. Change it with `-b`.
- **The timeout covers both connections**, the one to the proxy and the one
  from there to the target. If open ports are missing, use a higher timeout
  (`-t 5000`) or a smaller batch size. Tor usually needs both.
- **Scripts and Nmap are skipped**, because they would connect to the target
  directly. `--scripts default` or `--nse` runs them anyway, without the proxy.
- **Host names are looked up by your computer**, not by the proxy. Use IP
  addresses if your DNS server must not see the names.
- **UDP scans don't work** with a proxy.

Some proxies report a connection as successful before they have made it. Every
port then looks open. To find out, scan a port that you know is closed.

## Examples

Scan a network that you can only reach from an SSH server:

```sh
ssh -N -D 1080 user@server
rustscan -a 10.1.1.2 --proxy socks5://127.0.0.1:1080
```

## Proxychains

Proxychains has no effect on the `x86` and `x86_64` Linux binaries and the
`.deb` package from our releases. It works by replacing functions of the
system's C library, and those builds don't use it because they are statically
linked. Use `--proxy` instead.
