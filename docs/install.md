# Install RustScan

## Cargo

This is the way we support. It gives you the newest release on every system that has [Rust](https://rustup.rs):

```sh
cargo install rustscan
```

The same command updates it. If your shell can't find `rustscan` afterwards, add `~/.cargo/bin` to your `PATH`.

Two extras are left out of the normal build, because they make it bigger:

| You want | Command |
| :--- | :--- |
| The [interactive mode](interactive-mode.md), `--tui` | `cargo install rustscan --features tui` |
| The [MCP server](mcp.md) for AI assistants | `cargo install rustscan --features mcp --bin rustscan-mcp` |

## Nmap

RustScan finds open ports without [Nmap](https://nmap.org/download). You need Nmap to find out more about them: it runs by default on the ports RustScan finds, and [`--nse`](nse.md) runs Nmap's scripts. Without it, `rustscan -a host` warns you and lists the open ports.

## Downloads

Every [release](https://github.com/bee-san/RustScan/releases/latest) has programs for these systems, and a `.deb` package for Debian, Ubuntu and Kali on x86_64:

| System | File |
| :--- | :--- |
| Linux, x86_64 | `x86_64-linux-rustscan.tar.gz` |
| Linux, 32-bit x86 | `x86-linux-rustscan.tar.gz` |
| Linux, ARM64 | `aarch64-linux-rustscan.tar.gz` |
| Linux, ARMv7 | `armv7-linux-rustscan.tar.gz` |
| macOS, Apple silicon | `aarch64-macos-rustscan.tar.gz` |
| macOS, Intel | `x86_64-macos-rustscan.tar.gz` |
| Windows, x86_64 | `x86_64-windows-rustscan.zip` |
| Windows, 32-bit x86 | `x86-windows-rustscan.zip` |
| Windows, ARM64 | `aarch64-windows-rustscan.zip` |

Check your download with the `SHA256SUMS` file next to them. If your browser or antivirus complains, read [Antivirus warnings](antivirus-warnings.md).

## Package managers

RustScan is in many package managers, kept up to date by volunteers. They can be behind the newest release, so options in these docs may be missing. `rustscan --version` shows what you have, and this table is always current:

[![Which version each package manager has](https://repology.org/badge/vertical-allrepos/rustscan.svg)](https://repology.org/project/rustscan/versions)

| System | Command |
| :--- | :--- |
| macOS, with [Homebrew](https://formulae.brew.sh/formula/rustscan) | `brew install rustscan` |
| [Arch Linux](https://archlinux.org/packages/extra/x86_64/rustscan/) | `pacman -S rustscan` |
| Android, with Termux | `pkg install rustscan` |
| Windows, with Scoop | `scoop install rustscan` |

There are also packages for [openSUSE](https://software.opensuse.org/package/rustscan?search_term=rustscan) and [Fedora](https://copr.fedorainfracloud.org/coprs/atim/rustscan/).

## Docker

There are images on [Docker Hub](https://hub.docker.com/r/rustscan/rustscan/tags), with Nmap included. Look at the date of the newest tag first, because they aren't updated with every release.

```sh
docker run -it --rm rustscan/rustscan:2.3.0 -a 192.168.1.1
```

`127.0.0.1` is the container there, not your computer.

## From source

```sh
git clone https://github.com/bee-san/RustScan
cd RustScan
cargo build --release
```

The program is then `target/release/rustscan`. To work on RustScan, see [contributing](../contributing.md). For ARM, see [ARM support](arm-support.md).
