<p align="center">
  <a href="https://cdn.jsdelivr.net/gh/bee-san/RustScan@45ffe8a74e3434716f432cdb8f3d336fbcbad88a/media/readme/rustscan-hero.mp4"><img src="https://cdn.jsdelivr.net/gh/bee-san/RustScan@45ffe8a74e3434716f432cdb8f3d336fbcbad88a/media/readme/rustscan-hero.gif" width="830" alt="What's open on your network? RustScan checks all 65,535 ports of a kettle, a teapot, a printer and a fridge in 4.9 seconds. Then Nmap's scripts ask what is there, and the machines answer: descale me, coward. I'm a teapot. Out of magenta. Someone left the door open. With a firewall in the way, --adaptive cuts a scan from 33.1 to 9.8 seconds. Click for the 34-second video with sound."></a>
</p>

<h1 align="center">RustScan</h1>

<p align="center"><b>Finds the open ports on a machine, fast. Then helps you find out what's behind them.</b></p>

<p align="center"><a href="http://discord.skerritt.blog">Come and say hi on Discord</a></p>

<p align="center"><b>Sponsors:</b> want your logo here? Say hi: <a href="mailto:github@skerritt.blog">github@skerritt.blog</a><br><sub>or <a href="https://github.com/sponsors/bee-san">sponsor me on GitHub</a></sub></p>

<a id="️-installation"></a><a id="-full-installation-guide"></a>

## Install

```sh
cargo install rustscan
```

Then point it at something of yours:

```sh
rustscan -a 192.168.1.1
```

<sub>Not a Cargo person? [Homebrew, pacman, Docker and downloads](docs/install.md).</sub>

## Nmap's scripts, now run from RustScan

RustScan finds the ports. Nmap's scripts do the asking. One flag:

```sh
rustscan -a 192.168.1.1 --nse default
```

<p align="center">
  <a href="https://cdn.jsdelivr.net/gh/bee-san/RustScan@45ffe8a74e3434716f432cdb8f3d336fbcbad88a/media/readme/rustscan-nse.mp4"><img src="https://cdn.jsdelivr.net/gh/bee-san/RustScan@45ffe8a74e3434716f432cdb8f3d336fbcbad88a/media/readme/rustscan-nse.gif" width="830" alt="Nmap's scripts now run from RustScan. RustScan finds ports 80 and 1883 on a kettle, Nmap's http-title script runs on them, and the kettle answers: descale me, coward. Then four ways to use the --nse flag: default, 'vuln and safe', a script you wrote, and --nse-list to see them all. Click for the 15-second video."></a>
</p>

You'll need [Nmap](https://nmap.org/download) installed. [Pick your scripts](docs/nse.md).

<a id="️-extensible"></a>

## Bring your own scripts

Python, Shell, Perl, whatever you like. RustScan hands them the open ports.

<p align="center">
  <a href="docs/scripting.md"><picture><source media="(max-width: 600px)" srcset="https://cdn.jsdelivr.net/gh/bee-san/RustScan@45ffe8a74e3434716f432cdb8f3d336fbcbad88a/media/readme/scripts-phone.png"><img src="https://cdn.jsdelivr.net/gh/bee-san/RustScan@45ffe8a74e3434716f432cdb8f3d336fbcbad88a/media/readme/scripts.png" width="830" alt="Three scripts tell on a fridge. banner.sh: port 22, SSH-2.0-fridge. http_title.py: port 80, Fridge: someone left the door open. redis_open.pl: port 6379, open to everyone. Click for the scripting guide."></picture></a>
</p>

<a id="-adaptive"></a>

## Firewall giving you the silent treatment?

Add `--adaptive` and RustScan stops waiting around.

<p align="center">
  <a href="docs/adaptive-timing.md"><picture><source media="(max-width: 600px)" srcset="https://cdn.jsdelivr.net/gh/bee-san/RustScan@45ffe8a74e3434716f432cdb8f3d336fbcbad88a/media/readme/adaptive-phone.png"><img src="https://cdn.jsdelivr.net/gh/bee-san/RustScan@45ffe8a74e3434716f432cdb8f3d336fbcbad88a/media/readme/adaptive.png" width="830" alt="The same firewall, less waiting: a normal scan takes 33.1 seconds, and one with --adaptive 9.8 seconds. Click for how it works."></picture></a>
</p>

<p align="center"><sub>All ports of one firewalled test machine. <a href="docs/speed.md#the-numbers-in-the-readme">How it was measured</a></sub></p>

## Watch it live

The interactive mode is an optional extra:

```sh
cargo install rustscan --features tui
```

<p align="center">
  <a href="https://cdn.jsdelivr.net/gh/bee-san/RustScan@45ffe8a74e3434716f432cdb8f3d336fbcbad88a/media/readme/rustscan-tui.mp4"><picture><source media="(max-width: 600px)" srcset="https://cdn.jsdelivr.net/gh/bee-san/RustScan@45ffe8a74e3434716f432cdb8f3d336fbcbad88a/media/readme/rustscan-tui-phone.gif"><img src="https://cdn.jsdelivr.net/gh/bee-san/RustScan@45ffe8a74e3434716f432cdb8f3d336fbcbad88a/media/readme/rustscan-tui.gif" width="830" alt="The interactive mode in a terminal. Four machines are scanned at once with progress bars. A script is run on one of them, and it answers: 418 I'm a teapot. Click for the 11-second video."></picture></a>
</p>

<p align="center"><sub><a href="docs/interactive-mode.md">All the keys</a></sub></p>

<a id="mcp-server"></a>

## Give it to your AI

Paste this to your AI and let it do the work:

```text
Install the RustScan MCP server for me:
https://github.com/bee-san/RustScan/blob/master/docs/mcp.md
```

<a id="-usage"></a><a id="choosing-ports"></a><a id="-community"></a><a id="contributors-"></a>

## The small print

Only scan what you own, or have permission to test.

[Usage](docs/usage.md) · [Choosing ports](docs/usage.md#choosing-ports) · [Config file](docs/config.md) · [SYN scan](docs/syn-scan.md) · [Proxies](docs/proxies.md) · [Accessibility](docs/accessibility.md) · [Speed](docs/speed.md) · [Antivirus warnings](docs/antivirus-warnings.md) · [Everything else](docs/README.md)

[Contribute](contributing.md) · [Contributors](docs/contributors.md) · [Changelog](CHANGELOG.md) · [Rust library](https://docs.rs/rustscan) · [GPL-3.0 licence](LICENSE)

<a href="https://github.com/bee-san/RustScan/graphs/contributors"><img src="https://contrib.rocks/image?repo=bee-san/RustScan" alt="Avatars of the people who have contributed code to RustScan"></a>
