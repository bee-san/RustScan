<div align="center" markdown="1">

➡️ [Discord][discord] | [安装指南][toc-install] | [使用指南][usage-guide] | [English](README.md) ⬅️

<img src="pictures/rustscan.png" height=400px width=400px>

<!--<u>**The Modern Port Scanner.**</u>-->
**快、聪明、有效。**

![Arch Linux package][badge-1] ![Built with Rust][badge-2] ![GitHub All Releases][badge-3] ![Crates.io][badge-4] ![Discord][badge-5] ![Actions][badge-6]

</div>

# 🤔 这是什么？

![fast][speed-1]

现代化的端口扫描器。**快速发现开放端口（最快 3 秒）**。可通过脚本引擎运行脚本（Python、Perl、Lua、Shell 及其他任何语言）。

# 🛠️ 安装

你可以从我们的 [releases 页面](https://github.com/RustScan/RustScan/releases)下载 RustScan 的二进制文件。

我们更推荐用包管理器安装，这样能保证经过测试、适配你的系统。

RustScan 已进入许多软件源，用你喜欢的方式安装即可：

[![Packaging status](https://repology.org/badge/vertical-allrepos/rustscan.svg)](https://repology.org/project/rustscan/versions)

RustScan 官方仅支持 Cargo 安装；如需使用，请先安装 Rust，然后运行 `cargo install rustscan`

安装示例：

MacOS:

```
  brew install rustscan
```

Arch:

```
  pacman -S rustscan
```

### 杀毒软件警告

由于 RustScan 是端口扫描器，一些杀毒软件会将其标记为「黑客工具」「风险软件」或「潜在不受欢迎程序」。如何核查下载文件并报告误报，见 [Antivirus warnings](docs/antivirus-warnings.md)。

# ✨ 特性

- **3 秒**扫完全部 65k 个端口。
- 完整的脚本引擎支持。可自动把结果管道传给 Nmap，也可用我们的脚本（或自己写的）做任何事。
- 自适应学习。RustScan 越用越好用。没有臃肿的机器学习，只有基础数学。
- 你期望的常规功能都有：IPv6、CIDR、文件输入等。
- 自动把端口结果管道传给 Nmap。
- 提供 MCP 服务器，AI 助手可直接运行扫描。见 [MCP server](docs/mcp.md)。

## ‼️ 重要链接

|         <!--安装指南-->          |          <!--文档-->          |       <!--Discord-->        |
| :----------------------------------------: | :------------------------------------: | :-------------------------: |
| :book: [安装指南][toc-install] | :books: [文档][links-table-2] | :parrot: [Discord][discord] |
|                                          | :penguin: [ARM 支持](docs/arm-support.md) |                           |
|                                          | :floppy_disk: [保存结果](docs/saving-results.md) |                           |
|                                          | :page_facing_up: [导出 Nmap 报告](docs/exporting-nmap-reports.md) |                           |
|                                          | :link: [管道：目标输入，端口输出](docs/pipes.md) |                           |
|                                          | :scroll: [脚本指南](docs/scripting.md) |                           |
|                                          | :mag: [Nmap NSE 脚本](docs/nse.md) |                           |
|                                          | :globe_with_meridians: [通过代理扫描](docs/proxies.md) |                           |
|                                          | :handshake: [SYN 扫描](docs/syn-scan.md) |                           |
|                                          | :stopwatch: [自适应时序](docs/adaptive-timing.md) |                           |
|                                          | :desktop_computer: [交互模式](docs/interactive-mode.md) |                           |
|                                          | :robot: [MCP 服务器](docs/mcp.md) |                           |

## 🙋 目录

- 📖 [安装指南][toc-install]
- 🐋 [Docker 用法][toc-docker-usage]
- 🐧 [ARM 支持](docs/arm-support.md)
- 💾 [保存结果](docs/saving-results.md)
- 📄 [导出 Nmap 报告](docs/exporting-nmap-reports.md)
- 🤝 [SYN 扫描](docs/syn-scan.md)
- ⏱️ [自适应时序](docs/adaptive-timing.md)
- 🖥️ [交互模式](docs/interactive-mode.md)
- 🤖 [MCP 服务器](docs/mcp.md)
- 🌐 [通过代理扫描](docs/proxies.md)
- 🦜 [Discord][discord]
- 🤸 [使用方法][usage-1]

# 🔭 为什么用 RustScan？

RustScan 是端口扫描器的现代演绎：简洁、快速，同时提供强大的可扩展性。

更不用说 RustScan 会用自适应学习不断改进，成为最适合**你**的端口扫描器。

## 🧋 速度

![fast][speed-1]

RustScan 保证速度。当然，如果你想为隐蔽而慢速扫描，也可以。

先说说代码层面。

我们有测试会检查 RustScan 是否明显慢于上一版本。如果变慢，持续集成就会失败，代码无法合并到 master，除非我们让它更快。

我们用 [HyperFine][speed-2] 长期监控 RustScan 的性能，回答「我们是在变快还是变慢？」。

每个 pull request 都由**一人**审查，更多时候是**两人**。我们会手动测试，确保代码不拖慢性能。

[在此了解更多][speed-3]。

## ⚙️ 可扩展

![scripts][extensible-1]

### _RustScan 把结果管道传给自定义 Python 脚本_

RustScan 的脚本引擎可以在它发现的端口上运行你的脚本，用你顺手的任何语言。

想把发现的端口管道传给 Nmap 进一步分析？可以，而且这是默认行为。发现 SMB 开放就运行 `smb-enum`？也可以。

脚本在开头几行声明何时、如何运行：

```python
#!/usr/bin/env python3
#tags = ["web"]
#services = ["http", "https"]
#call_format = "python3 {{script}} {{ip}} {{each_port}}"

import sys

print("Found a web server on", sys.argv[1], "port", sys.argv[2])
```

把它放进 `~/.rustscan_scripts`，并在 `~/.rustscan_scripts.toml` 中写 `tags = ["web"]`。然后：

```sh
rustscan --scripts list                      # What would run, and why
rustscan -a 192.168.0.0/24 --scripts custom  # Scripts start as soon as a host is scanned
rustscan -a 192.168.0.0/24 --scripts custom --scripts-output json
```

时间限制、JSON 输出、全部占位符以及 Python、Shell、Perl 示例见[脚本指南][extensible-2]。

## 🌊 自适应

![adaptive][adaptive-1]

### _RustScan 自动微调以匹配主机操作系统_

RustScan 有一组名为「自适应学习」的功能。它们会「学习」你扫描的环境和你使用 RustScan 的方式，**随时间不断改进**。

凡符合这一标准的特性都归入这个总称。清单不断变化，[更多信息见 wiki][adaptive-learning]。

使用 `--adaptive` 时，RustScan 还会在扫描中根据目标调整超时和 batch size。[工作原理与使用时机](docs/adaptive-timing.md)。

## 👩‍🦯 无障碍

![fast][accessible-1]

RustScan 是首批以完全无障碍为目标的渗透测试工具之一。

[大多数渗透测试工具并不无障碍][accessible-2]，这对整个行业都有负面影响。

RustScan 有持续集成测试来保障无障碍，我们也在不断改进，确保_每个人_都能使用 RustScan。

# 🤸 使用方法

我们有两份使用指南：[基本用法][usage-1] 和 [你可能想做的事][usage-2]。

配置文件文档在[这里][config-file-here]。

## 选择端口

RustScan 默认扫描所有端口。用 `-p` 指定端口、端口范围，或两者组合：

```console
rustscan -a 127.0.0.1 -p 1-22,661-669,8888
```

`-e` 使用相同格式，表示排除这些端口。端口范围为 1 到 65535，重复指定的端口只扫一次。`-r` 也接受此格式，但不能与 `-p` 同时使用。

在配置文件中写 `range = "1-22,661-669,8888"`。`ports`（`--top` 使用的列表）和 `exclude_ports` 接受相同文本，或 `[80, 443, "8000-8090"]` 这样的列表。

## 与其他程序配合使用

RustScan 可从管道读取目标，每行一个；`--host-port` 会把每个开放端口以 `host:port` 形式输出给下一个程序：

```console
cat hosts.txt | rustscan --host-port -p 80,443 | httpx
```

列表格式及主机名的输出方式见 [RustScan between other programs](docs/pipes.md)。

## 保存结果

RustScan 可把发现的端口写成 JSON、CSV 或 XML，供读取 Nmap 文件的程序使用：

```console
rustscan -a 192.168.0.0/24 --output-json scan.jsonl --output-csv scan.csv --output-xml scan.xml
```

字段说明及改为直接打印的方法见 [保存结果](docs/saving-results.md)。

## MCP 服务器

`rustscan-mcp` 是一个 [Model Context Protocol](https://modelcontextprotocol.io) 服务器，AI 助手可借此替你运行 RustScan。它不包含在普通构建中，需用 `mcp` feature 构建：

```sh
cargo install rustscan --features mcp
```

然后把它加入你的 MCP 客户端配置：

```json
{
  "mcpServers": {
    "rustscan": {
      "command": "rustscan-mcp"
    }
  }
}
```

它提供的工具包括 `scan`（主机、端口及常用 RustScan 选项）、`list_scripts`（脚本引擎已知的脚本）和 `version`。工具说明、限制与示例见 [MCP server](docs/mcp.md)。

# 🎪 社区

[参与贡献][community-1]：阅读此文了解如何参与。

## 贡献者 ✨

贡献者名单见[英文 README](README.md#contributors-)。本项目遵循 [all-contributors](https://github.com/all-contributors/all-contributors) 规范，欢迎任何形式的贡献！

<!--Links-->

[Docker]: https://hub.docker.com/r/cmnatic/rustscan "This is the recommended distribution of rustscan"
[kali]: https://github.com/RustScan/RustScan/wiki/Installation-Guide#%EF%B8%8F-debian--kali "Read the install guide"
[Kali/Debian]: https://github.com/RustScan/RustScan/releases "Kali Debian"
[Arch-Linux]: https://archlinux.org/packages/extra/x86_64/rustscan/ "Arch Linux installation of Rustscan"
[Homebrew]: https://formulae.brew.sh/formula/rustscan "Homebrew install of Rustscan"
[usage-1]: https://github.com/RustScan/RustScan/wiki/Usage "Basic Usage of Rustscan"
[usage-0]: https://github.com/RustScan/RustScan/wiki/Installation-Guide#docker-whale "Use Docker Rustscan"
[config-file-here]: https://github.com/RustScan/RustScan/wiki/Config-File "RustScan Configuration File"
[usage-2]: https://github.com/RustScan/RustScan/wiki/Things-you-may-want-to-do-with-RustScan-but-don't-understand-how "Things you may want to do with rustscan but don't know how"
[community-1]: https://github.com/RustScan/RustScan/wiki/Contributing "Learn how to contribute"
[distributions-1]: https://software.opensuse.org/package/rustscan?search_term=rustscan "Open Suse rustscan distribution"
[distributions-2]: https://copr.fedorainfracloud.org/coprs/atim/rustscan/ "Rustscan in Fedora"
[repology-1]: https://repology.org/project/rustscan/versions "Packaging Status"
[install-1]: https://github.com/RustScan/RustScan/wiki/Installation-Guide "Installation guide"
[accessible-2]: https://bees.substack.com/p/making-hacking-accessible "Making Hacking Accessible"
[extensible-2]: docs/scripting.md "Scripting guide"
[speed-2]: https://github.com/sharkdp/hyperfine "Hyperfine"
[speed-3]: https://github.com/RustScan/RustScan/wiki/Increasing-Speed-&-Accuracy "Increasing Speed & Accuracy"
[toc-community]: https://github.com/RustScan/RustScan#-community "Community"
[links-table-1]: https://github.com/RustScan/RustScan#-full-installation-guide "Full installation guide"
[links-table-2]: https://github.com/bee-san/RustScan/wiki "Rustscan"
[discord]: https://characterdictionary.tokyo/discord "Discord blog"
[toc-install]: https://github.com/RustScan/RustScan/wiki/Installation-Guide "安装指南 Wiki"
[toc-docker-usage]: https://github.com/RustScan/RustScan/wiki/Installation-Guide#docker- "Docker 安装指南 Wiki"
[usage-guide]: https://github.com/RustScan/RustScan#-usage
[adaptive-learning]: https://github.com/RustScan/RustScan/wiki/Adaptive-Learning "Adaptive Learning"

<!--Pictures-->

[DockerPic]: https://github.com/RustScan/RustScan/blob/master/pictures/docker.png?raw=true "Docker install"
[Kali1]: https://github.com/RustScan/RustScan/blob/master/pictures/kali.png?raw=true "Kali Picture"
[Arch]: https://github.com/RustScan/RustScan/blob/master/pictures/arch.png?raw=true "Arch Linux"
[Apple]: https://raw.githubusercontent.com/RustScan/RustScan/master/pictures/apple.png?size "Apple"
[rustscan-svg]: https://repology.org/badge/vertical-allrepos/rustscan.svg "Picture of rustscan repology"
[accessible-1]: pictures/accessible.gif "Fast"
[adaptive-1]: pictures/adaptive.gif "Adaptive"
[extensible-1]: pictures/scripts.gif "Scripts"
[speed-1]: pictures/fast.gif "Speed"
[badge-1]: https://img.shields.io/archlinux/v/extra/x86_64/rustscan?style=plastic&logo=archlinux&link=https%3A%2F%2Farchlinux.org%2Fpackages%2Fextra%2Fx86_64%2Frustscan%2F
[badge-2]: https://img.shields.io/badge/Built%20with-Rust-Purple
[badge-3]: https://img.shields.io/github/downloads/rustscan/rustscan/total?label=GitHub%20Downloads
[badge-4]: https://img.shields.io/crates/d/rustscan?label=Cargo%20Downloads
[badge-5]: https://img.shields.io/discord/754001738184392704
[badge-6]: https://github.com/RustScan/RustScan/actions/workflows/build.yml/badge.svg?branch=master
