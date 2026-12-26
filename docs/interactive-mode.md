# Interactive mode

`--tui` shows a scan while it runs: how far each host is, the open ports as they
are found, and the output of scripts that you run on the hosts you choose.

![A scan of four hosts, with the output of a script](../pictures/interactive-mode.png)

## Installing it

It is not part of the normal build, because it makes RustScan bigger. Install it
with the feature `tui`:

```sh
cargo install rustscan --features tui
```

It works in the terminals of Linux, macOS and Windows, and over SSH.

## Starting it

```sh
rustscan --tui                                 # Asks what to scan
rustscan --tui -a 192.168.0.0/24 -p 1-1000     # Starts to scan
```

All other options and the config file work as usual, except for `--greppable`,
`--host-port`, `--scripts-output` and [`--output-json`](saving-results.md) with its
siblings, which are for use without a terminal. The targets can't come from stdin
(`-a -`), because the keyboard is there.

The form also shows the command that runs the same scan without `--tui`. Choose
"Quit and print the command" to use it in a script.

![The form with four targets and the command for them](../pictures/interactive-mode-form.png)

## Keys

| Key | What it does |
| :--- | :--- |
| <kbd>↑</kbd> <kbd>↓</kbd> or <kbd>k</kbd> <kbd>j</kbd> | Selects a host |
| <kbd>s</kbd> or <kbd>Enter</kbd> | Runs scripts on the selected host |
| <kbd>x</kbd> | Stops the scripts on the selected host. If there are none, stops the scan. |
| <kbd>PgUp</kbd> <kbd>PgDn</kbd> | Scrolls the ports and the output of the scripts |
| <kbd>o</kbd> | Shows only hosts with open ports, or all of them |
| <kbd>n</kbd> | Opens the form for a new scan |
| <kbd>q</kbd> or <kbd>Ctrl</kbd>+<kbd>C</kbd> | Quits |

When you quit, everything that still runs is stopped. RustScan then prints the
open ports and the output of the scripts, so you still have them.

## Running scripts

Without `--tui`, scripts run on every host with open ports. In the interactive
mode, they only run when you ask for them, on one host. Choose between:

- Nmap, as after a normal scan.
- Your own scripts, as with `--scripts custom`. See the
  [scripting guide](scripting.md).
- [Nmap's NSE scripts](nse.md). Enter names, categories or expressions, as for
  `--nse`. RustScan asks before it runs scripts that can do harm.

You don't have to wait until the scan is done. The scripts then run on the ports
that have been found so far. They can't ask you anything, such as a password for
`sudo`, because RustScan uses the terminal itself.

`--nse-args`, `--nse-path`, `--scripts-config`, `--scripts-timeout` and
everything after `--` apply here too. `--scripts-parallel` sets on how many
hosts scripts can run at the same time.

## Accessibility

A program that uses the whole screen does not work well with screen readers.
`--accessible` turns the interactive mode off and runs a normal scan.

Set `NO_COLOR` to turn colours off. Nothing is shown by colour alone.
