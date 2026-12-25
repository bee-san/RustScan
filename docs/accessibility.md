# Accessibility

RustScan should work for everyone, with a screen reader too. [Most penetration testing tools don't](https://bees.substack.com/p/making-hacking-accessible).

```sh
rustscan -a 192.168.1.1 --accessible
```

`--accessible` turns off the banner and the colours, the decoration that gets in the way of a screen reader. It also turns off the [interactive mode](interactive-mode.md#accessibility), which draws on the whole screen. To always have it, put `accessible = true` in the [config file](config.md).

To turn off only the colours, set [`NO_COLOR`](https://no-color.org). To turn off only the banner, use `--no-banner`.

If something in RustScan doesn't work with your screen reader, please [open an issue](https://github.com/bee-san/RustScan/issues).
