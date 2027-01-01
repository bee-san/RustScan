//! Turns a script's `call_format` into a command line for the system's shell.

use super::{nse, services, Host, ScriptFile, XmlOutput};
use anyhow::{anyhow, Result};
use std::net::IpAddr;
use std::path::{Path, PathBuf};

/// Everything that can be used in a `call_format`.
const PLACEHOLDERS: [&str; 9] = [
    "script",
    "ip",
    "ipversion",
    "hostname",
    "port",
    "ports",
    "each_port",
    "service",
    "open_port_count",
];

/// Placeholders whose value can contain anything, so it has to be quoted. The
/// two for `--nse` are not for users.
const QUOTED_PLACEHOLDERS: [&str; 3] = ["script", "nse", "nse_args"];

/// The shell that runs the commands, which decides how text is quoted.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Shell {
    /// `sh -c`
    Posix,
    /// `cmd.exe /c`
    Cmd,
}

const SHELL: Shell = if cfg!(windows) {
    Shell::Cmd
} else {
    Shell::Posix
};

/// Words the shell itself understands, so there is no such program in `PATH`.
#[cfg(not(windows))]
const SHELL_WORDS: &[&str] = &[
    ".", "alias", "case", "cd", "command", "eval", "exec", "export", "for", "if", "set", "test",
    "time", "trap", "ulimit", "umask", "until", "while",
];
#[cfg(windows)]
const SHELL_WORDS: &[&str] = &[
    "call", "cd", "copy", "del", "dir", "echo", "for", "if", "md", "mkdir", "move", "path",
    "pushd", "rem", "ren", "rd", "set", "start", "type",
];

/// A command line, ready for the shell, and the ports it is about.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ScriptCommand {
    pub line: String,
    pub ports: Vec<u16>,
    /// Where to read what Nmap's scripts reported.
    pub xml: Option<XmlOutput>,
}

/// Builds the commands that run `script` on `host`: none if none of the
/// host's open ports trigger it, one per port if the format uses
/// `{{each_port}}`, one in total otherwise.
///
/// # Errors
///
/// Returns an error if the script has no `call_format`, or if it uses
/// `{{script}}` and there is no path to fill in.
pub fn commands_for(script: &ScriptFile, host: &Host) -> Result<Vec<ScriptCommand>> {
    let format = script
        .call_format
        .as_deref()
        .ok_or_else(|| anyhow!("Failed to parse execution format."))?;
    let ports = script.matching_ports(&host.open_ports);

    let port_lists: Vec<Vec<u16>> = if ports.is_empty() {
        Vec::new()
    } else if placeholders(format).any(|name| name == "each_port") {
        ports.iter().map(|&port| vec![port]).collect()
    } else {
        vec![ports.clone()]
    };

    port_lists
        .into_iter()
        .map(|list| {
            let fill_in = |text: &str| {
                render(text, SHELL, |name| {
                    placeholder_value(name, script, host, &ports, &list)
                })
            };
            let line = fill_in(format)?;
            let xml = match &script.xml {
                Some(XmlOutput::File(name)) => Some(XmlOutput::File(fill_in(name)?)),
                xml => xml.clone(),
            };
            Ok(ScriptCommand {
                line,
                ports: list,
                xml,
            })
        })
        .collect()
}

/// The text for one placeholder. `ports` are all the ports the script runs
/// on, `list` the ones this command is about.
fn placeholder_value(
    name: &str,
    script: &ScriptFile,
    host: &Host,
    ports: &[u16],
    list: &[u16],
) -> Result<String> {
    let separator = script.ports_separator.as_deref().unwrap_or(",");
    let join = |values: Vec<String>| values.join(separator);

    Ok(match name {
        "script" => {
            let path = script.path.as_ref().ok_or_else(|| {
                anyhow!("Script format uses {{{{script}}}} but the script has no file path.")
            })?;
            path.to_str()
                .ok_or_else(|| anyhow!("Script path {} is not valid UTF-8.", path.display()))?
                .to_owned()
        }
        "ip" => host.ip.to_string(),
        "ipversion" => match host.ip {
            IpAddr::V4(_) => "4".to_owned(),
            IpAddr::V6(_) => "6".to_owned(),
        },
        "hostname" => host
            .plain_hostname()
            .map_or_else(|| host.ip.to_string(), ToOwned::to_owned),
        "port" | "ports" => join(ports.iter().map(ToString::to_string).collect()),
        "each_port" => join(list.iter().map(ToString::to_string).collect()),
        "service" => join(
            list.iter()
                .map(|&port| services::name_of(port).unwrap_or("unknown").to_owned())
                .collect(),
        ),
        "open_port_count" => host.open_ports.len().to_string(),
        _ => match (name, &script.nse) {
            ("nse", Some(call)) => call.scripts.clone(),
            ("nse_args", Some(call)) => call.args.clone(),
            ("target", Some(_)) => nse::target(host),
            _ => return Err(unknown_placeholder(name)),
        },
    })
}

impl Host {
    /// The name the user gave, if it is safe to use in a command.
    pub(super) fn plain_hostname(&self) -> Option<&str> {
        self.hostname
            .as_deref()
            .filter(|name| is_plain_hostname(name))
    }
}

/// Host names go into a shell command, and may come from a list somebody else
/// wrote, so only accept what a host name consists of.
fn is_plain_hostname(name: &str) -> bool {
    !name.starts_with('-')
        && name
            .chars()
            .all(|c| c.is_alphanumeric() || matches!(c, '.' | '-' | '_'))
}

fn unknown_placeholder(name: &str) -> anyhow::Error {
    let known: Vec<String> = PLACEHOLDERS
        .iter()
        .map(|name| format!("{{{{{name}}}}}"))
        .collect();
    anyhow!(
        "unknown placeholder `{{{{{name}}}}}`, use one of: {}",
        known.join(", ")
    )
}

/// Checks that `format` only uses placeholders RustScan knows.
///
/// # Errors
///
/// Returns an error that names the first unknown placeholder.
pub fn check_placeholders(format: &str) -> Result<()> {
    match placeholders(format).find(|name| !PLACEHOLDERS.contains(name)) {
        Some(name) => Err(unknown_placeholder(name)),
        None => Ok(()),
    }
}

/// Splits `format` at its first placeholder: the text before it, its name and
/// the rest.
fn split_placeholder(format: &str) -> Option<(&str, &str, &str)> {
    let (before, rest) = format.split_once("{{")?;
    let (name, after) = rest.split_once("}}")?;
    Some((before, name.trim(), after))
}

fn placeholders(format: &str) -> impl Iterator<Item = &str> {
    let mut rest = format;
    std::iter::from_fn(move || {
        let (_, name, after) = split_placeholder(rest)?;
        rest = after;
        Some(name)
    })
}

/// Fills in the placeholders. The script's path and the values of `--nse` are
/// quoted for the shell if needed, everything else is safe as it is.
fn render(
    format: &str,
    shell: Shell,
    mut value: impl FnMut(&str) -> Result<String>,
) -> Result<String> {
    let mut line = String::new();
    let mut quote = None;
    let mut rest = format;

    while let Some((before, name, after)) = split_placeholder(rest) {
        quote = quote_after(before, quote, shell);
        line.push_str(before);
        let value = value(name)?;
        if QUOTED_PLACEHOLDERS.contains(&name) {
            line.push_str(&quote_text(&value, quote, shell));
        } else {
            line.push_str(&value);
        }
        rest = after;
    }

    line.push_str(rest);
    Ok(line)
}

/// Which quotes, if any, are open after `text`, given the ones open before it.
fn quote_after(text: &str, mut quote: Option<char>, shell: Shell) -> Option<char> {
    let mut chars = text.chars();
    while let Some(c) = chars.next() {
        match (c, quote) {
            ('\\', None | Some('"')) if shell == Shell::Posix => {
                chars.next();
            }
            ('"', None) => quote = Some('"'),
            ('\'', None) if shell == Shell::Posix => quote = Some('\''),
            (c, Some(open)) if c == open => quote = None,
            _ => {}
        }
    }
    quote
}

/// A word of a command line.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Word {
    /// Without the quotes around it.
    pub text: String,
    /// Whether the shell passes `text` on as it is. Otherwise there is
    /// something in it that only the shell understands, such as a variable.
    pub is_plain: bool,
}

/// Splits `line` into words like the shell of this system does.
pub fn split_words(line: &str) -> Vec<Word> {
    split_words_of(line, SHELL)
}

fn split_words_of(line: &str, shell: Shell) -> Vec<Word> {
    let mut words = Vec::new();
    let mut word: Option<Word> = None;
    let mut quote = None;
    let mut rest = line;
    while let Some(c) = rest.chars().next() {
        // There can be spaces in a placeholder.
        let placeholder = rest.strip_prefix("{{").and_then(|rest| rest.find("}}"));
        let length = placeholder.map_or(c.len_utf8(), |end| end + "{{}}".len());
        let (part, after) = rest.split_at(length);
        rest = after;

        if quote.is_none() && c.is_whitespace() {
            words.extend(word.take());
            continue;
        }
        let word = word.get_or_insert_with(|| Word {
            text: String::new(),
            is_plain: true,
        });
        if quote == Some(c) {
            quote = None;
        } else if quote.is_none() && (c == '"' || (c == '\'' && shell == Shell::Posix)) {
            quote = Some(c);
        } else {
            word.is_plain &= !is_special(c, quote, shell);
            word.text.push_str(part);
        }
    }
    words.extend(word);
    words
}

/// Whether the shell does something else with `c` than to pass it on, inside
/// of this kind of quotes.
fn is_special(c: char, quote: Option<char>, shell: Shell) -> bool {
    let special = match (shell, quote) {
        (Shell::Posix, None) => "\\$`*?[~;&|<>()#",
        (Shell::Posix, Some('\'')) => "",
        (Shell::Posix, Some(_)) => "\\$`",
        (Shell::Cmd, None) => "%^&|<>()",
        (Shell::Cmd, Some(_)) => "%",
    };
    special.contains(c)
}

/// Quotes `text` as an argument for the shell of this system, if needed.
pub fn quote(text: &str) -> String {
    quote_text(text, None, SHELL)
}

/// Quotes `text` so that the shell passes it on unchanged. `quote` is the kind
/// of quotes the `call_format` already put around it.
fn quote_text(text: &str, quote: Option<char>, shell: Shell) -> String {
    let is_plain = |c: char| c.is_alphanumeric() || "_-./:\\".contains(c);

    match (shell, quote) {
        // Only the path of a script, which can't contain a double quote.
        (Shell::Cmd, Some(_)) => text.to_owned(),
        (_, None) if text.is_empty() => "\"\"".to_owned(),
        (Shell::Cmd, None) if text.chars().all(is_plain) => text.to_owned(),
        (Shell::Cmd, None) => quote_for_cmd(text),
        (Shell::Posix, Some('\'')) => text.replace('\'', r"'\''"),
        (Shell::Posix, Some(_)) => {
            let mut quoted = String::new();
            for c in text.chars() {
                if matches!(c, '\\' | '"' | '$' | '`') {
                    quoted.push('\\');
                }
                quoted.push(c);
            }
            quoted
        }
        (Shell::Posix, None) if text.chars().all(|c| is_plain(c) && c != '\\') => text.to_owned(),
        (Shell::Posix, None) => format!("'{}'", text.replace('\'', r"'\''")),
    }
}

/// Puts `text` in double quotes, for `cmd.exe` and for the program it starts,
/// which each have their own way to read them.
fn quote_for_cmd(text: &str) -> String {
    // The program takes `\"` for a quote that is part of the text. Only in
    // front of a quote, backslashes have to be doubled.
    let mut quoted = String::from('"');
    let mut backslashes = 0;
    for c in text.chars() {
        if c == '"' {
            quoted.push_str(&"\\".repeat(backslashes + 1));
        }
        backslashes = if c == '\\' { backslashes + 1 } else { 0 };
        quoted.push(c);
    }
    quoted.push_str(&"\\".repeat(backslashes));
    quoted.push('"');

    if !text.contains(['"', '%']) {
        return quoted;
    }
    // `cmd.exe` does not know `\"`, and fills in `%NAME%` even in quotes. With
    // a `^` in front of each, it leaves all of these alone.
    let mut escaped = String::new();
    for c in quoted.chars() {
        if "\"%^&|<>()!".contains(c) {
            escaped.push('^');
        }
        escaped.push(c);
    }
    escaped
}

/// Checks that the program `format` starts with is installed.
///
/// Scripts run through a shell, so a missing program surfaces only as a bare
/// "Exit code = 127" once the scan has already finished. Report it up front
/// instead, before a long scan has been wasted.
///
/// # Errors
///
/// Returns an error that names the missing program.
pub fn check_program(format: &str, script_name: &str) -> Result<()> {
    let Some(program) = format.split_whitespace().next() else {
        return Ok(());
    };
    // Paths, quoted programs, assignments (`FOO=bar nmap ...`), subshells and
    // placeholders are left to the shell.
    let is_bare_name = program
        .chars()
        .all(|c| c.is_alphanumeric() || matches!(c, '.' | '-' | '_' | '+'));
    if !is_bare_name || SHELL_WORDS.contains(&program) || !find_programs(program).is_empty() {
        return Ok(());
    }
    Err(anyhow!(
        "The script `{script_name}` runs `{program}`, which is not installed or not in PATH. \
         Install it, or skip scripts with `--scripts none`."
    ))
}

/// Every place `program` is found in `PATH`, in order.
pub fn find_programs(program: &str) -> Vec<PathBuf> {
    let Some(path) = std::env::var_os("PATH") else {
        return Vec::new();
    };
    std::env::split_paths(&path)
        .filter_map(|dir| find_program_in(&dir, program))
        .collect()
}

#[cfg(not(windows))]
pub fn find_program_in(dir: &Path, program: &str) -> Option<PathBuf> {
    Some(dir.join(program)).filter(|path| path.is_file())
}

/// Finds what `cmd.exe` would run, which appends the extensions in `PATHEXT`
/// to a bare name.
#[cfg(windows)]
pub fn find_program_in(dir: &Path, program: &str) -> Option<PathBuf> {
    let extensions = std::env::var("PATHEXT").unwrap_or_else(|_| ".COM;.EXE;.BAT;.CMD".to_owned());
    std::iter::once("")
        .chain(extensions.split(';').filter(|ext| !ext.is_empty()))
        .map(|extension| dir.join(format!("{program}{extension}")))
        .find(|path| path.is_file())
}

/// Makes a `call_format` that starts with `python3` or `python` work on
/// Windows. Does nothing on other systems.
///
/// The installer from python.org has no `python3.exe`, and Windows puts a
/// `python3.exe` and a `python.exe` in `PATH` that only open the Microsoft
/// Store, so scripts written on Linux would not start.
pub fn for_this_system(format: String) -> String {
    #[cfg(windows)]
    let format = replace_python(&format, find_programs);
    format
}

#[cfg(any(windows, test))]
fn replace_python(format: &str, find: impl Fn(&str) -> Vec<PathBuf>) -> String {
    let (program, arguments) = match format.split_once(' ') {
        Some((program, arguments)) => (program, arguments),
        None => (format, ""),
    };
    let other = match program {
        "python3" => "python",
        "python" => "python3",
        _ => return format.to_owned(),
    };
    let installed = |name: &str| {
        find(name)
            .into_iter()
            .find(|path| !path.to_string_lossy().contains("WindowsApps"))
            .map(|path| format!("\"{}\"", path.display()))
    };

    let python = installed(program)
        // The launcher that python.org installs.
        .or_else(|| (!find("py").is_empty()).then(|| "py -3".to_owned()))
        .or_else(|| installed(other))
        .unwrap_or_else(|| program.to_owned());
    format!("{python} {arguments}")
}

#[cfg(test)]
mod tests {
    use super::*;

    fn host(hostname: Option<&str>) -> Host {
        Host {
            ip: "192.0.2.1".parse().unwrap(),
            hostname: hostname.map(ToOwned::to_owned),
            open_ports: vec![22, 80, 443],
            closed_ports: None,
            stopped: false,
        }
    }

    fn script(call_format: &str) -> ScriptFile {
        ScriptFile {
            path: Some(PathBuf::from("/scripts/a.py")),
            call_format: Some(call_format.to_owned()),
            ..ScriptFile::default()
        }
    }

    fn lines(script: &ScriptFile, host: &Host) -> Vec<String> {
        commands_for(script, host)
            .unwrap()
            .into_iter()
            .map(|command| command.line)
            .collect()
    }

    #[test]
    fn words_are_split_like_the_shell_does() {
        let words = |line, shell| -> Vec<(String, bool)> {
            let words = split_words_of(line, shell).into_iter();
            words.map(|word| (word.text, word.is_plain)).collect()
        };
        let plain = |text: &str| (text.to_owned(), true);
        let special = |text: &str| (text.to_owned(), false);

        for shell in [Shell::Posix, Shell::Cmd] {
            assert_eq!(words("  ", shell), []);
            assert_eq!(
                words("-oX  a/{{ ip }}.xml \"b c\"d \"\"", shell),
                [
                    plain("-oX"),
                    plain("a/{{ ip }}.xml"),
                    plain("b cd"),
                    plain("")
                ]
            );
            assert_eq!(words("a|b {{x", shell), [special("a|b"), plain("{{x")]);
        }
        assert_eq!(
            words("'a $b' \"$b\" ~/c d\\ e", Shell::Posix),
            [
                plain("a $b"),
                special("$b"),
                special("~/c"),
                special("d\\"),
                plain("e")
            ]
        );
        assert_eq!(
            words("C:\\a 'b \"%c% & d\" \"e & f\"", Shell::Cmd),
            [
                plain("C:\\a"),
                plain("'b"),
                special("%c% & d"),
                plain("e & f")
            ]
        );
    }

    #[test]
    fn every_placeholder_is_filled_in() {
        let script = script(
            "x {{script}} {{ip}} {{ipversion}} {{hostname}} {{port}} {{ ports }} {{service}} {{open_port_count}}",
        );

        assert_eq!(
            lines(&script, &host(Some("example.com"))),
            ["x /scripts/a.py 192.0.2.1 4 example.com 22,80,443 22,80,443 ssh,http,https 3"]
        );
        for name in PLACEHOLDERS {
            assert!(check_placeholders(&format!("x {{{{{name}}}}}")).is_ok());
        }
        // These are only for the Nmap call of `--nse`.
        for name in ["nse", "nse_args", "target"] {
            assert!(check_placeholders(&format!("x {{{{{name}}}}}")).is_err());
        }
    }

    #[test]
    fn default_nmap_command_is_unchanged() {
        let mut script = super::super::default_script();
        assert_eq!(
            lines(&script, &host(None)),
            ["nmap -vvv -p 22,80,443 -4 192.0.2.1"]
        );

        script.call_format = script.call_format.map(|format| format + " -A");
        let host = Host {
            ip: "2001:db8::1".parse().unwrap(),
            hostname: None,
            open_ports: vec![80],
            closed_ports: None,
            stopped: false,
        };
        assert_eq!(lines(&script, &host), ["nmap -vvv -p 80 -6 2001:db8::1 -A"]);
    }

    #[test]
    fn ports_are_joined_with_the_separator_of_the_script() {
        let script = ScriptFile {
            ports_separator: Some(" ".to_owned()),
            ..script("x {{port}}")
        };
        assert_eq!(lines(&script, &host(None)), ["x 22 80 443"]);
    }

    #[test]
    fn each_port_gives_one_command_per_matching_port() {
        let script = ScriptFile {
            port: Some("80,443,8443".parse().unwrap()),
            ..script("x {{each_port}} {{service}} {{ports}}")
        };

        let commands = commands_for(&script, &host(None)).unwrap();

        assert_eq!(
            commands,
            [
                ScriptCommand {
                    line: "x 80 http 80,443".to_owned(),
                    ports: vec![80],
                    xml: None,
                },
                ScriptCommand {
                    line: "x 443 https 80,443".to_owned(),
                    ports: vec![443],
                    xml: None,
                },
            ]
        );
    }

    #[test]
    fn script_does_not_run_when_its_ports_are_closed() {
        let script = ScriptFile {
            port: Some("8080".parse().unwrap()),
            ..script("x {{ip}} {{port}}")
        };
        assert!(commands_for(&script, &host(None)).unwrap().is_empty());
    }

    #[test]
    fn hostname_falls_back_to_the_ip() {
        let script = script("x {{hostname}}");

        for unknown in [
            None,
            Some("$(reboot).example.com"),
            Some("-oN"),
            Some("a b"),
        ] {
            assert_eq!(lines(&script, &host(unknown)), ["x 192.0.2.1"]);
        }
        assert_eq!(
            lines(&script, &host(Some("bücher.example"))),
            ["x bücher.example"]
        );
    }

    #[test]
    fn script_without_a_path_is_an_error() {
        let script = ScriptFile {
            path: None,
            ..script("run {{script}} {{ip}} {{port}}")
        };
        let error = commands_for(&script, &host(None)).unwrap_err();
        assert!(error.to_string().contains("no file path"));
    }

    #[test]
    #[cfg(unix)]
    fn script_path_that_is_not_utf8_is_an_error() {
        use std::os::unix::ffi::OsStrExt;
        let path = std::ffi::OsStr::from_bytes(b"/tmp/\xffbad.txt");
        let script = ScriptFile {
            path: Some(PathBuf::from(path)),
            ..script("run {{script}}")
        };
        let error = commands_for(&script, &host(None)).unwrap_err();
        assert!(error.to_string().contains("not valid UTF-8"));
    }

    fn render_path(format: &str, shell: Shell, path: &str) -> String {
        render(format, shell, |_| Ok(path.to_owned())).unwrap()
    }

    #[test]
    fn paths_are_quoted_for_sh_when_needed() {
        let render = |format, path| render_path(format, Shell::Posix, path);

        assert_eq!(render("sh {{script}} 1", "/a/b-1.sh"), "sh /a/b-1.sh 1");
        assert_eq!(render("sh {{script}} 1", "/a b/c.sh"), "sh '/a b/c.sh' 1");
        assert_eq!(render("sh {{script}}", "/it's.sh"), r"sh '/it'\''s.sh'");
        // Quotes in the format are respected, not doubled.
        assert_eq!(render("sh \"{{script}}\"", "/a b.sh"), "sh \"/a b.sh\"");
        assert_eq!(render("sh \"{{script}}\"", "/$a.sh"), "sh \"/\\$a.sh\"");
        assert_eq!(render("sh '{{script}}'", "/$a b.sh"), "sh '/$a b.sh'");
        assert_eq!(render(r#"x \" {{script}}"#, "/a b"), r#"x \" '/a b'"#);
    }

    /// #513: backslashes got lost, and paths with spaces were split.
    #[test]
    fn paths_are_quoted_for_cmd_when_needed() {
        let render = |format, path| render_path(format, Shell::Cmd, path);

        assert_eq!(
            render("py {{script}} 1", r"C:\Users\me\.rustscan_scripts\a.py"),
            r"py C:\Users\me\.rustscan_scripts\a.py 1"
        );
        assert_eq!(
            render("py {{script}} 1", r"C:\Users\Jo Doe\a.py"),
            r#"py "C:\Users\Jo Doe\a.py" 1"#
        );
        assert_eq!(
            render("py \"{{script}}\"", r"C:\Jo & Co\a.py"),
            r#"py "C:\Jo & Co\a.py""#
        );
        assert_eq!(
            render("echo it's {{script}}", r"C:\a b.py"),
            r#"echo it's "C:\a b.py""#
        );
    }

    #[test]
    fn text_is_quoted_for_cmd() {
        let quote = |text| quote_text(text, None, Shell::Cmd);

        assert_eq!(quote("vuln"), "vuln");
        assert_eq!(quote(""), r#""""#);
        assert_eq!(quote("safe & (vuln)"), r#""safe & (vuln)""#);
        assert_eq!(quote(r"C:\my scripts\"), r#""C:\my scripts\\""#);
        assert_eq!(quote("50%"), r#"^"50^%^""#);
        assert_eq!(quote(r#"a="b & c""#), r#"^"a=\^"b ^& c\^"^""#);
        assert_eq!(quote(r#"a\"b"#), r#"^"a\\\^"b^""#);
    }

    /// Lets the shell of this system start a program that prints its
    /// arguments, one per line.
    #[test]
    fn quoted_text_reaches_the_program_unchanged() {
        let program = if cfg!(windows) {
            r#"python -c "import sys; print('\n'.join(sys.argv[1:]))""#
        } else {
            r"printf '%s\n'"
        };
        let arguments = [
            "vuln",
            "",
            "(safe or default) and http-*",
            r"C:\my scripts\",
            r"\\server\a b",
            r#"http.useragent="Mozilla/5.0 (X; Y) & more",b='c'"#,
            r#"end\" "#,
            "%PATH% $PATH `id` ^ | < > ! {{ip}}",
            "it's",
        ];
        let quoted: Vec<String> = arguments.iter().map(|text| quote(text)).collect();
        let line = format!("{program} {}", quoted.join(" "));

        let outcome = super::super::process::run(&line, Default::default()).unwrap();

        let stdout = String::from_utf8(outcome.stdout).unwrap();
        let printed: Vec<&str> = stdout.lines().collect();
        assert_eq!(
            printed,
            arguments,
            "{}",
            String::from_utf8_lossy(&outcome.stderr)
        );
    }

    #[test]
    fn missing_program_is_reported() {
        let error = check_program("definitely-not-a-real-binary {{ip}}", "a.py").unwrap_err();
        let error = error.to_string();
        assert!(error.contains("`definitely-not-a-real-binary`"));
        assert!(error.contains("`a.py`"));
    }

    #[test]
    fn programs_that_exist_or_are_left_to_the_shell_are_accepted() {
        for format in [
            // Present on every platform the tests run on.
            "sh -c true {{ip}}",
            "{{script}} {{ip}} {{port}}",
            "FOO=bar definitely-not-a-real-binary",
            "/opt/custom/nmap {{ip}}",
            r#""C:\Program Files\Nmap\nmap.exe" {{ip}}"#,
            "cd /tmp && ls",
            "for p in 1 2; do echo $p; done",
            "",
        ] {
            assert!(check_program(format, "a").is_ok(), "{:?}", format);
        }
    }

    #[test]
    fn python_is_found_on_windows() {
        const STORE: &str = r"C:\Users\me\AppData\Local\Microsoft\WindowsApps\python3.exe";
        const REAL: &str = r"C:\Python314\python.exe";
        let replace = |installed: &'static [(&str, &str)]| {
            replace_python("python3 {{script}} {{ip}}", |name| {
                installed
                    .iter()
                    .filter(|(program, _)| *program == name)
                    .map(|(_, path)| PathBuf::from(path))
                    .collect()
            })
        };

        assert_eq!(
            replace(&[("python3", STORE), ("python3", REAL)]),
            format!("\"{REAL}\" {{{{script}}}} {{{{ip}}}}")
        );
        assert_eq!(
            replace(&[("python3", STORE), ("py", r"C:\Windows\py.exe")]),
            "py -3 {{script}} {{ip}}"
        );
        assert_eq!(
            replace(&[("python3", STORE), ("python", REAL)]),
            format!("\"{REAL}\" {{{{script}}}} {{{{ip}}}}")
        );
        // Python from the Store itself.
        assert_eq!(replace(&[("python3", STORE)]), "python3 {{script}} {{ip}}");
        assert_eq!(replace_python("perl x", |_| Vec::new()), "perl x");
    }
}
