//! Runs Nmap's scripts (NSE) on the ports RustScan found, for `--nse`.
//!
//! RustScan has no NSE of its own. It asks the installed Nmap which scripts a
//! `--nse` value selects, which also finds mistakes before the scan starts,
//! and runs them with `nmap --script`. `docs/nse-native-feasibility.md` says
//! why.

use super::nmap_xml::{self, NseScript, ScriptList};
use super::{command, process, Host, ScriptFile};
use crate::input::Opts;
use anyhow::{anyhow, Result};
use itertools::Itertools;
use std::collections::{BTreeMap, BTreeSet};
use std::fmt::Write;
use std::iter::Peekable;
use std::net::ToSocketAddrs;
use std::path::{Path, PathBuf};
use std::process::{Command, Stdio};
use std::str::SplitWhitespace;

/// The categories of scripts that can do harm.
const RISKY_CATEGORIES: [&str; 4] = ["brute", "dos", "exploit", "intrusive"];

pub(super) const INSTALL_HINT: &str = if cfg!(windows) {
    "Install it with `winget install Insecure.Nmap`, or from https://nmap.org/download"
} else if cfg!(target_os = "macos") {
    "Install it with `brew install nmap`, or from https://nmap.org/download"
} else {
    "Install the package `nmap`, for example with `sudo apt install nmap`"
};

/// The values for `{{nse}}` and `{{nse_args}}` in the `call_format` of the
/// Nmap call for `--nse`.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct NseCall {
    /// For `nmap --script`.
    pub scripts: String,
    /// For `nmap --script-args`.
    pub args: String,
}

/// Prepares the Nmap call for `--nse rules`, and a warning if it runs scripts
/// that can do harm.
///
/// # Errors
///
/// Returns an error if Nmap is not installed or does not accept `rules`.
pub fn init(rules: &str, opts: &Opts) -> Result<(ScriptFile, Option<String>)> {
    let nmap = Nmap::find()?;
    let selection = nmap.select(rules, opts.nse_path.as_deref())?;
    if selection.scripts.is_empty() {
        return Err(anyhow!("`--nse {rules}` selects no scripts"));
    }
    let warning = describe_risk(&selection.scripts);
    Ok((nmap_call(&nmap.program, selection.rules, opts), warning))
}

fn nmap_call(program: &Path, scripts: String, opts: &Opts) -> ScriptFile {
    // The host has an open port, so there is no need to check if it is up.
    let mut call_format = format!("{} -Pn", command::quote(&program.to_string_lossy()));
    if opts.udp {
        call_format.push_str(" -sU");
    }
    call_format.push_str(" -p {{port}} -{{ipversion}} --script {{nse}}");
    if opts.nse_args.is_some() {
        call_format.push_str(" --script-args {{nse_args}}");
    }
    call_format.push_str(" {{target}}");

    ScriptFile {
        call_format: Some(call_format),
        nse: Some(NseCall {
            scripts,
            args: opts.nse_args.clone().unwrap_or_default(),
        }),
        ..ScriptFile::default()
    }
}

/// What to call `host` when talking to Nmap: the name the user gave, because
/// many web servers and TLS need it. Nmap looks the name up again, so it has
/// to be known to this system and still stand for the scanned address.
pub fn target(host: &Host) -> String {
    host.plain_hostname()
        .filter(|name| {
            (*name, 0)
                .to_socket_addrs()
                .is_ok_and(|mut addresses| addresses.any(|address| address.ip() == host.ip))
        })
        .map_or_else(|| host.ip.to_string(), ToOwned::to_owned)
}

/// Lists the scripts that `--nse` selects, or all of them without `--nse`.
///
/// # Errors
///
/// Returns an error if Nmap is not installed or does not accept the value of
/// `--nse`.
pub fn list(opts: &Opts) -> Result<String> {
    let nmap = Nmap::find()?;
    let rules = opts.nse.as_deref().unwrap_or("all");
    let selection = nmap.select(rules, opts.nse_path.as_deref())?;
    Ok(format!(
        "Nmap: {}\n{}",
        nmap.program.display(),
        describe(&selection, rules)
    ))
}

fn describe(selection: &Selection, rules: &str) -> String {
    let mut scripts: Vec<&NseScript> = selection.scripts.iter().collect();
    scripts.sort_by_key(|script| script.name());

    let mut categories: BTreeMap<&str, usize> = BTreeMap::new();
    for category in scripts.iter().flat_map(|script| &script.categories) {
        *categories.entry(category).or_default() += 1;
    }
    let categories: Vec<String> = categories
        .iter()
        .map(|(category, count)| format!("{category} ({count})"))
        .collect();

    let mut text = format!(
        "Folder: {}\nCategories: {}\n\n--nse \"{rules}\" selects {} scripts:\n",
        selection.directory,
        categories.join(", "),
        scripts.len()
    );
    // On Windows, the separator after it can be a slash or a backslash.
    let nmap_folder = selection.directory.trim_end_matches(['/', '\\']);
    let width = scripts.iter().map(|script| script.name().len()).max();
    for script in scripts {
        let mut categories = script.categories.clone();
        categories.sort_unstable();
        let _ = write!(
            text,
            "  {:width$}  {}",
            script.name(),
            categories.join(", "),
            width = width.unwrap_or_default()
        );
        if !script.path.starts_with(nmap_folder) {
            let _ = write!(text, "  ({})", script.path);
        }
        text.push('\n');
    }
    text.push_str("\n`nmap --script-help NAME` shows what a script does.");
    text
}

/// Warns about the scripts that can do harm, if there are any.
fn describe_risk(scripts: &[NseScript]) -> Option<String> {
    let is_risky = |category: &&String| RISKY_CATEGORIES.contains(&category.as_str());
    let risky: Vec<&NseScript> = scripts
        .iter()
        .filter(|script| script.categories.iter().any(|category| is_risky(&category)))
        .collect();
    if risky.is_empty() {
        return None;
    }

    let categories: BTreeSet<&str> = risky
        .iter()
        .flat_map(|script| script.categories.iter().filter(is_risky))
        .map(String::as_str)
        .collect();
    let categories: Vec<&str> = categories.into_iter().collect();
    Some(format!(
        "{} of the {} NSE scripts to run are in these categories: {}. They can crash a service, lock \
         accounts or break in, so only run them on hosts you have permission to attack. \
         Add --nse-list to see them.",
        risky.len(),
        scripts.len(),
        categories.join(", ")
    ))
}

/// The scripts that a `--nse` value stands for.
#[derive(Debug, Default, PartialEq, Eq)]
struct Selection {
    /// What to give to `nmap --script` to run them.
    rules: String,
    scripts: Vec<NseScript>,
    /// The folder with Nmap's own scripts.
    directory: String,
}

/// The installed Nmap.
#[derive(Debug)]
struct Nmap {
    program: PathBuf,
}

impl Nmap {
    fn find() -> Result<Self> {
        command::find_programs("nmap")
            .into_iter()
            .next()
            .or_else(|| {
                usual_folders()
                    .iter()
                    .find_map(|folder| command::find_program_in(folder, "nmap"))
            })
            .map(|program| Self { program })
            .ok_or_else(|| {
                anyhow!(
                    "NSE scripts need Nmap, which is not installed or not in PATH. {INSTALL_HINT}"
                )
            })
    }

    /// Asks Nmap which scripts `rules` select. This respects everything that
    /// decides where Nmap looks for them, such as `NMAPDIR` and `~/.nmap`.
    fn script_list(&self, rules: &str) -> Result<ScriptList> {
        let mut command = Command::new(&self.program);
        command
            .args(["--script-help", rules, "-oX", "-"])
            .stdin(Stdio::null());
        process::detach(&mut command);
        let output = command
            .output()
            .map_err(|error| anyhow!("Can't run {}: {error}", self.program.display()))?;
        if !output.status.success() {
            let message = String::from_utf8_lossy(&output.stderr);
            if message.contains("could not locate nse_main.lua") {
                return Err(anyhow!(
                    "{} has no NSE scripts. On some systems, such as Alpine Linux, they are in \
                     the package `nmap-scripts`.",
                    self.program.display()
                ));
            }
            return Err(anyhow!(
                "Nmap does not accept `--nse {rules}`: {}",
                shorten_error(&message)
            ));
        }
        nmap_xml::parse_script_list(&String::from_utf8_lossy(&output.stdout))
            .map_err(|error| anyhow!("Can't read the script list from Nmap: {error}"))
    }

    /// Finds the scripts for `rules`, in `folder` as well if there is one.
    fn select(&self, rules: &str, folder: Option<&Path>) -> Result<Selection> {
        let Some(folder) = folder else {
            let list = self.script_list(rules)?;
            return Ok(Selection {
                rules: rules.to_owned(),
                scripts: list.scripts,
                directory: list.directory,
            });
        };

        let own = self.scripts_in(folder)?;
        let mut selection = select_with(rules, &own.scripts, |rule| {
            self.script_list(rule).map(|list| list.scripts)
        })?;
        selection.directory = own.directory;
        Ok(selection)
    }

    /// The scripts in the user's own `folder`.
    fn scripts_in(&self, folder: &Path) -> Result<ScriptList> {
        let folder = super::full_path(&super::expand_home(&folder.to_string_lossy())?);
        if !folder.is_dir() {
            return Err(anyhow!("Can't find the NSE folder {}", folder.display()));
        }
        // Nmap wants the slash at the end of a folder.
        let mut list = self.script_list(&format!("{}/", folder.display()))?;
        if list.scripts.is_empty() {
            return Err(anyhow!("There are no .nse files in {}", folder.display()));
        }
        for script in &mut list.scripts {
            let file = folder.join(script.file_name());
            script.path = file.to_string_lossy().into_owned();
        }
        Ok(list)
    }
}

/// Where Nmap is installed if it is not in `PATH`.
fn usual_folders() -> Vec<PathBuf> {
    if cfg!(windows) {
        ["ProgramFiles(x86)", "ProgramFiles"]
            .iter()
            .filter_map(std::env::var_os)
            .map(|folder| Path::new(&folder).join("Nmap"))
            .collect()
    } else {
        // Homebrew on Apple chips, MacPorts and Snap are often missing.
        [
            "/usr/bin",
            "/usr/local/bin",
            "/opt/homebrew/bin",
            "/opt/local/bin",
            "/snap/bin",
        ]
        .iter()
        .map(PathBuf::from)
        .collect()
    }
}

/// Gets to the point of an error from Nmap's script engine, which looks like
///
/// ```text
/// NSE: failed to initialize the script engine:
/// /usr/share/nmap/nse_main.lua:829: 'x' did not match a category, filename, or directory
/// stack traceback:
/// ```
fn shorten_error(stderr: &str) -> &str {
    stderr
        .lines()
        .find_map(|line| line.split_once("nse_main.lua:")?.1.split_once(": "))
        .map_or(stderr, |(_, message)| message)
        .trim()
}

/// Selects from the user's `own` scripts and, with `ask_nmap`, from those
/// Nmap knows.
///
/// Nmap can only find scripts outside of its folders by their path, so the
/// scripts that a rule selects from `own` are added to the rules one by one.
fn select_with(
    rules: &str,
    own: &[NseScript],
    ask_nmap: impl Fn(&str) -> Result<Vec<NseScript>>,
) -> Result<Selection> {
    let mut selection = Selection::default();
    let mut selected_rules = Vec::new();

    for rule in rules.split(',').map(str::trim) {
        // A plus sign makes a script run on every port.
        let (plus, rule) = match rule.strip_prefix('+') {
            Some(rule) => ("+", rule),
            None => ("", rule),
        };
        let matching: Vec<&NseScript> = own.iter().filter(|script| selects(rule, script)).collect();

        // A script of the user goes before one that has the same name.
        if !matching.iter().any(|script| script.name() == rule) {
            match ask_nmap(rule) {
                Ok(scripts) => {
                    selected_rules.push(format!("{plus}{rule}"));
                    selection.scripts.extend(scripts);
                }
                Err(error) if matching.is_empty() => return Err(error),
                // The rule is only for the user's scripts.
                Err(_) => {}
            }
        }
        for script in matching {
            selected_rules.push(format!("{plus}{}", script.path));
            selection.scripts.push(script.clone());
        }
    }

    selection.rules = selected_rules.join(",");
    let scripts = selection.scripts.into_iter();
    selection.scripts = scripts.unique_by(|script| script.path.clone()).collect();
    Ok(selection)
}

type Tokens<'r> = Peekable<SplitWhitespace<'r>>;

/// Whether `rule` selects `script`, by the same rules as `nmap --script`: a
/// name, which can have a `*` in it, a category, or several of these with
/// `and`, `or`, `not` and parentheses.
///
/// Never selects anything if `rule` is something else, such as a path.
fn selects(rule: &str, script: &NseScript) -> bool {
    let rule = rule.replace('(', " ( ").replace(')', " ) ");
    let mut tokens = rule.split_whitespace().peekable();
    any_of(&mut tokens, script) == Some(true) && tokens.next().is_none()
}

/// Reads terms separated by `or`. `None` means that they are not valid.
fn any_of(tokens: &mut Tokens, script: &NseScript) -> Option<bool> {
    let mut selected = all_of(tokens, script)?;
    while tokens
        .next_if(|token| token.eq_ignore_ascii_case("or"))
        .is_some()
    {
        selected |= all_of(tokens, script)?;
    }
    Some(selected)
}

/// Reads terms separated by `and`.
fn all_of(tokens: &mut Tokens, script: &NseScript) -> Option<bool> {
    let mut selected = term(tokens, script)?;
    while tokens
        .next_if(|token| token.eq_ignore_ascii_case("and"))
        .is_some()
    {
        selected &= term(tokens, script)?;
    }
    Some(selected)
}

fn term(tokens: &mut Tokens, script: &NseScript) -> Option<bool> {
    let token = tokens.next()?;
    match token.to_lowercase().as_str() {
        "not" => term(tokens, script).map(|selected| !selected),
        "(" => {
            let selected = any_of(tokens, script)?;
            tokens.next_if_eq(&")")?;
            Some(selected)
        }
        ")" | "and" | "or" => None,
        "all" => Some(true),
        category if script.categories.iter().any(|name| name == category) => Some(true),
        _ => Some(matches_name(
            token.strip_suffix(".nse").unwrap_or(token),
            script.name(),
        )),
    }
}

/// Compares a name with a pattern in which `*` stands for any text.
fn matches_name(pattern: &str, name: &str) -> bool {
    let Some((start, rest)) = pattern.split_once('*') else {
        return pattern == name;
    };
    name.strip_prefix(start).is_some_and(|name| {
        name.char_indices()
            .map(|(i, _)| i)
            .chain([name.len()])
            .any(|i| matches_name(rest, &name[i..]))
    })
}

impl NseScript {
    fn file_name(&self) -> &str {
        self.path.rsplit(['/', '\\']).next().unwrap_or_default()
    }

    /// The name that Nmap shows, such as `http-title`.
    pub fn name(&self) -> &str {
        let file_name = self.file_name();
        file_name.strip_suffix(".nse").unwrap_or(file_name)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::scripts::commands_for;

    fn script(path: &str, categories: &[&str]) -> NseScript {
        NseScript {
            path: path.to_owned(),
            categories: categories.iter().map(ToString::to_string).collect(),
        }
    }

    fn host(hostname: Option<&str>) -> Host {
        Host {
            ip: "127.0.0.1".parse().unwrap(),
            hostname: hostname.map(ToOwned::to_owned),
            open_ports: vec![80, 443],
            closed_ports: None,
            stopped: false,
        }
    }

    fn line(opts: &Opts, scripts: &str, host: &Host) -> String {
        let call = nmap_call(Path::new("/usr/bin/nmap"), scripts.to_owned(), opts);
        let mut commands = commands_for(&call, host).unwrap();
        assert_eq!(commands.len(), 1);
        commands.remove(0).line
    }

    #[test]
    fn nmap_runs_the_scripts_on_the_open_ports() {
        let mut opts = Opts::default();
        assert_eq!(
            line(&opts, "vuln", &host(None)),
            "/usr/bin/nmap -Pn -p 80,443 -4 --script vuln 127.0.0.1"
        );

        opts.udp = true;
        let ipv6 = Host {
            ip: "2001:db8::1".parse().unwrap(),
            ..host(None)
        };
        assert_eq!(
            line(&opts, "vuln", &ipv6),
            "/usr/bin/nmap -Pn -sU -p 80,443 -6 --script vuln 2001:db8::1"
        );
    }

    #[test]
    #[cfg(not(windows))]
    fn scripts_and_arguments_are_quoted_and_not_searched_for_placeholders() {
        let opts = Opts {
            nse_args: Some("a={{ip}},b=\"it's\"".to_owned()),
            ..Opts::default()
        };
        assert_eq!(
            line(&opts, "(safe or vuln) and http-*", &host(None)),
            "/usr/bin/nmap -Pn -p 80,443 -4 --script '(safe or vuln) and http-*' \
             --script-args 'a={{ip}},b=\"it'\\''s\"' 127.0.0.1"
        );
    }

    #[test]
    fn target_is_the_name_only_if_it_stands_for_the_address() {
        // `localhost` can be ::1 only, but 127.0.0.1 is always there in CI.
        assert_eq!(target(&host(Some("localhost"))), "localhost");
        assert_eq!(target(&host(None)), "127.0.0.1");

        let other = Host {
            ip: "192.0.2.1".parse().unwrap(),
            ..host(Some("localhost"))
        };
        assert_eq!(target(&other), "192.0.2.1");
        assert_eq!(target(&host(Some("-oN"))), "127.0.0.1");
    }

    #[test]
    fn rules_select_scripts_like_nmap_does() {
        let script = script("/x/http-title.nse", &["default", "safe"]);
        for rule in [
            "http-title",
            "http-title.nse",
            "http-*",
            "*title",
            "h*-*le",
            "*",
            "all",
            "safe",
            "SAFE",
            "not vuln",
            "safe and http-*",
            "vuln or safe",
            // `and` goes before `or`.
            "safe or vuln and dos",
            "(vuln or safe) and not (dos or brute)",
            "not(vuln)and safe",
            "not not safe",
        ] {
            assert!(selects(rule, &script), "{}", rule);
        }
        for rule in [
            "",
            "http",
            "title",
            "HTTP-TITLE",
            "*titles",
            "http-*-title",
            "vuln",
            "not safe",
            "(safe or vuln) and dos",
            // Not valid.
            "safe http-title",
            "(safe",
            "safe)",
            "safe and",
            "or safe",
            "not",
            "()",
            // Left to Nmap.
            "./http-title.nse",
            "/x/",
        ] {
            assert!(!selects(rule, &script), "{}", rule);
        }
    }

    /// Selects from two scripts in `/mine` and from `http-title` and
    /// `smb-flood`, which stand for those that come with Nmap.
    fn select_from_both(rules: &str) -> Result<(String, Vec<String>)> {
        let own = [
            script("/mine/http-title.nse", &["safe"]),
            script("/mine/my-check.nse", &["vuln"]),
        ];
        let nmap = [
            script("/nmap/http-title.nse", &["safe"]),
            script("/nmap/smb-flood.nse", &["dos"]),
        ];
        let selection = select_with(rules, &own, |rule| {
            let found: Vec<NseScript> = nmap
                .iter()
                .filter(|script| selects(rule, script))
                .cloned()
                .collect();
            if found.is_empty() {
                Err(anyhow!("'{rule}' did not match"))
            } else {
                Ok(found)
            }
        })?;
        let paths = selection.scripts.into_iter().map(|script| script.path);
        Ok((selection.rules, paths.collect()))
    }

    #[test]
    fn own_scripts_are_selected_by_path() {
        for (rules, expected) in [
            ("my-check", "/mine/my-check.nse"),
            ("+my-check", "+/mine/my-check.nse"),
            ("my-*, dos", "/mine/my-check.nse,dos"),
            // The user's own script replaces the one with the same name.
            ("http-title", "/mine/http-title.nse"),
            ("safe", "safe,/mine/http-title.nse"),
            ("+smb-*", "+smb-*"),
        ] {
            assert_eq!(select_from_both(rules).unwrap().0, expected);
        }

        let (_, paths) = select_from_both("vuln or dos,my-*").unwrap();
        assert_eq!(paths, ["/nmap/smb-flood.nse", "/mine/my-check.nse"]);

        let error = select_from_both("my-check,nothing").unwrap_err();
        assert_eq!(error.to_string(), "'nothing' did not match");
    }

    #[test]
    fn only_scripts_that_can_do_harm_are_warned_about() {
        let safe = script("a.nse", &["default", "safe"]);
        assert_eq!(describe_risk(std::slice::from_ref(&safe)), None);

        let warning = describe_risk(&[
            safe,
            script("b.nse", &["vuln", "intrusive", "dos"]),
            script("c.nse", &["brute", "intrusive"]),
        ])
        .unwrap();
        assert!(
            warning.starts_with(
                "2 of the 3 NSE scripts to run are in these categories: brute, dos, intrusive. "
            ),
            "{}",
            warning
        );
    }

    #[test]
    fn list_shows_categories_and_where_own_scripts_are() {
        let selection = Selection {
            rules: String::new(),
            scripts: vec![
                script("/mine/z.nse", &["safe"]),
                script(r"C:\Nmap/scripts\http-title.nse", &["safe", "default"]),
            ],
            directory: r"C:\Nmap/scripts/".to_owned(),
        };
        assert_eq!(
            describe(&selection, "safe"),
            "Folder: C:\\Nmap/scripts/\nCategories: default (1), safe (2)\n\n\
             --nse \"safe\" selects 2 scripts:\n\
             \u{20} http-title  default, safe\n\
             \u{20} z           safe  (/mine/z.nse)\n\n\
             `nmap --script-help NAME` shows what a script does."
        );
    }

    #[test]
    fn errors_from_nmap_are_shortened() {
        let error = "NSE: failed to initialize the script engine:\n\
                     ...usr/bin/../share/nmap/nse_main.lua:829: 'a: b' did not match a category\n\
                     stack traceback:\n\t[C]: in function 'error'\n\nQUITTING!\n";
        assert_eq!(shorten_error(error), "'a: b' did not match a category");
        assert_eq!(shorten_error("could not start\n"), "could not start");
    }
}
