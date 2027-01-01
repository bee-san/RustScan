//! Scripting Engine to run scripts based on tags.
//!
//! This module serves to select and run the scripts asked for with
//! `--scripts`. The user guide is `docs/scripting.md`.
//!
//! ## `--scripts`
//!
//! - `default` runs the Nmap call embedded in RustScan, which has no NSE
//!   scripts in it. Without Nmap, it runs nothing.
//! - `none` runs nothing, this replaces the removed `--no-nmap` option.
//! - `custom` runs the user's own scripts, see below.
//! - `list` shows what `custom` would run, and why, without scanning.
//!
//! ## Custom scripts
//!
//! [`ScriptConfig`] is read from `~/.rustscan_scripts.toml`. Every file in
//! `~/.rustscan_scripts`, or in the `directory` set there, that starts with a
//! header is a [`ScriptFile`].
//!
//! A script is selected if it has all the `tags` of the config, and may have
//! more. If the config has `ports`, a script that names the ports it is for
//! has to name one of those too.
//!
//! A selected script runs on a host if one of its own ports is open there, or
//! on every host with an open port if it names none.
//!
//! ## Running
//!
//! `ScriptRunner` takes the hosts as their scans finish and runs the
//! scripts through the system's shell, with the placeholders in their
//! `call_format` filled in.
//!
//! ## `--nse`
//!
//! Nmap's own scripts are run by Nmap. To the runner, that is one more
//! [`ScriptFile`], which takes the place of the default Nmap call.

#![allow(clippy::module_name_repetitions)]

mod command;
mod header;
mod nmap_xml;
mod nse;
mod nuclei;
mod process;
mod runner;
mod services;

pub use command::{commands_for, ScriptCommand};
pub use header::ScriptFile;
pub use nmap_xml::{NseResult, XmlOutput};
pub use nse::{list as list_nse_scripts, NseCall};
pub use nuclei::{NucleiFinding, NucleiTemplates};
pub use runner::{run_scripts, RunnerOptions, ScriptEvent, ScriptResult, ScriptRunner};
pub use services::name_of as service_name;

use crate::input::{Opts, PortRanges, ScriptsOutput, ScriptsRequired};
use anyhow::{anyhow, Result};
use log::debug;
use serde_derive::{Deserialize, Serialize};
use std::fmt::Write;
use std::fs;
use std::net::IpAddr;
use std::path::{Path, PathBuf};

static DEFAULT: &str = r#"tags = ["core_approved", "RustScan", "default"]
developer = [ "RustScan", "https://github.com/RustScan" ]
ports_separator = ","
call_format = "nmap -vvv -p {{port}} -{{ipversion}} {{ip}}"
"#;

/// TOML reads a backslash in double quotes as the start of an escape.
const WINDOWS_PATH_HINT: &str =
    ". Write Windows paths in single quotes: directory = 'C:\\Users\\you\\scripts'";

/// How many seconds longer than its scripts Nmap may run: it also has to start,
/// check the ports and, with `-sV`, the services.
const NMAP_EXTRA_TIME: u64 = 30;

const GUIDE: &str = "https://github.com/bee-san/RustScan/blob/master/docs/scripting.md";

/// A scanned host for the scripts to run on.
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct Host {
    pub ip: IpAddr,
    /// The name the user gave for this address, if any.
    pub hostname: Option<String>,
    pub open_ports: Vec<u16>,
    /// Only known with `--closed`.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub closed_ports: Option<Vec<u16>>,
    /// True when the scan stopped on this host after it reached the
    /// open-port limit (`--max-open-ports-per-host`). Its ports are probably
    /// made up by a firewall that answers on every port, so nothing runs on
    /// it.
    #[serde(skip_serializing_if = "is_false")]
    pub stopped: bool,
}

/// Leaves out a `false` field of the JSON that scripts print.
fn is_false(value: &bool) -> bool {
    !value
}

/// The scripts to run, and what the user should know about the others.
#[derive(Debug, Default)]
pub struct SelectedScripts {
    pub scripts: Vec<ScriptFile>,
    pub warnings: Vec<String>,
}

/// Finds the scripts to run for `--scripts` and `--nse`.
///
/// The default Nmap call is left out, with a warning, if there is no Nmap: the
/// user did not ask for it, and still wants to know the open ports.
///
/// # Errors
///
/// Returns an error if the script config or folder can't be read, if a custom
/// script can't run because its program is not installed, or if `--nse` is
/// given and Nmap is not installed or does not accept its value.
pub fn init_scripts(opts: &Opts) -> Result<SelectedScripts> {
    let mut selected = match opts.scripts {
        ScriptsRequired::None | ScriptsRequired::List => SelectedScripts::default(),
        // Shows nothing that the call for `--nse` does not show.
        ScriptsRequired::Default if opts.nse.is_some() => SelectedScripts::default(),
        ScriptsRequired::Default if command::find_programs("nmap").is_empty() => SelectedScripts {
            scripts: Vec::new(),
            warnings: vec![format!(
                "Nmap is not installed or not in PATH, so RustScan only lists the open ports. {}. \
                 To leave out Nmap and this warning, use `--scripts none`.",
                nse::INSTALL_HINT
            )],
        },
        ScriptsRequired::Default => SelectedScripts {
            scripts: vec![default_script()],
            warnings: Vec::new(),
        },
        ScriptsRequired::Custom => ScriptFolder::read(opts.scripts_config.as_deref())?.select(),
    };
    if let Some(rules) = &opts.nse {
        let (script, warning) = nse::init(rules, opts)?;
        selected.scripts.push(script);
        selected.warnings.extend(warning);
    }

    // Everything after `--` goes to the end of the command.
    let extra = opts.command.join(" ");
    command::check_placeholders(&extra)?;
    for script in &mut selected.scripts {
        if script.is_nmap_call() {
            limit_nmap_scripts(script, opts.scripts_timeout);
        }
        let name = script.name();
        let wants_xml = script.is_nmap_call() && opts.scripts_output == ScriptsOutput::Json;
        let Some(call_format) = &mut script.call_format else {
            continue;
        };
        command::check_program(call_format, &name)?;
        if wants_xml {
            // Nmap writes XML to one place only, and the user's goes first.
            match XmlOutput::from_arguments(&extra) {
                Ok(Some(output)) => script.xml = Some(output),
                Ok(None) => {
                    call_format.push_str(" -oX -");
                    script.xml = Some(XmlOutput::Stdout);
                }
                Err(error) => selected.warnings.push(format!(
                    "The JSON output has no `nse`, the results of Nmap's scripts, because {error}. \
                     Use -oX or -oA with a plain file name, or neither."
                )),
            }
        }
        if !extra.is_empty() {
            call_format.push(' ');
            call_format.push_str(&extra);
        }
    }

    debug!("Selected {selected:?}");
    Ok(selected)
}

/// Lets Nmap stop those of its scripts that run for more than `seconds`, so
/// that the results of the others are not lost. Nmap itself is only stopped if
/// it takes much longer than that. 0 means no limit.
fn limit_nmap_scripts(call: &mut ScriptFile, seconds: u64) {
    if let (Some(call_format), 1..) = (&mut call.call_format, seconds) {
        let _ = write!(call_format, " --script-timeout {seconds}s");
        call.timeout = Some(seconds.saturating_add(NMAP_EXTRA_TIME));
    }
}

fn default_script() -> ScriptFile {
    toml::from_str(DEFAULT).expect("Failed to parse Script file.")
}

/// Describes which custom scripts would run, and why.
///
/// # Errors
///
/// Returns an error if the script config or folder can't be read.
pub fn list_scripts(opts: &Opts) -> Result<String> {
    Ok(ScriptFolder::read(opts.scripts_config.as_deref())?.describe())
}

/// The script config and the files in the folder it points to.
#[derive(Debug)]
struct ScriptFolder {
    config_path: PathBuf,
    config: ScriptConfig,
    directory: PathBuf,
    /// Sorted by path, so that scripts run in a predictable order.
    files: Vec<ReadScript>,
}

/// A file and the script in it, if there is one.
type ReadScript = (PathBuf, Result<Option<ScriptFile>>);

fn read_scripts(directory: &Path) -> Result<Vec<ReadScript>> {
    let read = |path: PathBuf| {
        let script = ScriptFile::read(&path);
        (path, script)
    };
    Ok(find_scripts(directory)?.into_iter().map(read).collect())
}

impl ScriptFolder {
    fn read(config_path: Option<&Path>) -> Result<Self> {
        let config_path = match config_path {
            Some(path) => path.to_owned(),
            None => home_folder()?.join(".rustscan_scripts.toml"),
        };
        let config = ScriptConfig::read(&config_path)?;
        let mut directory = match config.directory.as_deref() {
            Some(directory) => expand_home(directory)?,
            None => home_folder()?.join(".rustscan_scripts"),
        };

        let mut files = read_scripts(&directory);
        if files.is_err() && config.directory.is_none() {
            // Older versions looked in the home folder itself. It is full of
            // other files, so say nothing about those.
            let mut in_home = read_scripts(&home_folder()?)?;
            in_home.retain(|(_, script)| matches!(script, Ok(Some(_))));
            if !in_home.is_empty() {
                directory = home_folder()?;
                files = Ok(in_home);
            }
        }
        Ok(Self {
            config_path,
            config,
            directory,
            files: files?,
        })
    }

    fn select(self) -> SelectedScripts {
        let mut selected = SelectedScripts::default();
        for (path, script) in self.files {
            match script {
                Ok(Some(script)) => match self.config.reason_to_skip(&script) {
                    Some(reason) => debug!("Skipping {}: {reason}", path.display()),
                    None => selected.scripts.push(script),
                },
                Ok(None) => debug!("{} has no script header", path.display()),
                Err(error) => selected
                    .warnings
                    .push(format!("Skipping the script {}: {error}", path.display())),
            }
        }
        if selected.scripts.is_empty() {
            selected.warnings.push(format!(
                "No script in {} is selected by {}. `rustscan --scripts list` shows why.",
                self.directory.display(),
                self.config_path.display()
            ));
        }
        selected
    }

    fn describe(&self) -> String {
        let mut will_run = String::new();
        let mut will_not_run = String::new();
        for (path, script) in &self.files {
            let name = path.file_name().unwrap_or_default().to_string_lossy();
            let reason = match script {
                Ok(Some(script)) => match self.config.reason_to_skip(script) {
                    Some(reason) => reason,
                    None => {
                        let command = script.call_format.as_deref().unwrap_or_default();
                        let _ = write!(
                            will_run,
                            "  {name}\n    when: {}\n    command: {command}\n",
                            describe_trigger(script)
                        );
                        if let Err(error) = command::check_program(command, &name) {
                            let _ = writeln!(will_run, "    problem: {error}");
                        }
                        continue;
                    }
                },
                Ok(None) => "it has no script header".to_owned(),
                Err(error) => format!("its header is invalid: {error}"),
            };
            let _ = writeln!(will_not_run, "  {name}: {reason}");
        }

        let or_none = |list: String| {
            if list.is_empty() {
                "  none\n".to_owned()
            } else {
                list
            }
        };
        format!(
            "Config: {}\nFolder: {}\nSelected: {}\n\nWill run with --scripts custom:\n{}\nWill not run:\n{}",
            self.config_path.display(),
            self.directory.display(),
            self.config.describe(),
            or_none(will_run),
            or_none(will_not_run).trim_end()
        )
    }
}

/// When a script runs, in words.
fn describe_trigger(script: &ScriptFile) -> String {
    let mut triggers = Vec::new();
    if let Some(ports) = &script.port {
        triggers.push(format!("port {}", describe_ranges(ports)));
    }
    for service in &script.services {
        let ports = services::ports_of(service).unwrap_or_default();
        let ports: Vec<String> = ports.iter().map(ToString::to_string).collect();
        triggers.push(format!("{service} (port {})", ports.join(",")));
    }

    if triggers.is_empty() {
        "any port is open".to_owned()
    } else {
        format!("open: {}", triggers.join(" or "))
    }
}

fn describe_ranges(ports: &PortRanges) -> String {
    let ranges: Vec<String> = ports
        .0
        .iter()
        .map(|(start, end)| {
            if start == end {
                start.to_string()
            } else {
                format!("{start}-{end}")
            }
        })
        .collect();
    ranges.join(",")
}

/// One script the scripting engine knows, as the MCP server's `list_scripts` tool reports it.
#[derive(Debug, Clone, Serialize)]
#[cfg_attr(feature = "mcp", derive(schemars::JsonSchema))]
pub struct ScriptEntry {
    /// The file name of the script, or `nmap` for the built-in call.
    pub name: String,
    /// Full path of the script. Absent for the built-in call.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub path: Option<PathBuf>,
    /// The tags from its header.
    pub tags: Vec<String>,
    /// The ports that trigger it, as `80,443,8000-8100`. Absent if any open port does.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub ports: Option<String>,
    /// The services whose usual ports trigger it.
    pub services: Vec<String>,
    /// The command line, with its placeholders.
    pub command: Option<String>,
    /// Seconds the script may run for; 0 means no limit.
    pub timeout_secs: Option<u64>,
    /// Whether `--scripts custom` selects it.
    pub selected: bool,
    /// Why it is not selected.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub reason: Option<String>,
    /// Why it can't run, such as a program that is not installed.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub problem: Option<String>,
}

impl ScriptEntry {
    fn new(script: &ScriptFile, selected: bool, reason: Option<String>) -> Self {
        let command = script.call_format.clone();
        let problem = command.as_deref().and_then(|command| {
            command::check_program(command, &script.name())
                .err()
                .map(|error| error.to_string())
        });
        Self {
            name: script.name(),
            path: script.path.clone(),
            tags: script.tags.clone().unwrap_or_default(),
            ports: script.port.as_ref().map(describe_ranges),
            services: script.services.clone(),
            command,
            timeout_secs: script.timeout,
            selected,
            reason,
            problem,
        }
    }
}

/// The custom scripts of a script config and its folder.
#[derive(Debug, Clone, Serialize)]
#[cfg_attr(feature = "mcp", derive(schemars::JsonSchema))]
pub struct CustomScripts {
    /// The config file that was read.
    pub config_path: PathBuf,
    /// The folder the scripts are read from, if the config could be read.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub folder: Option<PathBuf>,
    /// Every script in the folder, in the order they would run.
    pub scripts: Vec<ScriptEntry>,
    /// Problems reading the config or the scripts.
    pub warnings: Vec<String>,
}

/// The scripts the scripting engine knows: the built-in default call and the custom ones.
#[derive(Debug, Clone, Serialize)]
#[cfg_attr(feature = "mcp", derive(schemars::JsonSchema))]
pub struct ScriptListing {
    /// The built-in Nmap call that `--scripts default` runs.
    pub default: ScriptEntry,
    /// The scripts in the folder named by the script config.
    pub custom: CustomScripts,
}

/// Lists the scripts the scripting engine knows, without running any.
///
/// `config_path` is the script config to read instead of `~/.rustscan_scripts.toml`.
/// A config that can't be read is reported in `custom.warnings`, not as an error.
pub fn list_known_scripts(config_path: Option<&Path>) -> ScriptListing {
    let default = ScriptEntry::new(&default_script(), true, None);
    let custom = match ScriptFolder::read(config_path) {
        Ok(folder) => folder.listing(),
        Err(error) => CustomScripts {
            config_path: config_path.map_or_else(
                || {
                    home_folder().map_or_else(
                        |_| PathBuf::from("~/.rustscan_scripts.toml"),
                        |home| home.join(".rustscan_scripts.toml"),
                    )
                },
                Path::to_owned,
            ),
            folder: None,
            scripts: Vec::new(),
            warnings: vec![error.to_string()],
        },
    };
    ScriptListing { default, custom }
}

impl ScriptFolder {
    fn listing(&self) -> CustomScripts {
        let mut scripts = Vec::new();
        let mut warnings = Vec::new();
        for (path, script) in &self.files {
            match script {
                Ok(Some(script)) => {
                    let reason = self.config.reason_to_skip(script);
                    scripts.push(ScriptEntry::new(script, reason.is_none(), reason));
                }
                Ok(None) => warnings.push(format!("{} has no script header", path.display())),
                Err(error) => {
                    warnings.push(format!("Skipping the script {}: {error}", path.display()))
                }
            }
        }
        CustomScripts {
            config_path: self.config_path.clone(),
            folder: Some(self.directory.clone()),
            scripts,
            warnings,
        }
    }
}

/// The files in the script folder, sorted by name.
///
/// # Errors
///
/// Returns an error if `directory` is not a folder that can be read.
pub fn find_scripts(directory: &Path) -> Result<Vec<PathBuf>> {
    if !directory.is_dir() {
        let shown = directory.display();
        // A tab from the `\t` of a path in double quotes, for example.
        let hint = if directory.to_string_lossy().contains(char::is_control) {
            WINDOWS_PATH_HINT
        } else {
            ""
        };
        return Err(anyhow!("Can't find scripts folder {shown}{hint}"));
    }
    debug!("Scripts folder found {}", directory.display());

    let mut files = Vec::new();
    for entry in fs::read_dir(directory)? {
        let path = entry?.path();
        // Skip folders like `__pycache__`.
        if path.is_file() {
            files.push(full_path(&path));
        }
    }
    files.sort();
    Ok(files)
}

fn home_folder() -> Result<PathBuf> {
    dirs::home_dir().ok_or_else(|| anyhow!("Could not infer the home folder."))
}

/// Replaces the `~` at the start of a path in a config file.
fn expand_home(path: &str) -> Result<PathBuf> {
    match path.strip_prefix('~') {
        Some(rest) if rest.starts_with(['/', '\\']) => Ok(home_folder()?.join(&rest[1..])),
        _ => Ok(PathBuf::from(path)),
    }
}

fn full_path(path: &Path) -> PathBuf {
    let path = std::path::absolute(path).unwrap_or_else(|_| path.to_owned());
    // `cmd.exe` takes a forward slash for the start of an option.
    #[cfg(windows)]
    let path = PathBuf::from(path.to_string_lossy().replace('/', "\\"));
    path
}

/// The settings in `~/.rustscan_scripts.toml`.
#[derive(Debug, Default, Deserialize, Clone)]
pub struct ScriptConfig {
    /// Only scripts with all of these tags run.
    pub tags: Option<Vec<String>>,
    /// Only scripts for one of these ports run, and those that name no port.
    #[serde(default, deserialize_with = "header::deserialize_ports")]
    pub ports: Option<PortRanges>,
    /// Not used.
    pub developer: Option<Vec<String>>,
    /// Where the scripts are, instead of `~/.rustscan_scripts`.
    pub directory: Option<String>,
}

impl ScriptConfig {
    /// Reads the config at `path`.
    ///
    /// # Errors
    ///
    /// Returns an error if the file can't be read or is not valid.
    pub fn read(path: &Path) -> Result<Self> {
        let content = fs::read_to_string(path).map_err(|error| {
            anyhow!(
                "Can't read the script config {}: {error}\nSee {GUIDE}",
                path.display()
            )
        })?;
        toml::from_str(&content).map_err(|error| {
            let has_backslash = content
                .lines()
                .any(|line| line.trim_start().starts_with("directory") && line.contains('\\'));
            let hint = if has_backslash { WINDOWS_PATH_HINT } else { "" };
            anyhow!(
                "The script config {} is not valid{hint}\n{error}",
                path.display()
            )
        })
    }

    /// Why `script` is not selected, or `None` if it is.
    fn reason_to_skip(&self, script: &ScriptFile) -> Option<String> {
        let Some(required) = &self.tags else {
            return Some("the config has no `tags`, which selects nothing".to_owned());
        };
        let Some(tags) = &script.tags else {
            return Some("it has no tags".to_owned());
        };
        let missing: Vec<&str> = required
            .iter()
            .filter(|tag| !tags.contains(tag))
            .map(String::as_str)
            .collect();
        if !missing.is_empty() {
            return Some(format!("it does not have the tag {}", missing.join(", ")));
        }

        let trigger = script.trigger_ports();
        let ports = self.ports.as_ref()?;
        let is_wanted = trigger.is_empty()
            || trigger.iter().any(|(start, end)| {
                ports
                    .0
                    .iter()
                    .any(|(first, last)| start <= last && first <= end)
            });
        (!is_wanted).then(|| {
            format!(
                "it is not for port {}, the `ports` in the config",
                describe_ranges(ports)
            )
        })
    }

    /// Which scripts this selects, in words.
    fn describe(&self) -> String {
        let tags = match &self.tags {
            Some(tags) if tags.is_empty() => "scripts with any tag".to_owned(),
            Some(tags) => format!("scripts with the tag {}", tags.join(" and ")),
            None => "nothing, there are no `tags` in the config".to_owned(),
        };
        match &self.ports {
            Some(ports) => format!("{tags}, for port {}", describe_ranges(ports)),
            None => tags,
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    const FIXTURES: &str = "fixtures/.rustscan_scripts";

    fn config(text: &str) -> ScriptConfig {
        toml::from_str(text).unwrap()
    }

    fn script(tags: &[&str], port: Option<&str>) -> ScriptFile {
        ScriptFile {
            tags: Some(tags.iter().map(ToString::to_string).collect()),
            port: port.map(|port| port.parse().unwrap()),
            ..ScriptFile::default()
        }
    }

    /// The fixture folder, read as `--scripts custom` would.
    fn fixture_folder() -> ScriptFolder {
        ScriptFolder::read(Some(Path::new("fixtures/.rustscan_scripts.toml"))).unwrap()
    }

    #[test]
    fn default_script_is_valid() {
        let script = default_script();
        assert_eq!(script.name(), "nmap");
        assert!(command::check_placeholders(&script.call_format.unwrap()).is_ok());
    }

    #[test]
    fn nmap_gets_more_time_than_its_scripts() {
        let limited = |seconds| {
            let mut call = default_script();
            limit_nmap_scripts(&mut call, seconds);
            (call.call_format.unwrap(), call.timeout)
        };
        let call = default_script().call_format.unwrap();

        assert_eq!(limited(0), (call.clone(), None));
        assert_eq!(
            limited(5),
            (format!("{call} --script-timeout 5s"), Some(35))
        );
        assert_eq!(limited(u64::MAX).1, Some(u64::MAX));
    }

    #[test]
    fn all_tags_of_the_config_are_required_and_others_are_allowed() {
        let config = config(r#"tags = ["core_approved", "example"]"#);

        let more = script(&["core_approved", "example", "extra"], None);
        assert_eq!(config.reason_to_skip(&more), None);

        let reason = config.reason_to_skip(&script(&["core_approved"], None));
        assert_eq!(reason.unwrap(), "it does not have the tag example");
    }

    #[test]
    fn missing_and_empty_tags_are_told_apart() {
        let tagged = script(&["example"], None);
        let untagged = ScriptFile::default();

        assert!(config("").reason_to_skip(&tagged).is_some());
        // An empty list requires no tags, but a script without any is left out.
        assert!(config("tags = []").reason_to_skip(&tagged).is_none());
        assert!(config("tags = []").reason_to_skip(&untagged).is_some());
    }

    #[test]
    fn config_ports_only_leave_out_scripts_for_other_ports() {
        let config = config("tags = []\nports = [\"80\", \"8000-8100\"]");

        for port in [None, Some("80"), Some("443,80"), Some("8050-9000")] {
            assert_eq!(config.reason_to_skip(&script(&["a"], port)), None);
        }
        let reason = config.reason_to_skip(&script(&["a"], Some("443")));
        assert_eq!(
            reason.unwrap(),
            "it is not for port 80,8000-8100, the `ports` in the config"
        );

        let http = ScriptFile {
            services: vec!["http".to_owned()],
            ..script(&["a"], None)
        };
        assert_eq!(config.reason_to_skip(&http), None);
    }

    #[test]
    fn example_config_is_valid() {
        let config = ScriptConfig::read(Path::new("fixtures/test_rustscan_scripts.toml")).unwrap();
        assert_eq!(config.ports, Some(PortRanges(vec![(80, 80)])));
        assert_eq!(config.directory, None);
    }

    #[test]
    fn invalid_config_explains_windows_paths() {
        let path = std::env::temp_dir().join(format!("rustscan-config-{}", std::process::id()));
        fs::write(&path, "tags = []\ndirectory = \"C:\\Users\\me\"\n").unwrap();
        let error = ScriptConfig::read(&path).unwrap_err().to_string();
        fs::remove_file(&path).unwrap();
        assert!(error.contains("single quotes"), "{}", error);

        let error = ScriptConfig::read(&path).unwrap_err().to_string();
        assert!(error.contains("Can't read the script config"), "{}", error);
        assert!(error.contains(GUIDE), "{}", error);

        let error = find_scripts(Path::new("C:\tools")).unwrap_err().to_string();
        assert!(error.contains("single quotes"), "{}", error);
    }

    #[test]
    fn scripts_folder_has_to_be_a_folder() {
        assert!(find_scripts(Path::new("Cargo.toml")).is_err());
    }

    #[test]
    fn scripts_are_found_by_full_path_in_order_and_folders_are_skipped() {
        let names = |files: &[PathBuf]| -> Vec<String> {
            let name = |path: &PathBuf| path.file_name().unwrap().to_string_lossy().into_owned();
            files.iter().map(name).collect()
        };

        let files = find_scripts(Path::new(FIXTURES)).unwrap();
        assert!(files.iter().all(|path| path.is_absolute()));
        assert_eq!(
            names(&files),
            ["test_script.txt", "test_script_invalid_headers.txt"]
        );

        // `fixtures` contains a folder. Reading one as a script used to hang.
        let files = find_scripts(Path::new("fixtures")).unwrap();
        assert!(!names(&files).contains(&".rustscan_scripts".to_owned()));
    }

    #[test]
    fn broken_scripts_are_reported_and_the_others_selected() {
        let selected = fixture_folder().select();

        assert_eq!(selected.scripts.len(), 1);
        assert_eq!(selected.scripts[0].name(), "test_script.txt");
        assert_eq!(selected.warnings.len(), 1);
        assert!(selected.warnings[0].contains("test_script_invalid_headers.txt: line 2: "));
    }

    #[test]
    fn selecting_nothing_is_reported() {
        let mut folder = fixture_folder();
        folder.config.tags = Some(vec!["nothing".to_owned()]);

        let selected = folder.select();

        assert!(selected.scripts.is_empty());
        assert!(selected.warnings[1].contains("--scripts list"));
    }

    #[test]
    fn list_shows_what_runs_and_why_the_rest_does_not() {
        let mut folder = fixture_folder();
        let list = folder.describe();
        let (will_run, will_not_run) = list.split_once("Will not run").unwrap();
        assert!(will_run
            .contains("scripts with the tag core_approved and example, for port 80,443,8080"));
        assert!(will_run.contains(
            "  test_script.txt\n    when: any port is open\n    command: fixture {{ip}} {{port}}\n"
        ));
        assert!(will_not_run.contains("test_script_invalid_headers.txt: its header is invalid"));

        folder.config.tags = Some(vec!["other".to_owned()]);
        let list = folder.describe();
        assert!(list.contains("custom:\n  none\n"));
        assert!(list.contains("  test_script.txt: it does not have the tag other\n"));
    }

    #[test]
    fn triggers_are_described_with_their_ports() {
        let script = ScriptFile {
            services: vec!["https".to_owned()],
            ..script(&[], Some("80,8000-8100"))
        };
        assert_eq!(
            describe_trigger(&script),
            "open: port 80,8000-8100 or https (port 443,8443)"
        );
    }

    #[test]
    fn known_scripts_list_the_default_and_the_custom_folder() {
        let listing = list_known_scripts(Some(Path::new("fixtures/.rustscan_scripts.toml")));

        assert_eq!(listing.default.name, "nmap");
        assert!(listing.default.selected);
        assert_eq!(
            listing.default.command.as_deref(),
            Some("nmap -vvv -p {{port}} -{{ipversion}} {{ip}}")
        );
        assert_eq!(listing.default.ports, None);
        assert_eq!(
            listing.default.tags,
            ["core_approved", "RustScan", "default"]
        );

        assert_eq!(
            listing.custom.folder.as_deref(),
            Some(Path::new("fixtures/.rustscan_scripts"))
        );
        assert_eq!(listing.custom.scripts.len(), 1);
        let script = &listing.custom.scripts[0];
        assert_eq!(script.name, "test_script.txt");
        assert!(script.selected);
        assert_eq!(script.reason, None);
        assert_eq!(script.command.as_deref(), Some("fixture {{ip}} {{port}}"));
        assert_eq!(script.tags, ["core_approved", "example"]);
        assert!(script.path.as_ref().unwrap().is_absolute());
        assert_eq!(listing.custom.warnings.len(), 1);
        assert!(listing.custom.warnings[0].contains("test_script_invalid_headers.txt: line 2: "));
    }

    #[test]
    fn a_missing_script_config_is_a_warning() {
        let listing = list_known_scripts(Some(Path::new("fixtures/no-such-scripts.toml")));

        assert_eq!(listing.default.name, "nmap");
        assert!(listing.custom.scripts.is_empty());
        assert_eq!(listing.custom.folder, None);
        assert_eq!(
            listing.custom.config_path,
            Path::new("fixtures/no-such-scripts.toml")
        );
        assert!(listing.custom.warnings[0].contains("Can't read the script config"));
    }
}
