//! Scripting Engine to run scripts based on tags.
//!
//! This module serves to filter and run the scripts selected by the user.
//!
//! A new commandline and configuration file option was added.
//!
//! ## `--scripts`
//!
//! ### `default`
//!
//! This is the default behavior, like as it was from the beginning of RustScan.
//!
//! The user do not have to chose anything for this. This is the only script
//! embedded in RustScan running as default.
//!
//! ### `none`
//!
//! The user have to use the `--scripts none` commandline argument or `scripts =
//! "none"` in the config file.
//!
//! None of the scripts will run, this replaces the removed `--no-nmap` option.
//!
//! ### `custom`
//!
//! The user have to use the `--scripts custom` commandline argument or
//! `scripts = "custom"` in the config file.
//!
//! RustScan will look for the script configuration file in the user's home
//! dir: `home_dir/.rustscan_scripts.toml`
//!
//! The config file have 3 optional fields: `tag`, `developer` and `port`. Just
//! the `tag` field will be used forther in the process.
//!
//! RustScan will also look for available scripts in the user's home dir:
//! `home_dir/.rustscan_scripts` and will try to read all the files, and parse
//! them into a vector of [`ScriptFile`].
//!
//! Filtering on tags means the tags found in the `rustscan_scripts.toml` file
//! will also have to be present in the [`ScriptFile`], otherwise the script
//! will not be selected.
//!
//! All of the `rustscan_script.toml` tags have to be present at minimum in a
//! [`ScriptFile`] to get selected, but can be also more.
//!
//! Config file example:
//!
//! - `fixtures/test_rustscan_scripts.toml`
//!
//! Metadata-only test fixture:
//!
//! - `fixtures/.rustscan_scripts/test_script.txt`
//!
//! `call_format` in script files can be of 2 variants:
//!
//! One is where all of the possible tags `{{script}}`, `{{ip}}` and `{{port}}`
//! are there.
//!
//! - The `{{script}}` part will be replaced with the scriptfile full path
//!   gathered while parsing available scripts.
//! - The `{{ip}}` part will be replaced with the ip we got from the scan.
//! - The `{{port}}` part will be replaced with the ports separated with the
//!   `ports_separator` found in the script file
//!
//! And when there is only `{{ip}}` and `{{port}}` is in the format, only those
//! will be replaced with the arguments from the scan.
//!
//! This makes it easy to run a system installed command like `nmap`, and give
//! any kind of arguments to it.
//!
//! If the format is different, the script will be silently discarded and will
//! not run. With the `Debug` option it's possible to see where it goes wrong.

#![allow(clippy::module_name_repetitions)]

use crate::input::ScriptsRequired;
use anyhow::{anyhow, Result};
use log::debug;
use serde_derive::{Deserialize, Serialize};
use std::fs::{self, File};
use std::io::{self, prelude::*};
use std::net::IpAddr;
use std::path::PathBuf;
use std::process::{Command, Stdio};
use std::string::ToString;
use text_placeholder::Template;

#[cfg(unix)]
use std::os::unix::process::ExitStatusExt;

static DEFAULT: &str = r#"tags = ["core_approved", "RustScan", "default"]
developer = [ "RustScan", "https://github.com/RustScan" ]
ports_separator = ","
call_format = "nmap -vvv -p {{port}} -{{ipversion}} {{ip}}"
"#;

#[cfg(not(tarpaulin_include))]
pub fn init_scripts(scripts: &ScriptsRequired) -> Result<Vec<ScriptFile>> {
    let mut scripts_to_run: Vec<ScriptFile> = Vec::new();

    match scripts {
        ScriptsRequired::None => {}
        ScriptsRequired::Default => {
            let default_script =
                toml::from_str::<ScriptFile>(DEFAULT).expect("Failed to parse Script file.");
            scripts_to_run.push(default_script);
        }
        ScriptsRequired::Custom => {
            let script_config = ScriptConfig::read_config()?;
            debug!("Script config \n{script_config:?}");

            let script_dir_base = if let Some(config_directory) = &script_config.directory {
                PathBuf::from(config_directory)
            } else {
                dirs::home_dir().ok_or_else(|| anyhow!("Could not infer scripts path."))?
            };

            let script_paths = find_scripts(script_dir_base)?;
            debug!("Scripts paths \n{script_paths:?}");

            let parsed_scripts = parse_scripts(script_paths);
            debug!("Scripts parsed \n{parsed_scripts:?}");

            scripts_to_run = select_scripts(parsed_scripts, script_config.tags.as_deref());
            debug!("\nScript(s) to run {scripts_to_run:?}");
        }
    }

    verify_script_programs(&scripts_to_run)?;

    Ok(scripts_to_run)
}

/// Whether `path/program` is something the shell could run.
#[cfg(not(windows))]
fn program_exists_in(dir: &std::path::Path, program: &str) -> bool {
    dir.join(program).is_file()
}

/// Whether `path/program` is something `cmd.exe` could run, which appends
/// entries from `PATHEXT` to a bare name.
#[cfg(windows)]
fn program_exists_in(dir: &std::path::Path, program: &str) -> bool {
    if dir.join(program).is_file() {
        return true;
    }
    let extensions = std::env::var("PATHEXT").unwrap_or_default();
    extensions
        .split(';')
        .filter(|extension| !extension.is_empty())
        .any(|extension| dir.join(format!("{program}{extension}")).is_file())
}

fn program_is_available(program: &str) -> bool {
    match std::env::var_os("PATH") {
        Some(path) => std::env::split_paths(&path).any(|dir| program_exists_in(&dir, program)),
        None => false,
    }
}

/// Check that the program each selected script starts with is available.
///
/// Scripts run through `sh -c`, so a missing binary surfaces only as a bare
/// "Exit code = 127" once the scan has already finished. Report it up front
/// instead, before a long scan has been wasted.
fn verify_script_programs(scripts_to_run: &[ScriptFile]) -> Result<()> {
    for script in scripts_to_run {
        let call_format = match &script.call_format {
            Some(call_format) => call_format,
            None => continue,
        };
        let program = match call_format.split_whitespace().next() {
            Some(program) => program,
            None => continue,
        };
        // A leading assignment (`FOO=bar nmap ...`) or an absolute path is not
        // a bare program name, and `{{...}}` placeholders are only filled in
        // when the script actually runs, so leave those formats alone.
        if program.contains('=')
            || program.contains('/')
            || program.contains('$')
            || program.contains("{{")
        {
            continue;
        }
        if !program_is_available(program) {
            return Err(anyhow!(
                "The script `{}` runs `{}`, which is not installed or not in PATH. \
                 Install it, or skip scripts with `--scripts none`.",
                script
                    .path
                    .as_ref()
                    .map_or_else(|| "default".to_string(), |path| path.display().to_string()),
                program
            ));
        }
    }
    Ok(())
}

// Keep tag selection independent of the user's home-directory configuration.
fn select_scripts(scripts: Vec<ScriptFile>, required_tags: Option<&[String]>) -> Vec<ScriptFile> {
    let Some(required_tags) = required_tags else {
        return Vec::new();
    };
    scripts
        .into_iter()
        .filter(|script| {
            script.tags.as_ref().is_some_and(|tags| {
                let matches = required_tags.iter().all(|tag| tags.contains(tag));
                if !matches {
                    debug!(
                        "\nScript tags does not match config tags {:?} {}",
                        tags,
                        script
                            .path
                            .as_ref()
                            .map_or_else(String::new, |path| path.display().to_string())
                    );
                }
                matches
            })
        })
        .collect()
}

pub fn parse_scripts(scripts: Vec<PathBuf>) -> Vec<ScriptFile> {
    let mut parsed_scripts: Vec<ScriptFile> = Vec::with_capacity(scripts.len());
    for script in scripts {
        debug!("Parsing script {}", script.display());
        if let Some(script_file) = ScriptFile::new(script) {
            parsed_scripts.push(script_file);
        }
    }
    parsed_scripts
}

#[derive(Clone, Debug)]
#[allow(dead_code)]
pub struct Script {
    // Path to the script itself.
    path: Option<PathBuf>,

    // Ip got from scanner.
    ip: IpAddr,

    // Ports found with portscan.
    open_ports: Vec<u16>,

    // Port found in ScriptFile, if defined only this will run with the ip.
    trigger_port: Option<String>,

    // Character to join ports in case we want to use a string format of them, for example nmap -p.
    ports_separator: Option<String>,

    // Tags found in ScriptFile.
    tags: Option<Vec<String>>,

    // The format how we want the script to run.
    call_format: Option<String>,
}

#[derive(Serialize)]
struct ExecPartsScript {
    script: String,
    ip: String,
    port: String,
    ipversion: String,
}

#[derive(Serialize)]
struct ExecParts {
    ip: String,
    port: String,
    ipversion: String,
}

impl Script {
    pub fn build(
        path: Option<PathBuf>,
        ip: IpAddr,
        open_ports: Vec<u16>,
        trigger_port: Option<String>,
        ports_separator: Option<String>,
        tags: Option<Vec<String>>,
        call_format: Option<String>,
    ) -> Self {
        Self {
            path,
            ip,
            open_ports,
            trigger_port,
            ports_separator,
            tags,
            call_format,
        }
    }

    // Some variables get changed before read, and compiler throws warning on warn(unused_assignments)
    #[allow(unused_assignments)]
    pub fn run(self) -> Result<String> {
        debug!("run self {:?}", self);

        let separator = self.ports_separator.unwrap_or_else(|| ",".into());

        let mut ports_str = self
            .open_ports
            .iter()
            .map(ToString::to_string)
            .collect::<Vec<String>>()
            .join(&separator);
        if let Some(port) = self.trigger_port {
            ports_str = port;
        }

        let mut final_call_format = String::new();
        if let Some(call_format) = self.call_format {
            final_call_format = call_format;
        } else {
            return Err(anyhow!("Failed to parse execution format."));
        }
        let default_template: Template = Template::new(&final_call_format);
        let mut to_run = String::new();

        if final_call_format.contains("{{script}}") {
            let script_path = self.path.as_ref().ok_or_else(|| {
                anyhow!("Script format uses {{{{script}}}} but the script has no file path.")
            })?;
            let script_path = script_path.to_str().ok_or_else(|| {
                anyhow!("Script path {} is not valid UTF-8.", script_path.display())
            })?;
            let exec_parts_script: ExecPartsScript = ExecPartsScript {
                script: script_path.to_string(),
                ip: self.ip.to_string(),
                port: ports_str,
                ipversion: match &self.ip {
                    IpAddr::V4(_) => String::from("4"),
                    IpAddr::V6(_) => String::from("6"),
                },
            };
            to_run = default_template.fill_with_struct(&exec_parts_script)?;
        } else {
            let exec_parts: ExecParts = ExecParts {
                ip: self.ip.to_string(),
                port: ports_str,
                ipversion: match &self.ip {
                    IpAddr::V4(_) => String::from("4"),
                    IpAddr::V6(_) => String::from("6"),
                },
            };
            to_run = default_template.fill_with_struct(&exec_parts)?;
        }
        debug!("\nScript format to run {to_run}");
        execute_script(&to_run)
    }
}

/// Builds the error for a script that exited non-zero.
///
/// A bare exit code never explains the failure (the opacity behind #513's
/// back-and-forth), so the child's stderr is appended, trimmed and bounded.
/// Empty stderr keeps the historical `Exit code = N` message unchanged.
fn script_failure_message(code: i32, stderr: &[u8]) -> String {
    const MAX_STDERR_CHARS: usize = 500;

    let stderr = String::from_utf8_lossy(stderr);
    let stderr = stderr.trim();
    if stderr.is_empty() {
        return format!("Exit code = {code}");
    }
    let mut shown: String = stderr.chars().take(MAX_STDERR_CHARS).collect();
    if stderr.chars().count() > MAX_STDERR_CHARS {
        shown.push('…');
    }
    format!("Exit code = {code}: {shown}")
}

#[cfg(not(tarpaulin_include))]
fn execute_script(script: &str) -> Result<String> {
    debug!("\nScript arguments {script}");

    let (cmd, arg) = if cfg!(unix) {
        ("sh", "-c")
    } else {
        ("cmd.exe", "/c")
    };

    match Command::new(cmd)
        .args([arg, script])
        .stdin(Stdio::piped())
        .stderr(Stdio::piped())
        .output()
    {
        Ok(output) => {
            let status = output.status;

            let es = match status.code() {
                Some(code) => code,
                _ => {
                    #[cfg(unix)]
                    {
                        status.signal().unwrap()
                    }

                    #[cfg(windows)]
                    {
                        return Err(anyhow!("Unknown exit status"));
                    }
                }
            };

            if es != 0 {
                return Err(anyhow!("{}", script_failure_message(es, &output.stderr)));
            }
            Ok(String::from_utf8_lossy(&output.stdout).into_owned())
        }
        Err(error) => {
            debug!("Command error {error}",);
            Err(anyhow!(error.to_string()))
        }
    }
}

pub fn find_scripts(path: PathBuf) -> Result<Vec<PathBuf>> {
    if path.is_dir() {
        debug!("Scripts folder found {}", path.display());
        let mut files_vec: Vec<PathBuf> = Vec::new();
        for entry in fs::read_dir(path)? {
            let entry = entry?;
            files_vec.push(entry.path());
        }
        Ok(files_vec)
    } else {
        Err(anyhow!("Can't find scripts folder {}", path.display()))
    }
}

#[derive(Debug, Clone, Deserialize)]
pub struct ScriptFile {
    pub path: Option<PathBuf>,
    pub tags: Option<Vec<String>>,
    pub developer: Option<Vec<String>>,
    pub port: Option<String>,
    pub ports_separator: Option<String>,
    pub call_format: Option<String>,
}

impl ScriptFile {
    fn new(script: PathBuf) -> Option<ScriptFile> {
        let real_path = script.clone();
        let mut lines_buf = String::new();
        if let Ok(file) = File::open(script) {
            for mut line in io::BufReader::new(file).lines().skip(1).flatten() {
                if line.starts_with('#') {
                    line = line[1..].trim().to_string();
                    line.push('\n');
                    lines_buf.push_str(&line);
                } else {
                    break;
                }
            }
        } else {
            debug!("Failed to read file: {}", real_path.display());
            return None;
        }
        debug!("ScriptFile {} lines\n{}", real_path.display(), lines_buf);

        match toml::from_str::<ScriptFile>(&lines_buf) {
            Ok(mut parsed) => {
                debug!("Parsed ScriptFile{} \n{:?}", real_path.display(), parsed);
                parsed.path = Some(real_path);
                // parsed_scripts.push(parsed);
                Some(parsed)
            }
            Err(e) => {
                debug!("Failed to parse ScriptFile headers {e}");
                None
            }
        }
    }
}

#[derive(Debug, Deserialize, Clone)]
pub struct ScriptConfig {
    pub tags: Option<Vec<String>>,
    pub ports: Option<Vec<String>>,
    pub developer: Option<Vec<String>>,
    pub directory: Option<String>,
}

#[cfg(not(tarpaulin_include))]
impl ScriptConfig {
    pub fn read_config() -> Result<ScriptConfig> {
        let Some(mut home_dir) = dirs::home_dir() else {
            return Err(anyhow!("Could not infer ScriptConfig path."));
        };
        home_dir.push(".rustscan_scripts.toml");

        let content = fs::read_to_string(home_dir)?;
        let config = toml::from_str::<ScriptConfig>(&content)?;
        Ok(config)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn script_headers_preserve_literal_hash_characters() {
        let fixture =
            std::env::temp_dir().join(format!("rustscan-literal-hash-{}.txt", std::process::id()));
        fs::write(&fixture, "#!/usr/bin/env python3\n#tags = [\"C#\"]\n#call_format = \"fixture {{ip}} {{port}} https://example.invalid/#section\"\n\n").unwrap();
        let parsed = ScriptFile::new(fixture.clone());
        fs::remove_file(fixture).unwrap();
        let parsed = parsed.expect("valid TOML metadata");
        assert_eq!(parsed.tags, Some(vec!["C#".to_owned()]));
        assert_eq!(
            parsed.call_format.as_deref(),
            Some("fixture {{ip}} {{port}} https://example.invalid/#section")
        );
    }

    #[test]
    fn configured_tags_are_required_and_additional_script_tags_are_allowed() {
        // These are parsed metadata only; no script is executed.
        let script = |tags: &str| {
            toml::from_str::<ScriptFile>(&format!(
                "tags = {tags}\ncall_format = \"fixture {{{{ip}}}} {{{{port}}}}\"\n"
            ))
            .unwrap()
        };
        let scripts = vec![
            script(r#"["core_approved", "example", "extra"]"#),
            script(r#"["core_approved"]"#),
            script(r#"["unrelated"]"#),
        ];
        let config: ScriptConfig =
            toml::from_str(r#"tags = ["core_approved", "example"]"#).unwrap();
        let selected = select_scripts(scripts, config.tags.as_deref());
        assert_eq!(selected.len(), 1);
        assert_eq!(
            selected[0].tags.as_deref(),
            Some(
                [
                    "core_approved".to_owned(),
                    "example".to_owned(),
                    "extra".to_owned()
                ]
                .as_slice()
            )
        );
    }

    #[test]
    fn tag_selection_keeps_empty_and_absent_configuration_explicit() {
        let tagged: ScriptFile = toml::from_str(r#"tags = ["example"]"#).unwrap();
        let untagged: ScriptFile = toml::from_str("").unwrap();
        // No selection configured keeps the existing opt-in behavior.
        assert!(select_scripts(vec![tagged.clone(), untagged.clone()], None).is_empty());
        // An explicitly empty list requires no tags, but files without any
        // tag metadata remain excluded as before.
        assert_eq!(select_scripts(vec![tagged, untagged], Some(&[])).len(), 1);
    }

    #[test]
    fn find_and_parse_scripts() {
        let scripts = find_scripts("fixtures/.rustscan_scripts".into()).unwrap();
        let scripts = parse_scripts(scripts);
        assert_eq!(scripts.len(), 1);
    }

    #[test]
    #[should_panic]
    fn find_invalid_folder() {
        let _scripts = find_scripts("Cargo.toml".into()).unwrap();
    }

    #[test]
    #[should_panic]
    fn open_script_file_invalid_headers() {
        ScriptFile::new("fixtures/.rustscan_scripts/test_script_invalid_headers.txt".into())
            .unwrap();
    }

    #[test]
    #[should_panic]
    fn open_nonexisting_script_file() {
        ScriptFile::new("qwertyuiop.txt".into()).unwrap();
    }

    #[test]
    fn parse_txt_script() {
        let script_f =
            ScriptFile::new("fixtures/.rustscan_scripts/test_script.txt".into()).unwrap();
        assert_eq!(
            script_f.tags,
            Some(vec!["core_approved".to_string(), "example".to_string()])
        );
        assert_eq!(
            script_f.developer,
            Some(vec![
                "example".to_string(),
                "https://example.org".to_string()
            ])
        );
        assert_eq!(script_f.ports_separator, Some(",".to_string()));
        assert_eq!(
            script_f.call_format,
            Some("fixture {{ip}} {{port}}".to_string())
        );
    }

    #[test]
    fn test_custom_directory_config() {
        // Create test config
        let config_str = r#"
            tags = ["core_approved", "example"]
            directory = "fixtures/.rustscan_scripts"
        "#;

        let config: ScriptConfig = toml::from_str(config_str).unwrap();
        assert_eq!(
            config.directory,
            Some("fixtures/.rustscan_scripts".to_string())
        );

        // Test that the directory is actually used
        let script_dir_base = PathBuf::from(config.directory.unwrap());
        let scripts = find_scripts(script_dir_base).unwrap();

        // Verify we found the test script
        assert!(scripts.iter().any(|p| p
            .file_name()
            .and_then(|f| f.to_str())
            .map(|s| s == "test_script.txt")
            .unwrap_or(false)));
    }

    #[test]
    fn test_default_directory_fallback() {
        let config_str = r#"
            tags = ["core_approved", "example"]
        "#;

        let config: ScriptConfig = toml::from_str(config_str).unwrap();
        assert_eq!(config.directory, None);

        // Test fallback to home directory
        let script_dir_base = if let Some(config_directory) = &config.directory {
            PathBuf::from(config_directory)
        } else {
            dirs::home_dir().unwrap()
        };

        assert_eq!(script_dir_base, dirs::home_dir().unwrap());
    }

    fn script_with_call_format(call_format: &str) -> ScriptFile {
        ScriptFile {
            path: Some(PathBuf::from("/tmp/script.txt")),
            tags: None,
            developer: None,
            port: None,
            ports_separator: None,
            call_format: Some(call_format.to_string()),
        }
    }

    #[test]
    fn missing_script_program_is_reported() {
        let scripts = vec![script_with_call_format(
            "definitely-not-a-real-binary {{ip}}",
        )];
        let err = verify_script_programs(&scripts).unwrap_err();
        assert!(err.to_string().contains("definitely-not-a-real-binary"));
    }

    #[test]
    fn available_script_program_is_accepted() {
        // `sh` is what the scripts are actually run through, so it is present
        // on every platform that can execute them.
        let scripts = vec![script_with_call_format("sh -c true {{ip}}")];
        assert!(verify_script_programs(&scripts).is_ok());
    }

    #[test]
    fn placeholder_and_assignment_prefixes_are_skipped() {
        let scripts = vec![
            script_with_call_format("{{script}} {{ip}} {{port}}"),
            script_with_call_format("FOO=bar definitely-not-a-real-binary"),
            script_with_call_format("/opt/custom/nmap {{ip}}"),
        ];
        assert!(verify_script_programs(&scripts).is_ok());
    }

    #[test]
    fn script_failure_message_keeps_bare_exit_code_for_empty_stderr() {
        assert_eq!(script_failure_message(2, b""), "Exit code = 2");
        assert_eq!(script_failure_message(127, b"  \n "), "Exit code = 127");
    }

    #[test]
    fn script_failure_message_appends_trimmed_stderr() {
        let message = script_failure_message(2, b"python: can't open file 'x.py'\n");

        assert_eq!(message, "Exit code = 2: python: can't open file 'x.py'");
    }

    #[test]
    fn script_failure_message_bounds_long_and_lossy_stderr() {
        let long = "e".repeat(600);
        let message = script_failure_message(1, long.as_bytes());

        assert!(message.starts_with("Exit code = 1: "));
        assert!(message.ends_with('…'));
        assert_eq!(message.chars().count(), "Exit code = 1: ".len() + 500 + 1);

        // Invalid UTF-8 must not panic; it degrades to replacement characters.
        let message = script_failure_message(1, b"bad \xff bytes");
        assert!(message.contains("bad � bytes"));
    }

    #[test]
    fn script_run_without_path_returns_error_instead_of_panicking() {
        // Returns before any template is executed, so no process is spawned.
        let script = Script::build(
            None,
            "127.0.0.1".parse().unwrap(),
            vec![80],
            None,
            None,
            None,
            Some("run {{script}} {{ip}} {{port}}".to_owned()),
        );

        let err = script.run().unwrap_err();
        assert!(err.to_string().contains("no file path"));
    }

    #[test]
    #[cfg(unix)]
    fn script_run_with_non_utf8_path_returns_error() {
        use std::os::unix::ffi::OsStrExt;
        let bad_path = PathBuf::from(std::ffi::OsStr::from_bytes(b"/tmp/\xffbad.txt"));
        let script = Script::build(
            Some(bad_path),
            "127.0.0.1".parse().unwrap(),
            vec![80],
            None,
            None,
            None,
            Some("run {{script}} {{ip}} {{port}}".to_owned()),
        );

        let err = script.run().unwrap_err();
        assert!(err.to_string().contains("not valid UTF-8"));
    }
}
