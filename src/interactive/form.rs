//! The form that asks what to scan, and the command line that does the same.

use clap::parser::ValueSource;
use clap::{ArgAction, CommandFactory};
use ratatui::crossterm::event::{KeyCode, KeyEvent, KeyModifiers};
use rustscan::input::{parse_ports, Opts, ScanType};
use std::ffi::OsString;

/// The options that the form has a field for. `--tui` is not part of the
/// command, because that is to run without the interactive mode.
const FORM_OPTIONS: [&str; 7] = [
    "addresses",
    "ports",
    "range",
    "batch_size",
    "timeout",
    "udp",
    "tui",
];

/// A line of text that can be edited.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct TextField {
    text: String,
    /// The byte in `text` that the cursor is in front of.
    cursor: usize,
}

impl TextField {
    pub fn new(text: String) -> Self {
        let cursor = text.len();
        Self { text, cursor }
    }

    pub fn text(&self) -> &str {
        &self.text
    }

    pub fn before_cursor(&self) -> &str {
        &self.text[..self.cursor]
    }

    fn previous(&self) -> usize {
        let before = self.before_cursor().char_indices().next_back();
        before.map_or(0, |(start, _)| start)
    }

    fn next(&self) -> usize {
        let after = self.text[self.cursor..].chars().next();
        self.cursor + after.map_or(0, char::len_utf8)
    }

    /// Adds `text` at the cursor. Line breaks turn into commas, so that a list
    /// with one target per line can be pasted.
    pub fn insert(&mut self, text: &str) {
        let lines: Vec<&str> = text
            .lines()
            .map(str::trim)
            .filter(|line| !line.is_empty())
            .collect();
        let text = if lines.len() > 1 {
            lines.join(",")
        } else {
            text.to_owned()
        };
        for c in text.chars().filter(|c| !c.is_control()) {
            self.text.insert(self.cursor, c);
            self.cursor += c.len_utf8();
        }
    }

    pub fn on_key(&mut self, key: KeyEvent) {
        let is_control = key.modifiers.contains(KeyModifiers::CONTROL);
        match key.code {
            KeyCode::Char('u') if is_control => *self = Self::default(),
            // On Windows, AltGr is reported as Ctrl and Alt.
            KeyCode::Char(c) if !is_control || key.modifiers.contains(KeyModifiers::ALT) => {
                self.insert(c.encode_utf8(&mut [0; 4]));
            }
            KeyCode::Backspace if self.cursor > 0 => {
                self.cursor = self.previous();
                self.text.remove(self.cursor);
            }
            KeyCode::Delete if self.cursor < self.text.len() => {
                self.text.remove(self.cursor);
            }
            KeyCode::Left => self.cursor = self.previous(),
            KeyCode::Right => self.cursor = self.next(),
            KeyCode::Home => self.cursor = 0,
            KeyCode::End => self.cursor = self.text.len(),
            _ => {}
        }
    }
}

/// What can have the focus, in the order of the Tab key.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Part {
    Targets,
    Ports,
    BatchSize,
    Timeout,
    Udp,
    Scan,
    PrintCommand,
}

impl Part {
    const ALL: [Self; 7] = [
        Self::Targets,
        Self::Ports,
        Self::BatchSize,
        Self::Timeout,
        Self::Udp,
        Self::Scan,
        Self::PrintCommand,
    ];
    /// How many of them are text fields. Those come first.
    const TEXT_FIELDS: usize = 4;
}

/// What the user wants after pressing a key in the form.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum FormAction {
    Scan,
    PrintCommand,
}

#[derive(Debug)]
pub struct Form {
    /// The options from the command line and the config file.
    base: Opts,
    /// The options on the command line that have no field here, by id.
    other_options: Vec<(String, Vec<String>)>,
    /// What comes after `--` on the command line.
    script_arguments: Vec<String>,
    fields: [TextField; Part::TEXT_FIELDS],
    initial: [String; Part::TEXT_FIELDS],
    pub udp: bool,
    pub focus: Part,
    /// Why the last scan did not start.
    pub error: Option<String>,
}

impl Form {
    /// Fills in the form with the options that were read from `arguments` and
    /// the config file.
    pub fn new(base: Opts, arguments: impl IntoIterator<Item = OsString>) -> Self {
        let initial = [
            base.addresses.join(","),
            describe_ports(&base),
            base.batch_size.to_string(),
            base.timeout.to_string(),
        ];
        let (other_options, script_arguments) = read_other_options(arguments);
        Self {
            other_options,
            script_arguments,
            fields: initial.clone().map(TextField::new),
            initial,
            udp: base.udp,
            focus: Part::Targets,
            error: None,
            base,
        }
    }

    pub fn field(&self, part: Part) -> &TextField {
        &self.fields[part as usize]
    }

    fn is_changed(&self, part: Part) -> bool {
        self.field(part).text() != self.initial[part as usize]
    }

    fn focused_field(&mut self) -> Option<&mut TextField> {
        self.fields.get_mut(self.focus as usize)
    }

    fn move_focus(&mut self, parts: usize) {
        let next = (self.focus as usize + parts) % Part::ALL.len();
        self.focus = Part::ALL[next];
    }

    pub fn on_key(&mut self, key: KeyEvent) -> Option<FormAction> {
        match key.code {
            KeyCode::Tab | KeyCode::Down => self.move_focus(1),
            KeyCode::BackTab | KeyCode::Up => self.move_focus(Part::ALL.len() - 1),
            KeyCode::Enter if self.focus == Part::PrintCommand => {
                return Some(FormAction::PrintCommand)
            }
            KeyCode::Enter => return Some(FormAction::Scan),
            KeyCode::Char(' ') if self.focus == Part::Udp => self.udp = !self.udp,
            _ => {
                if let Some(field) = self.focused_field() {
                    field.on_key(key);
                }
            }
        }
        None
    }

    pub fn paste(&mut self, text: &str) {
        if let Some(field) = self.focused_field() {
            field.insert(text);
        }
    }

    fn targets(&self) -> Vec<String> {
        let targets = self.field(Part::Targets).text().split(',');
        targets
            .map(str::trim)
            .filter(|target| !target.is_empty())
            .map(ToOwned::to_owned)
            .collect()
    }

    /// The options for the scan.
    ///
    /// # Errors
    ///
    /// Returns an error, and moves the focus to its cause, if a field is empty
    /// or invalid.
    pub fn options(&mut self) -> Result<Opts, String> {
        let mut opts = self.base.clone();

        opts.addresses = self.targets();
        if opts.addresses.is_empty() {
            self.focus = Part::Targets;
            return Err("Enter the targets to scan.".to_owned());
        }
        if self.is_changed(Part::Ports) {
            let ports = parse_ports(self.field(Part::Ports).text())
                .inspect_err(|_| self.focus = Part::Ports)?;
            opts.ports = Some(ports);
            opts.range = None;
        }
        opts.batch_size = match self.field(Part::BatchSize).text().trim().parse() {
            Ok(size) if size > 0 => size,
            _ => {
                self.focus = Part::BatchSize;
                return Err("The batch size has to be a number from 1.".to_owned());
            }
        };
        let Ok(timeout) = self.field(Part::Timeout).text().trim().parse() else {
            self.focus = Part::Timeout;
            return Err("The timeout has to be a number of milliseconds.".to_owned());
        };
        opts.timeout = timeout;
        opts.udp = self.udp;
        if self.udp {
            opts.scan_type = ScanType::Connect;
        }
        opts.validate_proxy()?;
        Ok(opts)
    }

    /// The command line that runs the same scan without the interactive mode.
    ///
    /// Settings from the config file are left out, because they also apply to
    /// that command.
    pub fn command(&self) -> String {
        let is_given = |id: &str| self.base.cli_args.contains(id);
        let mut words = vec!["rustscan".to_owned()];
        let mut add = |option: &str, value: &str| {
            words.push(option.to_owned());
            words.push(quote(value));
        };

        let targets = self.targets().join(",");
        add(
            "-a",
            if targets.is_empty() {
                "TARGETS"
            } else {
                &targets
            },
        );
        if self.is_changed(Part::Ports) || is_given("ports") || is_given("range") {
            add("-p", self.field(Part::Ports).text().trim());
        }
        if self.is_changed(Part::BatchSize) || is_given("batch_size") {
            add("-b", self.field(Part::BatchSize).text().trim());
        }
        if self.is_changed(Part::Timeout) || is_given("timeout") {
            add("-t", self.field(Part::Timeout).text().trim());
        }
        if self.udp && (is_given("udp") || !self.base.udp) {
            words.push("--udp".to_owned());
        }
        for (id, option) in &self.other_options {
            // These options are for TCP scans only.
            if !(self.udp && matches!(id.as_str(), "scan_type" | "adaptive")) {
                words.extend(option.iter().map(|word| quote(word)));
            }
        }
        if !self.script_arguments.is_empty() {
            words.push("--".to_owned());
            words.extend(self.script_arguments.iter().map(|word| quote(word)));
        }
        if !self.udp && self.base.udp && !is_given("udp") {
            words.push("# with udp = false in the config file".to_owned());
        }
        words.join(" ")
    }
}

/// The ports to scan, as `--ports` takes them.
fn describe_ports(opts: &Opts) -> String {
    let mut ranges: Vec<(u16, u16)> = Vec::new();
    if let Some(ports) = &opts.ports {
        for &port in ports {
            match ranges.last_mut() {
                Some((_, end)) if end.checked_add(1) == Some(port) => *end = port,
                _ => ranges.push((port, port)),
            }
        }
    } else if let Some(range) = &opts.range {
        ranges.clone_from(&range.0);
    }

    let ranges: Vec<String> = ranges
        .into_iter()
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

/// Reads the options that have no field in the form, and what comes after `--`.
fn read_other_options(
    arguments: impl IntoIterator<Item = OsString>,
) -> (Vec<(String, Vec<String>)>, Vec<String>) {
    // Some options can be repeated. The arguments were checked before, so allow
    // it for all of them.
    let mut command = Opts::command().mut_args(|arg| match arg.get_action() {
        ArgAction::Set => arg.action(ArgAction::Append),
        _ => arg,
    });
    let Ok(matches) = command.try_get_matches_from_mut(arguments) else {
        return (Vec::new(), Vec::new());
    };

    let mut options = Vec::new();
    let mut script_arguments = Vec::new();
    for arg in command.get_arguments() {
        let id = arg.get_id().as_str();
        if FORM_OPTIONS.contains(&id) || matches.value_source(id) != Some(ValueSource::CommandLine)
        {
            continue;
        }
        let values: Vec<Vec<String>> = matches
            .get_raw_occurrences(id)
            .into_iter()
            .flatten()
            .map(|values| values.map(|v| v.to_string_lossy().into_owned()).collect())
            .collect();
        let Some(name) = arg.get_long() else {
            script_arguments = values.concat();
            continue;
        };
        let name = format!("--{name}");
        let words = if arg.get_action().takes_values() {
            // Values that start with a dash only work in this form.
            let assign = |values: &Vec<String>| format!("{name}={}", values.join(","));
            values.iter().map(assign).collect()
        } else {
            vec![name]
        };
        options.push((id.to_owned(), words));
    }
    (options, script_arguments)
}

/// Quotes a word for the shell if it needs that.
fn quote(word: &str) -> String {
    let is_plain = |c: char| c.is_alphanumeric() || "-_./:,@=+".contains(c);
    if !word.is_empty() && word.chars().all(is_plain) {
        word.to_owned()
    } else if cfg!(windows) {
        format!("\"{word}\"")
    } else {
        format!("'{}'", word.replace('\'', r"'\''"))
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use rustscan::input::PortRanges;

    fn press(form: &mut Form, code: KeyCode) -> Option<FormAction> {
        form.on_key(KeyEvent::from(code))
    }

    fn enter(form: &mut Form, part: Part, text: &str) {
        form.focus = part;
        form.on_key(KeyEvent::new(KeyCode::Char('u'), KeyModifiers::CONTROL));
        for c in text.chars() {
            press(form, KeyCode::Char(c));
        }
    }

    fn form(base: Opts, arguments: &[&str]) -> Form {
        Form::new(base, arguments.iter().map(OsString::from))
    }

    fn defaults() -> Opts {
        Opts {
            batch_size: 4500,
            timeout: 1500,
            range: Some(PortRanges(vec![(1, 65535)])),
            ..Opts::default()
        }
    }

    #[test]
    fn text_is_edited_at_the_cursor() {
        let mut field = TextField::new("añb".to_owned());
        for (code, text, before) in [
            (KeyCode::Left, "añb", "añ"),
            (KeyCode::Backspace, "ab", "a"),
            (KeyCode::Char('é'), "aéb", "aé"),
            (KeyCode::Home, "aéb", ""),
            (KeyCode::Backspace, "aéb", ""),
            (KeyCode::Left, "aéb", ""),
            (KeyCode::Delete, "éb", ""),
            (KeyCode::Right, "éb", "é"),
            (KeyCode::End, "éb", "éb"),
            (KeyCode::Right, "éb", "éb"),
            (KeyCode::Delete, "éb", "éb"),
        ] {
            field.on_key(KeyEvent::from(code));
            assert_eq!((field.text(), field.before_cursor()), (text, before));
        }
    }

    #[test]
    fn pasted_lines_become_a_list() {
        let mut field = TextField::default();
        field.insert("192.0.2.1\r\n 192.0.2.2\n\n");
        assert_eq!(field.text(), "192.0.2.1,192.0.2.2");

        field.insert("\x1b[31m\n");
        assert_eq!(field.text(), "192.0.2.1,192.0.2.2[31m");
    }

    #[test]
    fn tab_goes_round_the_form() {
        let mut form = form(defaults(), &["rustscan"]);
        for part in Part::ALL {
            assert_eq!(form.focus, part);
            press(&mut form, KeyCode::Tab);
        }
        assert_eq!(form.focus, Part::Targets);
        press(&mut form, KeyCode::Up);
        assert_eq!(form.focus, Part::PrintCommand);
        assert_eq!(
            press(&mut form, KeyCode::Enter),
            Some(FormAction::PrintCommand)
        );
        press(&mut form, KeyCode::BackTab);
        assert_eq!(press(&mut form, KeyCode::Enter), Some(FormAction::Scan));
    }

    #[test]
    fn fields_become_options_and_a_command() {
        let mut form = form(defaults(), &["rustscan", "--tui"]);
        assert_eq!(form.command(), "rustscan -a TARGETS");

        enter(&mut form, Part::Targets, "192.0.2.0/30, my hosts.txt,");
        let opts = form.options().unwrap();
        assert_eq!(opts.addresses, ["192.0.2.0/30", "my hosts.txt"]);
        assert_eq!(opts.range, Some(PortRanges(vec![(1, 65535)])));
        assert_eq!(
            (opts.batch_size, opts.timeout, opts.udp),
            (4500, 1500, false)
        );

        enter(&mut form, Part::Ports, "22,80-82");
        enter(&mut form, Part::BatchSize, "10");
        enter(&mut form, Part::Timeout, "200");
        form.focus = Part::Udp;
        press(&mut form, KeyCode::Char(' '));
        let opts = form.options().unwrap();
        assert_eq!(opts.ports, Some(vec![22, 80, 81, 82]));
        assert_eq!(opts.range, None);
        assert_eq!((opts.batch_size, opts.timeout, opts.udp), (10, 200, true));

        let targets = if cfg!(windows) {
            "\"192.0.2.0/30,my hosts.txt\""
        } else {
            "'192.0.2.0/30,my hosts.txt'"
        };
        assert_eq!(
            form.command(),
            format!("rustscan -a {targets} -p 22,80-82 -b 10 -t 200 --udp")
        );
    }

    #[test]
    fn invalid_fields_get_the_focus() {
        let mut form = form(defaults(), &["rustscan"]);
        form.focus = Part::Scan;
        assert!(form.options().unwrap_err().contains("targets"));
        assert_eq!(form.focus, Part::Targets);

        enter(&mut form, Part::Targets, "192.0.2.1");
        for (part, bad, good) in [
            (Part::Ports, "80-", "80"),
            (Part::BatchSize, "0", "1"),
            (Part::Timeout, "1s", "1000"),
        ] {
            enter(&mut form, part, bad);
            form.focus = Part::Scan;
            assert!(form.options().is_err());
            assert_eq!(form.focus, part);
            enter(&mut form, part, good);
        }
        assert!(form.options().is_ok());
    }

    #[test]
    fn command_keeps_the_other_options() {
        let arguments = [
            "rustscan",
            "--tui",
            "-e",
            "1-3,9",
            "-e",
            "80",
            "-r",
            "1-100",
            "--closed",
            "--scan-type",
            "syn",
            "--adaptive",
            "-x",
            "192.0.2.1,192.0.2.2",
            "--",
            "-A",
            "-oN",
            "a b",
        ];
        let base = Opts {
            range: Some(PortRanges(vec![(1, 100)])),
            scan_type: ScanType::Syn,
            cli_args: ["range".to_owned()].into(),
            ..defaults()
        };
        let mut form = form(base, &arguments);
        enter(&mut form, Part::Targets, "192.0.2.0/28");

        let quoted = quote("a b");
        assert_eq!(
            form.command(),
            format!(
                "rustscan -a 192.0.2.0/28 -p 1-100 --adaptive --scan-type=syn --exclude-ports=1-3,9 \
                 --exclude-ports=80 --exclude-addresses=192.0.2.1,192.0.2.2 --closed -- -A -oN {quoted}"
            )
        );

        // `--udp` excludes `--scan-type` and `--adaptive`.
        form.udp = true;
        assert!(!form.command().contains("--scan-type"));
        assert!(!form.command().contains("--adaptive"));
        assert!(form.command().contains("--udp"));
        assert_eq!(form.options().unwrap().scan_type, ScanType::Connect);
    }

    #[test]
    fn command_says_what_the_config_file_overrides() {
        let base = Opts {
            udp: true,
            batch_size: 7,
            ports: Some(vec![1, 2, 3, 80, 443]),
            ..defaults()
        };
        let mut form = form(base, &["rustscan"]);
        enter(&mut form, Part::Targets, "192.0.2.1");
        assert_eq!(form.field(Part::Ports).text(), "1-3,80,443");

        // The config file sets the same for the command.
        assert_eq!(form.command(), "rustscan -a 192.0.2.1");
        form.udp = false;
        assert!(form
            .command()
            .ends_with("# with udp = false in the config file"));
    }
}
