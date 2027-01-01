//! What the interactive mode shows, and how keys and results change it.
//!
//! Nothing here touches the terminal, the network or a process. What has to
//! be done is returned as an [`Action`], and comes back as an [`Event`].

use super::form::{Form, FormAction, TextField};
use ratatui::crossterm::event::{KeyCode, KeyEvent, KeyEventKind, KeyModifiers};
use rustscan::address::Targets;
use rustscan::input::{Opts, ScriptsRequired};
use rustscan::scanner::{PortStatus, ScanEvent};
use rustscan::scripts::{self, ScriptEvent, ScriptFile, ScriptResult, SelectedScripts};
use std::collections::HashMap;
use std::fmt::Write;
use std::net::IpAddr;
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::Arc;
use std::time::{Duration, Instant};

/// How far Page Up and Page Down move, in lines.
const PAGE: usize = 10;

/// Something to do in the background.
#[derive(Debug)]
pub enum Action {
    /// Stop everything that runs, then scan.
    Scan(Box<Opts>),
    StopScan,
    /// Find the scripts for the options, which can take seconds.
    FindScripts {
        id: usize,
        opts: Box<Opts>,
    },
    RunScripts(ScriptJob),
    Quit,
}

/// Scripts to run on one host.
#[derive(Debug)]
pub struct ScriptJob {
    pub host: scripts::Host,
    pub scripts: Vec<ScriptFile>,
    pub timeout: Option<Duration>,
    pub stop: Arc<AtomicBool>,
}

/// What happened in the background.
#[derive(Debug)]
pub enum Event {
    Targets(Targets),
    /// Something about the scan that the user should know.
    Notice(String),
    Scan(ScanEvent),
    ScanEnded(Result<(), String>),
    ScriptsFound {
        id: usize,
        scripts: Result<SelectedScripts, String>,
    },
    Script(IpAddr, ScriptEvent),
    /// The last script on this host is done.
    ScriptsEnded(IpAddr),
}

/// What the scan and the scripts found out about one host.
#[derive(Debug)]
pub struct Host {
    pub ip: IpAddr,
    pub name: Option<String>,
    pub scanned: usize,
    /// In ascending order.
    pub open_ports: Vec<u16>,
    /// In ascending order. Only known with `--closed`.
    pub closed_ports: Vec<u16>,
    pub running: Option<Running>,
    pub results: Vec<ScriptResult>,
}

/// The scripts that run on a host.
#[derive(Debug)]
pub struct Running {
    pub command: String,
    pub since: Instant,
    stop: Arc<AtomicBool>,
    /// How many results the host had before.
    earlier_results: usize,
}

impl Host {
    fn new(ip: IpAddr, name: Option<String>) -> Self {
        Self {
            ip,
            name,
            scanned: 0,
            open_ports: Vec::new(),
            closed_ports: Vec::new(),
            running: None,
            results: Vec::new(),
        }
    }
}

/// Adds `port` to a sorted list, unless it is there.
fn add_port(ports: &mut Vec<u16>, port: u16) {
    if let Err(place) = ports.binary_search(&port) {
        ports.insert(place, port);
    }
}

/// A scan that runs or ran.
#[derive(Debug)]
pub struct Scan {
    opts: Opts,
    pub hosts: Vec<Host>,
    index: HashMap<IpAddr, usize>,
    /// The hosts with open ports, by their place in `hosts`.
    with_open_ports: Vec<usize>,
    pub ports_per_host: usize,
    /// Over all hosts.
    pub scanned: usize,
    pub open_ports: usize,
    pub started: Option<Instant>,
    pub ended: Option<Instant>,
    pub is_stopped: bool,
    /// Place in `hosts`.
    pub selected: usize,
    /// Leave out the hosts without open ports.
    pub only_open: bool,
    /// How many lines of the details are above the visible ones.
    pub scroll: usize,
    /// How many hosts are above the visible ones.
    pub offset: usize,
    pub notices: Vec<String>,
}

impl Scan {
    fn new(opts: Opts) -> Self {
        Self {
            opts,
            hosts: Vec::new(),
            index: HashMap::new(),
            with_open_ports: Vec::new(),
            ports_per_host: 0,
            scanned: 0,
            open_ports: 0,
            started: None,
            ended: None,
            is_stopped: false,
            selected: 0,
            only_open: false,
            scroll: 0,
            offset: 0,
            notices: Vec::new(),
        }
    }

    /// The place of `ip` in `hosts`.
    fn place_of(&mut self, ip: IpAddr) -> usize {
        // A SYN scan reports IPv4 addresses that are written as IPv6 ones in
        // their short form, so there can be new ones.
        let hosts = &mut self.hosts;
        *self.index.entry(ip).or_insert_with(|| {
            hosts.push(Host::new(ip, None));
            hosts.len() - 1
        })
    }

    pub fn is_running(&self) -> bool {
        self.ended.is_none()
    }

    /// Remembers that the scan does not get to its end, if it is not there.
    fn stop(&mut self) {
        self.is_stopped |= self.is_running();
    }

    /// How long the scan has been running, or ran.
    pub fn duration(&self, now: Instant) -> Duration {
        self.started.map_or(Duration::ZERO, |started| {
            self.ended.unwrap_or(now).duration_since(started)
        })
    }

    /// How many ports there are to scan, over all hosts.
    pub fn total(&self) -> usize {
        self.ports_per_host * self.hosts.len()
    }

    /// How many hosts the list shows.
    pub fn list_len(&self) -> usize {
        if self.only_open {
            self.with_open_ports.len()
        } else {
            self.hosts.len()
        }
    }

    /// The hosts from the line `start` of the list on.
    pub fn list_from(&self, start: usize) -> impl Iterator<Item = (usize, &Host)> + '_ {
        (start..self.list_len()).map(move |line| {
            let place = if self.only_open {
                self.with_open_ports[line]
            } else {
                line
            };
            (place, &self.hosts[place])
        })
    }

    /// The line of the list that the selected host is on.
    pub fn selected_line(&self) -> usize {
        if self.only_open {
            self.with_open_ports
                .binary_search(&self.selected)
                .unwrap_or_else(|next| next)
        } else {
            self.selected
        }
    }

    /// The selected host, if the list shows it.
    pub fn selected_host(&self) -> Option<&Host> {
        let (place, host) = self.list_from(self.selected_line()).next()?;
        (place == self.selected).then_some(host)
    }

    fn select_line(&mut self, line: usize) {
        let line = line.min(self.list_len().saturating_sub(1));
        let place = self.list_from(line).next().map(|(place, _)| place);
        if let Some(place) = place {
            if place != self.selected {
                self.selected = place;
                self.scroll = 0;
            }
        }
    }

    fn on_event(&mut self, event: ScanEvent, now: Instant) {
        match event {
            ScanEvent::Started { ports_per_host } => {
                self.ports_per_host = ports_per_host;
                self.started = Some(now);
            }
            ScanEvent::Scanned { ip, status } => {
                self.scanned += 1;
                let place = self.place_of(ip);
                let host = &mut self.hosts[place];
                host.scanned += 1;
                match status {
                    Some(PortStatus::Open(socket)) => {
                        let before = host.open_ports.len();
                        add_port(&mut host.open_ports, socket.port());
                        self.open_ports += host.open_ports.len() - before;
                        if let Err(line) = self.with_open_ports.binary_search(&place) {
                            self.with_open_ports.insert(line, place);
                            // Something has to be selected.
                            if self.only_open && self.with_open_ports.len() == 1 {
                                self.select_line(0);
                            }
                        }
                    }
                    Some(PortStatus::Closed(socket)) => {
                        add_port(&mut host.closed_ports, socket.port());
                    }
                    None => {}
                }
            }
            _ => {}
        }
    }

    fn running_scripts(&self) -> impl Iterator<Item = &Running> + '_ {
        self.hosts.iter().filter_map(|host| host.running.as_ref())
    }

    /// What was found, for the time after the interactive mode.
    fn describe(&self) -> String {
        let mut text = String::new();
        let found = || self.with_open_ports.iter().map(|&place| &self.hosts[place]);
        for host in found() {
            let ports: Vec<String> = host.open_ports.iter().map(ToString::to_string).collect();
            let _ = writeln!(text, "{} -> [{}]", host.ip, ports.join(","));
        }
        for host in found() {
            for result in &host.results {
                let _ = writeln!(text, "\n{}\n{}", result.command, result.stdout.trim_end());
                if let Some(error) = &result.error {
                    let _ = writeln!(text, "{error}\n{}", result.stderr.trim_end());
                }
            }
        }
        if text.is_empty() && self.scanned > 0 {
            text.push_str("No open ports found.\n");
        }
        if self.scanned > 0 && self.is_stopped {
            let _ = writeln!(
                text,
                "The scan was stopped after {} of {} ports.",
                self.scanned,
                self.total()
            );
        }
        text
    }
}

/// Which scripts to run.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ScriptChoice {
    Nmap,
    Custom,
    Nse,
}

impl ScriptChoice {
    pub const ALL: [Self; 3] = [Self::Nmap, Self::Custom, Self::Nse];
}

/// How far the user is with choosing scripts for a host.
#[derive(Debug)]
pub enum ScriptStep {
    /// Choosing them. There is an error if the last choice did not work.
    Choose(Option<String>),
    /// Waiting until they are found.
    Find,
    /// Reading the warnings about them.
    Confirm(Vec<ScriptFile>, Vec<String>),
}

/// The window that asks which scripts to run.
#[derive(Debug)]
pub struct ScriptWindow {
    pub ip: IpAddr,
    pub step: ScriptStep,
}

/// The interactive mode.
#[derive(Debug)]
pub struct App {
    pub form: Form,
    pub scan: Option<Scan>,
    /// Shows the form and not the scan.
    pub is_form_open: bool,
    pub window: Option<ScriptWindow>,
    pub choice: ScriptChoice,
    /// The value for `--nse`.
    pub nse: TextField,
    /// The answer to the last key, if there is something to say.
    pub message: Option<String>,
    /// How often scripts were looked for.
    searches: usize,
    /// What earlier scans found.
    earlier: String,
    /// What to print at the end instead of the results.
    command: Option<String>,
}

impl App {
    pub fn new(form: Form, opts: &Opts) -> Self {
        let choice = match opts.scripts {
            _ if opts.nse.is_some() => ScriptChoice::Nse,
            ScriptsRequired::Custom => ScriptChoice::Custom,
            _ => ScriptChoice::Nmap,
        };
        let nse = opts.nse.as_deref().unwrap_or("default and safe");
        Self {
            form,
            scan: None,
            is_form_open: true,
            window: None,
            choice,
            nse: TextField::new(nse.to_owned()),
            message: None,
            searches: 0,
            earlier: String::new(),
            command: None,
        }
    }

    /// Scans what the form says, if it is complete.
    pub fn start_scan(&mut self) -> Option<Action> {
        match self.form.options() {
            Ok(opts) => {
                self.form.error = None;
                self.stop_scripts();
                if let Some(mut scan) = self.scan.replace(Scan::new(opts.clone())) {
                    scan.stop();
                    self.earlier.push_str(&scan.describe());
                }
                self.is_form_open = false;
                Some(Action::Scan(Box::new(opts)))
            }
            Err(error) => {
                self.form.error = Some(error);
                None
            }
        }
    }

    /// Whether something runs, so that the screen changes without a key.
    pub fn is_busy(&self) -> bool {
        self.is_scanning()
            || matches!(&self.window, Some(window) if matches!(window.step, ScriptStep::Find))
            || matches!(&self.scan, Some(scan) if scan.running_scripts().next().is_some())
    }

    pub fn is_scanning(&self) -> bool {
        self.scan.as_ref().is_some_and(Scan::is_running)
    }

    fn stop_scripts(&self) {
        for running in self.scan.iter().flat_map(Scan::running_scripts) {
            running.stop.store(true, Ordering::Relaxed);
        }
    }

    /// What to print once the terminal is back to normal.
    pub fn summary(&self) -> String {
        if let Some(command) = &self.command {
            return command.clone();
        }
        let last = self.scan.as_ref().map(Scan::describe);
        format!("{}{}", self.earlier, last.unwrap_or_default())
    }

    pub fn on_event(&mut self, event: Event, now: Instant) -> Option<Action> {
        let scan = self.scan.as_mut()?;
        match event {
            Event::Targets(targets) => {
                scan.notices.extend(targets.warnings);
                scan.hosts.reserve(targets.ips.len());
                for ip in targets.ips {
                    let place = scan.place_of(ip);
                    scan.hosts[place].name = targets.hostnames.get(&ip).cloned();
                }
            }
            Event::Notice(notice) => scan.notices.push(notice),
            Event::Scan(event) => scan.on_event(event, now),
            Event::ScanEnded(Ok(())) => scan.ended = Some(now),
            Event::ScanEnded(Err(error)) => {
                scan.ended = Some(now);
                let mut reasons = std::mem::take(&mut scan.notices);
                reasons.push(error);
                self.form.error = Some(reasons.join("\n"));
                self.is_form_open = true;
                self.scan = None;
            }
            Event::ScriptsFound { id, scripts } if id == self.searches => {
                return self.on_scripts_found(scripts, now);
            }
            Event::ScriptsFound { .. } => {}
            Event::Script(ip, event) => {
                let place = scan.place_of(ip);
                let host = &mut scan.hosts[place];
                match event {
                    ScriptEvent::Started(command) => {
                        if let Some(running) = &mut host.running {
                            running.command = command;
                            running.since = now;
                        }
                    }
                    ScriptEvent::Finished(result) => host.results.push(result),
                }
            }
            Event::ScriptsEnded(ip) => {
                let place = scan.place_of(ip);
                let host = &mut scan.hosts[place];
                if let Some(running) = host.running.take() {
                    if running.earlier_results == host.results.len() {
                        self.message = Some(format!("No script is for the open ports of {ip}."));
                    }
                }
            }
        }
        None
    }

    pub fn paste(&mut self, text: &str) {
        match &self.window {
            Some(window) => {
                if matches!(window.step, ScriptStep::Choose(_)) && self.choice == ScriptChoice::Nse
                {
                    self.nse.insert(text);
                }
            }
            None if self.is_form_open => self.form.paste(text),
            None => {}
        }
    }

    pub fn on_key(&mut self, key: KeyEvent, now: Instant) -> Option<Action> {
        // Windows also reports when a key is released.
        if key.kind == KeyEventKind::Release {
            return None;
        }
        self.message = None;
        if key.code == KeyCode::Char('c') && key.modifiers == KeyModifiers::CONTROL {
            return Some(self.quit());
        }
        if self.window.is_some() {
            self.on_window_key(key, now)
        } else if self.is_form_open {
            self.on_form_key(key)
        } else {
            self.on_scan_key(key)
        }
    }

    fn quit(&mut self) -> Action {
        if let Some(scan) = &mut self.scan {
            scan.stop();
        }
        Action::Quit
    }

    fn on_form_key(&mut self, key: KeyEvent) -> Option<Action> {
        if key.code == KeyCode::Esc {
            if self.scan.is_none() {
                return Some(self.quit());
            }
            self.is_form_open = false;
            return None;
        }
        match self.form.on_key(key)? {
            FormAction::Scan => self.start_scan(),
            FormAction::PrintCommand => {
                self.command = Some(self.form.command());
                Some(self.quit())
            }
        }
    }

    fn on_scan_key(&mut self, key: KeyEvent) -> Option<Action> {
        let scan = self.scan.as_mut()?;
        let line = scan.selected_line();
        match key.code {
            KeyCode::Up | KeyCode::Char('k') => scan.select_line(line.saturating_sub(1)),
            KeyCode::Down | KeyCode::Char('j') => scan.select_line(line + 1),
            KeyCode::Home => scan.select_line(0),
            KeyCode::End => scan.select_line(usize::MAX),
            // Drawing puts an end to this.
            KeyCode::PageDown => scan.scroll += PAGE,
            KeyCode::PageUp => scan.scroll = scan.scroll.saturating_sub(PAGE),
            KeyCode::Char('o') => {
                scan.only_open = !scan.only_open;
                scan.select_line(scan.selected_line());
            }
            KeyCode::Char('n') => self.is_form_open = true,
            KeyCode::Char('q') => return Some(self.quit()),
            KeyCode::Char('s') | KeyCode::Enter => self.open_window(),
            KeyCode::Char('x') => return self.stop(),
            _ => {}
        }
        None
    }

    /// Stops the scripts on the selected host. If there are none, stops the
    /// scan.
    fn stop(&mut self) -> Option<Action> {
        let scan = self.scan.as_mut()?;
        let running = scan.selected_host().and_then(|host| host.running.as_ref());
        if let Some(running) = running {
            running.stop.store(true, Ordering::Relaxed);
            return None;
        }
        if scan.is_running() {
            scan.stop();
            return Some(Action::StopScan);
        }
        None
    }

    fn open_window(&mut self) {
        let Some(scan) = &self.scan else { return };
        let limit = usize::from(scan.opts.scripts_parallel);
        self.message = match scan.selected_host() {
            None => Some("Select a host first.".to_owned()),
            Some(host) if host.open_ports.is_empty() => {
                Some(format!("{} has no open ports to run scripts on.", host.ip))
            }
            Some(host) if host.running.is_some() => {
                Some(format!("Scripts are running on {} already.", host.ip))
            }
            Some(_) if scan.running_scripts().count() >= limit => Some(format!(
                "Scripts are running on {limit} hosts, which is the limit. \
                 --scripts-parallel changes it."
            )),
            Some(host) => {
                self.window = Some(ScriptWindow {
                    ip: host.ip,
                    step: ScriptStep::Choose(None),
                });
                None
            }
        };
    }

    fn on_window_key(&mut self, key: KeyEvent, now: Instant) -> Option<Action> {
        let window = self.window.as_mut()?;
        let place = self.choice as usize;
        match (&window.step, key.code) {
            (ScriptStep::Confirm(..), KeyCode::Enter | KeyCode::Char('y')) => {
                return self.run_scripts(now)
            }
            (ScriptStep::Confirm(..), KeyCode::Esc | KeyCode::Char('n')) => {
                window.step = ScriptStep::Choose(None);
            }
            (_, KeyCode::Esc) => self.window = None,
            (ScriptStep::Choose(_), KeyCode::Enter) => return self.find_scripts(),
            (ScriptStep::Choose(_), KeyCode::Up | KeyCode::BackTab) => {
                self.choice = ScriptChoice::ALL[place.saturating_sub(1)];
            }
            (ScriptStep::Choose(_), KeyCode::Down | KeyCode::Tab) => {
                let last = ScriptChoice::ALL.len() - 1;
                self.choice = ScriptChoice::ALL[(place + 1).min(last)];
            }
            (ScriptStep::Choose(_), _) if self.choice == ScriptChoice::Nse => self.nse.on_key(key),
            _ => {}
        }
        None
    }

    fn find_scripts(&mut self) -> Option<Action> {
        let window = self.window.as_mut()?;
        let mut opts = self.scan.as_ref()?.opts.clone();
        opts.nse = None;
        opts.scripts = match self.choice {
            ScriptChoice::Nmap => ScriptsRequired::Default,
            ScriptChoice::Custom => ScriptsRequired::Custom,
            ScriptChoice::Nse => {
                let nse = self.nse.text().trim();
                if nse.is_empty() {
                    let error = "Enter the names or categories of NSE scripts.";
                    window.step = ScriptStep::Choose(Some(error.to_owned()));
                    return None;
                }
                opts.nse = Some(nse.to_owned());
                ScriptsRequired::None
            }
        };
        window.step = ScriptStep::Find;
        self.searches += 1;
        Some(Action::FindScripts {
            id: self.searches,
            opts: Box::new(opts),
        })
    }

    fn on_scripts_found(
        &mut self,
        found: Result<SelectedScripts, String>,
        now: Instant,
    ) -> Option<Action> {
        let window = self.window.as_mut()?;
        if !matches!(window.step, ScriptStep::Find) {
            return None;
        }
        window.step = match found {
            Err(error) => ScriptStep::Choose(Some(error)),
            Ok(found) if found.scripts.is_empty() => {
                ScriptStep::Choose(Some(found.warnings.join("\n")))
            }
            Ok(found) => {
                let mut warnings = found.warnings;
                if self.scan.as_ref()?.opts.proxy.is_some() {
                    let warning = "Scripts connect to the target directly, not through the proxy.";
                    warnings.push(warning.to_owned());
                }
                ScriptStep::Confirm(found.scripts, warnings)
            }
        };
        // Only ask if there is something to ask about.
        match &window.step {
            ScriptStep::Confirm(_, warnings) if warnings.is_empty() => self.run_scripts(now),
            _ => None,
        }
    }

    /// Runs the scripts that the window has found.
    fn run_scripts(&mut self, now: Instant) -> Option<Action> {
        let window = self.window.take()?;
        let ScriptStep::Confirm(scripts, _) = window.step else {
            return None;
        };
        let scan = self.scan.as_mut()?;
        let place = scan.place_of(window.ip);
        let host = &mut scan.hosts[place];
        let stop = Arc::new(AtomicBool::new(false));
        host.running = Some(Running {
            command: String::new(),
            since: now,
            stop: Arc::clone(&stop),
            earlier_results: host.results.len(),
        });
        let seconds = scan.opts.scripts_timeout;
        Some(Action::RunScripts(ScriptJob {
            host: scripts::Host {
                ip: host.ip,
                hostname: host.name.clone(),
                open_ports: host.open_ports.clone(),
                closed_ports: None,
                stopped: false,
            },
            scripts,
            timeout: (seconds > 0).then(|| Duration::from_secs(seconds)),
            stop,
        }))
    }
}

#[cfg(test)]
pub mod tests {
    use super::*;
    use rustscan::input::{PortRanges, ScriptsOutput};
    use std::net::SocketAddr;

    pub fn ip(last: u8) -> IpAddr {
        IpAddr::from([192, 0, 2, last])
    }

    /// An app that scans `hosts` addresses for 4 ports each.
    pub fn scanning(hosts: u8, opts: Opts) -> App {
        let opts = Opts {
            addresses: vec!["example.com".to_owned()],
            range: Some(PortRanges(vec![(1, 4)])),
            batch_size: 10,
            timeout: 100,
            scripts_output: ScriptsOutput::Text,
            ..opts
        };
        let mut app = App::new(Form::new(opts.clone(), Vec::new()), &opts);
        assert!(matches!(app.start_scan(), Some(Action::Scan(_))));

        let now = Instant::now();
        let ips: Vec<IpAddr> = (1..=hosts).map(ip).collect();
        let mut targets = Targets::default();
        targets.hostnames = HashMap::from([(ip(1), "example.com".to_owned())]);
        targets.ips = ips;
        app.on_event(Event::Targets(targets), now);
        let started = ScanEvent::Started { ports_per_host: 4 };
        app.on_event(Event::Scan(started), now);
        app
    }

    pub fn scanned(app: &mut App, last: u8, port: u16, is_open: bool) {
        let ip = ip(last);
        let status = is_open.then(|| PortStatus::Open(SocketAddr::new(ip, port)));
        let event = Event::Scan(ScanEvent::Scanned { ip, status });
        assert!(app.on_event(event, Instant::now()).is_none());
    }

    pub fn press(app: &mut App, code: KeyCode) -> Option<Action> {
        app.on_key(KeyEvent::from(code), Instant::now())
    }

    fn scan(app: &App) -> &Scan {
        app.scan.as_ref().unwrap()
    }

    fn step(app: &App) -> &ScriptStep {
        &app.window.as_ref().unwrap().step
    }

    fn nmap() -> SelectedScripts {
        SelectedScripts {
            scripts: vec![ScriptFile::default()],
            warnings: Vec::new(),
        }
    }

    /// Goes through the window until the scripts are found.
    fn find_scripts(app: &mut App, scripts: Result<SelectedScripts, String>) -> Option<Action> {
        assert!(press(app, KeyCode::Char('s')).is_none());
        let Some(Action::FindScripts { id, .. }) = press(app, KeyCode::Enter) else {
            panic!("no search for scripts: {:?}", app.window);
        };
        app.on_event(Event::ScriptsFound { id, scripts }, Instant::now())
    }

    #[test]
    fn progress_is_counted_for_each_host() {
        let mut app = scanning(2, Opts::default());
        scanned(&mut app, 1, 3, true);
        scanned(&mut app, 2, 3, false);
        scanned(&mut app, 1, 1, true);
        // A port can be scanned twice if the ranges overlap.
        scanned(&mut app, 1, 3, true);

        let scan = scan(&app);
        assert_eq!((scan.scanned, scan.total(), scan.open_ports), (4, 8, 2));
        assert_eq!(scan.hosts[0].scanned, 3);
        assert_eq!(scan.hosts[0].open_ports, [1, 3]);
        assert_eq!(scan.hosts[0].name.as_deref(), Some("example.com"));
        assert_eq!(scan.hosts[1].scanned, 1);
        assert_eq!(scan.hosts[1].open_ports, [0; 0]);
        assert!(app.is_busy());

        app.on_event(Event::ScanEnded(Ok(())), Instant::now());
        assert!(!app.is_busy());
    }

    #[test]
    fn hosts_are_selected_and_filtered() {
        let mut app = scanning(5, Opts::default());
        let selected = |app: &App| scan(app).selected_host().map(|host| host.ip);

        press(&mut app, KeyCode::Up);
        assert_eq!(selected(&app), Some(ip(1)));
        press(&mut app, KeyCode::Down);
        assert_eq!(selected(&app), Some(ip(2)));
        press(&mut app, KeyCode::End);
        press(&mut app, KeyCode::Down);
        assert_eq!(selected(&app), Some(ip(5)));

        // The first host with an open port is selected as soon as there is one.
        press(&mut app, KeyCode::Char('o'));
        assert_eq!(scan(&app).list_len(), 0);
        assert_eq!(selected(&app), None);
        press(&mut app, KeyCode::Down);
        scanned(&mut app, 4, 80, true);
        assert_eq!(selected(&app), Some(ip(4)));

        // Hosts that are found later do not change what is selected.
        scanned(&mut app, 2, 80, true);
        assert_eq!(selected(&app), Some(ip(4)));
        assert_eq!(scan(&app).selected_line(), 1);
        press(&mut app, KeyCode::Up);
        assert_eq!(selected(&app), Some(ip(2)));

        press(&mut app, KeyCode::Char('o'));
        assert_eq!(selected(&app), Some(ip(2)));
        assert_eq!(scan(&app).list_len(), 5);
    }

    #[test]
    fn scripts_run_on_the_selected_host() {
        let mut app = scanning(2, Opts::default());
        press(&mut app, KeyCode::Char('s'));
        assert!(app.window.is_none());
        assert!(app.message.as_ref().unwrap().contains("no open ports"));

        scanned(&mut app, 2, 80, true);
        press(&mut app, KeyCode::Down);
        let Some(Action::RunScripts(job)) = find_scripts(&mut app, Ok(nmap())) else {
            panic!("the scripts do not run");
        };
        assert_eq!((job.host.ip, job.host.open_ports), (ip(2), vec![80]));
        assert_eq!(job.scripts.len(), 1);
        assert!(app.window.is_none());

        let now = Instant::now();
        let started = ScriptEvent::Started("nmap -p 80".to_owned());
        app.on_event(Event::Script(ip(2), started), now);
        let running = scan(&app).hosts[1].running.as_ref().unwrap();
        assert_eq!(running.command, "nmap -p 80");

        // One run at a time on each host.
        press(&mut app, KeyCode::Char('s'));
        assert!(app.message.as_ref().unwrap().contains("already"));

        assert!(press(&mut app, KeyCode::Char('x')).is_none());
        assert!(job.stop.load(Ordering::Relaxed));

        let result = ScriptResult {
            command: "nmap -p 80".to_owned(),
            stdout: "80/tcp open http\n".to_owned(),
            ..ScriptResult::default()
        };
        app.on_event(Event::Script(ip(2), ScriptEvent::Finished(result)), now);
        app.on_event(Event::ScriptsEnded(ip(2)), now);
        assert!(scan(&app).hosts[1].running.is_none());
        assert_eq!(app.message, None);
        assert!(app
            .summary()
            .starts_with("192.0.2.2 -> [80]\n\nnmap -p 80\n80/tcp open http\n"));

        // Now that no script runs, the same key stops the scan.
        assert!(matches!(
            press(&mut app, KeyCode::Char('x')),
            Some(Action::StopScan)
        ));
        assert!(app.summary().contains("stopped after 1 of 8 ports"));
    }

    #[test]
    fn warnings_have_to_be_confirmed() {
        let mut app = scanning(1, Opts::default());
        scanned(&mut app, 1, 80, true);
        let risky = || {
            Ok(SelectedScripts {
                warnings: vec!["They can crash a service.".to_owned()],
                ..nmap()
            })
        };

        assert!(find_scripts(&mut app, risky()).is_none());
        assert!(matches!(step(&app), ScriptStep::Confirm(..)));
        assert!(press(&mut app, KeyCode::Char('n')).is_none());
        assert!(matches!(step(&app), ScriptStep::Choose(None)));
        press(&mut app, KeyCode::Esc);
        assert!(app.window.is_none());

        find_scripts(&mut app, risky());
        assert!(matches!(
            press(&mut app, KeyCode::Char('y')),
            Some(Action::RunScripts(_))
        ));
    }

    #[test]
    fn scripts_do_not_go_around_a_proxy_unnoticed() {
        let opts = Opts {
            proxy: Some("socks5://127.0.0.1:1080".parse().unwrap()),
            ..Opts::default()
        };
        let mut app = scanning(1, opts);
        scanned(&mut app, 1, 80, true);

        assert!(find_scripts(&mut app, Ok(nmap())).is_none());
        let ScriptStep::Confirm(_, warnings) = step(&app) else {
            panic!("no question");
        };
        assert!(warnings[0].contains("not through the proxy"));
    }

    #[test]
    fn scripts_that_are_not_found_can_be_changed() {
        let mut app = scanning(1, Opts::default());
        scanned(&mut app, 1, 80, true);

        let error = "Nmap is not installed".to_owned();
        assert!(find_scripts(&mut app, Err(error.clone())).is_none());
        assert!(matches!(step(&app), ScriptStep::Choose(Some(shown)) if *shown == error));

        // Nothing is selected by the config of custom scripts.
        press(&mut app, KeyCode::Esc);
        let none = SelectedScripts {
            warnings: vec!["No script is selected.".to_owned()],
            ..SelectedScripts::default()
        };
        assert!(find_scripts(&mut app, Ok(none)).is_none());
        assert!(matches!(step(&app), ScriptStep::Choose(Some(_))));

        // An answer that comes too late does not start anything.
        let Some(Action::FindScripts { id, .. }) = press(&mut app, KeyCode::Enter) else {
            panic!("no search for scripts");
        };
        press(&mut app, KeyCode::Esc);
        press(&mut app, KeyCode::Char('s'));
        press(&mut app, KeyCode::Enter);
        let late = Event::ScriptsFound {
            id,
            scripts: Ok(nmap()),
        };
        assert!(app.on_event(late, Instant::now()).is_none());
        assert!(matches!(step(&app), ScriptStep::Find));
    }

    #[test]
    fn choice_of_scripts_becomes_options() {
        let opts = Opts {
            nse: Some("vuln".to_owned()),
            ..Opts::default()
        };
        let mut app = scanning(1, opts);
        scanned(&mut app, 1, 80, true);
        let mut found = Vec::new();

        press(&mut app, KeyCode::Char('s'));
        for c in " and safe".chars() {
            press(&mut app, KeyCode::Char(c));
        }
        for _ in ScriptChoice::ALL {
            if let Some(Action::FindScripts { opts, .. }) = press(&mut app, KeyCode::Enter) {
                found.push((opts.scripts, opts.nse));
            }
            press(&mut app, KeyCode::Esc);
            press(&mut app, KeyCode::Char('s'));
            press(&mut app, KeyCode::Up);
        }

        assert_eq!(
            found,
            [
                (ScriptsRequired::None, Some("vuln and safe".to_owned())),
                (ScriptsRequired::Custom, None),
                (ScriptsRequired::Default, None),
            ]
        );
    }

    #[test]
    fn only_so_many_hosts_run_scripts() {
        let opts = Opts {
            scripts_parallel: 1,
            ..Opts::default()
        };
        let mut app = scanning(2, opts);
        scanned(&mut app, 1, 80, true);
        scanned(&mut app, 2, 80, true);
        assert!(find_scripts(&mut app, Ok(nmap())).is_some());

        press(&mut app, KeyCode::Down);
        press(&mut app, KeyCode::Char('s'));
        assert!(app.window.is_none());
        assert!(app.message.as_ref().unwrap().contains("the limit"));

        // The scripts had nothing to do on that host.
        app.on_event(Event::ScriptsEnded(ip(1)), Instant::now());
        assert!(app.message.as_ref().unwrap().contains("No script"));
        press(&mut app, KeyCode::Char('s'));
        assert!(app.window.is_some());
    }

    #[test]
    fn scan_that_can_not_start_goes_back_to_the_form() {
        let mut app = scanning(0, Opts::default());
        app.on_event(Event::Notice("Host \"x\"".to_owned()), Instant::now());
        app.on_event(Event::ScanEnded(Err("Nothing".to_owned())), Instant::now());

        assert!(app.is_form_open && app.scan.is_none());
        assert_eq!(app.form.error.as_deref(), Some("Host \"x\"\nNothing"));
        assert_eq!(app.summary(), "");
        assert!(matches!(press(&mut app, KeyCode::Esc), Some(Action::Quit)));
    }

    #[test]
    fn new_scan_keeps_what_the_last_one_found() {
        let mut app = scanning(1, Opts::default());
        scanned(&mut app, 1, 80, true);
        let Some(Action::RunScripts(job)) = find_scripts(&mut app, Ok(nmap())) else {
            panic!("the scripts do not run");
        };

        press(&mut app, KeyCode::Char('n'));
        assert!(app.is_form_open);
        press(&mut app, KeyCode::Esc);
        assert!(!app.is_form_open);
        press(&mut app, KeyCode::Char('n'));
        assert!(matches!(
            press(&mut app, KeyCode::Enter),
            Some(Action::Scan(_))
        ));

        assert!(job.stop.load(Ordering::Relaxed));
        assert!(scan(&app).hosts.is_empty());
        assert!(app.summary().starts_with("192.0.2.1 -> [80]\n"));
    }

    #[test]
    fn quitting_works_everywhere() {
        let ctrl_c = KeyEvent::new(KeyCode::Char('c'), KeyModifiers::CONTROL);
        let quits = |app: &mut App| {
            let action = app.on_key(ctrl_c, Instant::now());
            assert!(matches!(action, Some(Action::Quit)));
        };

        let mut app = scanning(1, Opts::default());
        scanned(&mut app, 1, 80, true);
        quits(&mut app);
        press(&mut app, KeyCode::Char('s'));
        quits(&mut app);
        press(&mut app, KeyCode::Esc);
        let release = KeyEvent {
            kind: KeyEventKind::Release,
            ..KeyEvent::from(KeyCode::Char('q'))
        };
        assert!(app.on_key(release, Instant::now()).is_none());
        assert!(matches!(
            press(&mut app, KeyCode::Char('q')),
            Some(Action::Quit)
        ));

        // In the form, it is a letter like any other.
        press(&mut app, KeyCode::Char('n'));
        assert!(press(&mut app, KeyCode::Char('q')).is_none());
        quits(&mut app);
    }

    #[test]
    fn command_is_printed_instead_of_results() {
        let mut app = scanning(1, Opts::default());
        press(&mut app, KeyCode::Char('n'));
        press(&mut app, KeyCode::Up);
        assert!(matches!(
            press(&mut app, KeyCode::Enter),
            Some(Action::Quit)
        ));
        assert_eq!(app.summary(), "rustscan -a example.com");
    }
}
