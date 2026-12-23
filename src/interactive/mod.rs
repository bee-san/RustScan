//! The interactive mode, `--tui`.
//!
//! - `form` is the form that asks what to scan.
//! - `app` holds everything that is on the screen, and decides what keys and
//!   results change.
//! - `view` draws it.
//! - This module connects them to the terminal, the scanner and the scripts,
//!   which run on threads of their own.
//!
//! The user guide is `docs/interactive-mode.md`. The module `rustscan::tui` is
//! older and only prints messages.

mod app;
mod form;
mod view;

use app::{Action, App, Event, ScriptJob};
use form::Form;
use futures::channel::oneshot;
use futures::future::select;
use ratatui::crossterm::event::{self, DisableBracketedPaste, EnableBracketedPaste};
use ratatui::crossterm::execute;
use ratatui::DefaultTerminal;
use rustscan::address::parse_targets;
use rustscan::input::{Opts, ScriptsOutput};
use rustscan::scripts::{init_scripts, run_scripts};
use rustscan::tui::{colors_enabled, println_safe};
use std::io::{self, stdin, stdout, IsTerminal};
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::mpsc::{channel, Receiver, Sender};
use std::sync::Arc;
use std::thread::{self, JoinHandle};
use std::time::{Duration, Instant};

/// How often the screen changes while something runs.
const FRAME: Duration = Duration::from_millis(100);
/// How long to wait for a key while nothing runs.
const IDLE: Duration = Duration::from_secs(60);
/// How many results to take in before looking at the keyboard again.
const EVENTS_PER_FRAME: usize = 100_000;

/// Runs the interactive mode until the user quits, then prints what was found.
///
/// # Errors
///
/// Returns an error if there is no terminal, or if it stops working.
pub fn run(mut opts: Opts) -> Result<(), String> {
    if !stdin().is_terminal() || !stdout().is_terminal() {
        return Err("--tui needs a terminal for its input and output.".to_owned());
    }
    // Nothing else may print while the interactive mode has the screen.
    opts.greppable = true;
    opts.scripts_output = ScriptsOutput::Text;

    let mut app = App::new(Form::new(opts.clone(), std::env::args_os()), &opts);
    let mut workers = Workers::new();
    if !opts.addresses.is_empty() {
        let action = app.start_scan();
        workers.start(action);
    }

    let result = Screen::open()
        .and_then(|mut screen| show(&mut screen.terminal, &mut app, &mut workers))
        .map_err(|e| format!("the terminal does not work with --tui: {e}"));
    // Scripts that were stopped may have printed something before.
    for event in workers.stop().try_iter() {
        app.on_event(event, Instant::now());
    }

    let summary = app.summary();
    if !summary.is_empty() {
        println_safe(format_args!("{}", summary.trim_end()));
    }
    result
}

/// The terminal while the interactive mode has it. Dropping this gives it back.
struct Screen {
    terminal: DefaultTerminal,
}

impl Screen {
    fn open() -> io::Result<Self> {
        // This also gives the terminal back before a panic message is printed.
        let terminal = ratatui::try_init().inspect_err(|_| ratatui::restore())?;
        // Pasted line breaks must not start a scan. Not every terminal has this.
        let _ = execute!(stdout(), EnableBracketedPaste);
        Ok(Self { terminal })
    }
}

impl Drop for Screen {
    fn drop(&mut self) {
        let _ = execute!(stdout(), DisableBracketedPaste);
        ratatui::restore();
    }
}

/// Shows the app and handles keys until the user quits.
fn show(terminal: &mut DefaultTerminal, app: &mut App, workers: &mut Workers) -> io::Result<()> {
    let theme = view::Theme::new(colors_enabled());
    loop {
        // Look at this first, so that no result is missed.
        let has_scan_ended = workers.has_scan_ended();
        let mut events = 0;
        while events < EVENTS_PER_FRAME {
            let Some(event) = workers.next_event() else {
                break;
            };
            events += 1;
            let action = app.on_event(event, Instant::now());
            workers.start(action);
        }
        if has_scan_ended && events == 0 && app.is_scanning() {
            return Err(io::Error::other("the scan ended with an error"));
        }

        terminal.draw(|frame| view::draw(frame, app, theme, Instant::now()))?;

        let mut wait = if app.is_busy() { FRAME } else { IDLE };
        while event::poll(wait)? {
            let action = match event::read()? {
                event::Event::Key(key) => app.on_key(key, Instant::now()),
                event::Event::Paste(text) => {
                    app.paste(&text);
                    None
                }
                _ => None,
            };
            if matches!(action, Some(Action::Quit)) {
                return Ok(());
            }
            workers.start(action);
            wait = Duration::ZERO;
        }
    }
}

/// The threads that scan and run scripts.
struct Workers {
    /// Every scan has its own channel, so that nothing comes in from the one
    /// before.
    sender: Sender<Event>,
    events: Receiver<Event>,
    scan: Option<JoinHandle<()>>,
    /// Dropping this ends the scan.
    cancel: Option<oneshot::Sender<()>>,
    scripts: Vec<(Arc<AtomicBool>, JoinHandle<()>)>,
}

impl Workers {
    fn new() -> Self {
        let (sender, events) = channel();
        Self {
            sender,
            events,
            scan: None,
            cancel: None,
            scripts: Vec::new(),
        }
    }

    fn next_event(&self) -> Option<Event> {
        self.events.try_recv().ok()
    }

    fn has_scan_ended(&self) -> bool {
        self.scan.as_ref().is_some_and(JoinHandle::is_finished)
    }

    fn start(&mut self, action: Option<Action>) {
        match action {
            Some(Action::Scan(opts)) => {
                (self.sender, self.events) = channel();
                let (cancel, cancelled) = oneshot::channel();
                let events = self.sender.clone();
                self.cancel = Some(cancel);
                self.scan = Some(thread::spawn(move || {
                    let result = scan(&opts, cancelled, &events);
                    send(&events, Event::ScanEnded(result));
                }));
            }
            Some(Action::StopScan) => self.cancel = None,
            Some(Action::FindScripts { id, opts }) => {
                let events = self.sender.clone();
                thread::spawn(move || {
                    let scripts = init_scripts(&opts).map_err(|e| e.to_string());
                    send(&events, Event::ScriptsFound { id, scripts });
                });
            }
            Some(Action::RunScripts(job)) => {
                let events = self.sender.clone();
                let stop = Arc::clone(&job.stop);
                let thread = thread::spawn(move || run_job(&job, &events));
                self.scripts.push((stop, thread));
            }
            Some(Action::Quit) | None => {}
        }
    }

    /// Stops everything, and waits until no script is left. Returns what is
    /// still to be handled.
    fn stop(self) -> Receiver<Event> {
        drop(self.cancel);
        for (stop, _) in &self.scripts {
            stop.store(true, Ordering::Relaxed);
        }
        for (_, thread) in self.scripts {
            let _ = thread.join();
        }
        self.events
    }
}

/// Nobody listens any more if the user quit or started another scan.
fn send(events: &Sender<Event>, event: Event) {
    let _ = events.send(event);
}

fn scan(
    opts: &Opts,
    cancelled: oneshot::Receiver<()>,
    events: &Sender<Event>,
) -> Result<(), String> {
    let targets = parse_targets(opts);
    let ips = targets.ips.clone();
    send(events, Event::Targets(targets));
    if ips.is_empty() {
        return Err("There is nothing to scan.".to_owned());
    }

    let warn = |message| send(events, Event::Notice(message));
    let scripts = opts.scripts_parallel.into();
    let (scanner, _) = crate::set_up_scanner(opts, &ips, scripts, warn)?;
    let runtime = crate::scan_runtime().map_err(|e| format!("Could not start the scan: {e}"))?;
    let mut on_event = |event| send(events, Event::Scan(event));
    let scan = Box::pin(scanner.run_with_events(&mut on_event));
    runtime.block_on(select(cancelled, scan));
    Ok(())
}

fn run_job(job: &ScriptJob, events: &Sender<Event>) {
    let ip = job.host.ip;
    run_scripts(&job.scripts, &job.host, job.timeout, &job.stop, |event| {
        send(events, Event::Script(ip, event));
    });
    send(events, Event::ScriptsEnded(ip));
}
