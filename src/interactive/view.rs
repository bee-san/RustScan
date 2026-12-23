//! Draws the interactive mode.

use super::app::{App, Host, Scan, ScriptChoice, ScriptStep, ScriptWindow};
use super::form::{Form, Part, TextField};
use ratatui::layout::{Constraint, Layout, Position, Rect};
use ratatui::style::{Color, Style};
use ratatui::text::{Line, Span};
use ratatui::widgets::{Block, Clear, Paragraph, Row, Table, Wrap};
use ratatui::Frame;
use rustscan::scripts::{service_name, ScriptResult};
use std::convert::TryFrom;
use std::fmt::Write;
use std::time::{Duration, Instant};
use unicode_width::{UnicodeWidthChar, UnicodeWidthStr};

/// From this width on, the hosts and the details are next to each other.
const WIDE: u16 = 90;
/// Enough for IPv4 addresses. The scripts need the rest more.
const HOSTS_WIDTH: u16 = 49;
const HOST_BAR_WIDTH: usize = 10;

/// The colours, which all have a meaning that is also there without them.
#[derive(Debug, Clone, Copy)]
pub struct Theme {
    heading: Style,
    good: Style,
    bad: Style,
}

impl Theme {
    pub fn new(has_colors: bool) -> Self {
        let bold = Style::new().bold();
        let paint = |color| if has_colors { bold.fg(color) } else { bold };
        Self {
            heading: bold,
            good: paint(Color::Green),
            bad: paint(Color::Red),
        }
    }
}

pub fn draw(frame: &mut Frame, app: &mut App, theme: Theme, now: Instant) {
    let keys = keys(app);
    let hints = Paragraph::new(key_hints(&keys, theme)).wrap(Wrap { trim: true });
    let hint_lines = if text_width(&keys) > usize::from(frame.area().width) {
        2
    } else {
        1
    };

    let mut messages: Vec<Line> = Vec::new();
    if !app.is_form_open {
        let notices = app.scan.iter().flat_map(|scan| &scan.notices);
        for text in notices.chain(&app.message) {
            messages.push(Line::from(vec![
                Span::styled("! ", theme.bad),
                Span::raw(text.clone()),
            ]));
        }
    }
    // The last ones are the most recent.
    let first = messages.len().saturating_sub(3);
    let messages = messages.split_off(first);
    let message_lines = u16::try_from(messages.len()).unwrap_or_default();

    let [content, message_area, hint_area] = Layout::vertical([
        Constraint::Fill(1),
        Constraint::Length(message_lines),
        Constraint::Length(hint_lines),
    ])
    .areas(frame.area());
    frame.render_widget(Paragraph::new(messages), message_area);
    frame.render_widget(hints, hint_area);

    match &mut app.scan {
        Some(scan) if !app.is_form_open => draw_scan(frame, content, scan, theme, now),
        _ => draw_form(frame, content, &app.form, theme),
    }
    if let Some(window) = &app.window {
        draw_window(frame, content, app, window, theme);
    }
}

/// The keys that do something now.
fn keys(app: &App) -> Vec<(&'static str, &'static str)> {
    if let Some(window) = &app.window {
        return match window.step {
            ScriptStep::Choose(_) => vec![("Enter", "run"), ("↑↓", "choose"), ("Esc", "back")],
            ScriptStep::Find => vec![("Esc", "back")],
            ScriptStep::Confirm(..) => vec![("y", "run them"), ("n", "back")],
        };
    }
    if app.is_form_open {
        let escape = if app.scan.is_some() { "back" } else { "quit" };
        let enter = if app.form.focus == Part::PrintCommand {
            "quit and print the command"
        } else {
            "scan"
        };
        return vec![
            ("Enter", enter),
            ("Tab ↑↓", "move"),
            ("Space", "switch on or off"),
            ("Esc", escape),
        ];
    }

    let mut keys = vec![
        ("q", "quit"),
        ("↑↓", "host"),
        ("s", "run scripts"),
        ("PgUp PgDn", "scroll"),
        ("o", "only open"),
        ("n", "new scan"),
    ];
    if let Some(scan) = &app.scan {
        if scan.only_open {
            keys[4] = ("o", "all hosts");
        }
        if scan
            .selected_host()
            .is_some_and(|host| host.running.is_some())
        {
            keys.insert(3, ("x", "stop scripts"));
        } else if scan.is_running() {
            keys.insert(3, ("x", "stop scan"));
        }
    }
    keys
}

fn text_width(keys: &[(&str, &str)]) -> usize {
    keys.iter()
        .map(|(key, action)| key.width() + action.width() + 3)
        .sum()
}

fn key_hints(keys: &[(&'static str, &'static str)], theme: Theme) -> Line<'static> {
    keys.iter()
        .flat_map(|(key, action)| {
            [
                Span::styled(*key, theme.heading),
                Span::raw(format!(" {action}  ")),
            ]
        })
        .collect()
}

fn draw_scan(frame: &mut Frame, area: Rect, scan: &mut Scan, theme: Theme, now: Instant) {
    let [head, body] = Layout::vertical([Constraint::Length(3), Constraint::Fill(1)]).areas(area);
    draw_progress(frame, head, scan, theme, now);

    let half = Constraint::Fill(1);
    let [hosts, details] = if area.width < WIDE {
        Layout::vertical([half, half]).areas(body)
    } else if scan.hosts.iter().any(|host| host.ip.is_ipv6()) {
        Layout::horizontal([half, half]).areas(body)
    } else {
        Layout::horizontal([Constraint::Length(HOSTS_WIDTH), half]).areas(body)
    };
    draw_hosts(frame, hosts, scan, theme);
    draw_details(frame, details, scan, theme, now);
}

/// What is scanned and how far that is, in words.
fn describe_scan(scan: &Scan, now: Instant) -> String {
    if scan.started.is_none() {
        let state = if scan.is_stopped {
            "Stopped"
        } else {
            "Looking up the targets"
        };
        return state.to_owned();
    }

    let duration = scan.duration(now);
    let mut text = format!(
        "{} {}, {} {} each. ",
        thousands(scan.hosts.len()),
        if scan.hosts.len() == 1 {
            "host"
        } else {
            "hosts"
        },
        thousands(scan.ports_per_host),
        if scan.ports_per_host == 1 {
            "port"
        } else {
            "ports"
        },
    );
    text.push_str(if scan.is_stopped {
        "Stopped after "
    } else if scan.is_running() {
        "Scanning for "
    } else {
        "Done in "
    });
    text.push_str(&describe_duration(duration));
    if scan.is_running() && !scan.is_stopped {
        if let Some(left) = time_left(scan.scanned, scan.total(), duration) {
            let _ = write!(text, ", about {} left", describe_duration(left));
        }
    }
    text
}

fn draw_progress(frame: &mut Frame, area: Rect, scan: &Scan, theme: Theme, now: Instant) {
    let title = Line::from(vec![
        Span::styled("RustScan  ", theme.heading),
        Span::raw(describe_scan(scan, now)),
    ]);
    let numbers = format!(
        " {:>3}%  {} of {} ports  ",
        percent(scan.scanned, scan.total()),
        thousands(scan.scanned),
        thousands(scan.total()),
    );
    let open = format!("{} open", thousands(scan.open_ports));
    let width = usize::from(area.width).saturating_sub(numbers.width() + open.width());
    let progress = Line::from(vec![
        Span::raw(bar(scan.scanned, scan.total(), width.min(60))),
        Span::raw(numbers),
        Span::styled(open, theme.good),
    ]);
    frame.render_widget(Paragraph::new(vec![title, progress]), area);
}

fn draw_hosts(frame: &mut Frame, area: Rect, scan: &mut Scan, theme: Theme) {
    let title = if scan.only_open {
        format!(" Hosts with open ports ({}) ", scan.list_len())
    } else {
        format!(" Hosts ({}) ", thousands(scan.list_len()))
    };
    let block = Block::bordered().title(Span::styled(title, theme.heading));
    // The first line is for the names of the columns.
    let height = usize::from(block.inner(area).height.saturating_sub(1));

    // Move the visible part only as far as the selected host needs it.
    let line = scan.selected_line();
    let last_offset = scan.list_len().saturating_sub(height);
    let first_offset = (line + 1).saturating_sub(height);
    scan.offset = scan.offset.max(first_offset).min(line).min(last_offset);

    let rows = scan
        .list_from(scan.offset)
        .take(height)
        .map(|(place, host)| {
            let is_selected = place == scan.selected;
            let open = host.open_ports.len();
            let open_style = if open > 0 { theme.good } else { Style::new() };
            let scripts = match (&host.running, host.results.len()) {
                (Some(_), _) => "running",
                (None, 0) => "",
                (None, _) => "done",
            };
            let row = Row::new([
                Line::raw(format!(
                    "{} {}",
                    if is_selected { ">" } else { " " },
                    host.ip
                )),
                Line::raw(bar(host.scanned, scan.ports_per_host, HOST_BAR_WIDTH)),
                Line::raw(format!("{}%", percent(host.scanned, scan.ports_per_host)))
                    .right_aligned(),
                Line::styled(open.to_string(), open_style).right_aligned(),
                Line::raw(scripts),
            ]);
            if is_selected {
                row.style(Style::new().reversed())
            } else {
                row
            }
        });
    let widths = [
        Constraint::Fill(1),
        Constraint::Length(10),
        Constraint::Length(4),
        Constraint::Length(5),
        Constraint::Length(7),
    ];
    let header = Row::new([
        Line::raw("  Address"),
        Line::raw("Scanned"),
        Line::raw(""),
        Line::raw("Open").right_aligned(),
        Line::raw("Scripts"),
    ]);
    let table = Table::new(rows, widths).header(header).block(block);
    frame.render_widget(table, area);
}

fn draw_details(frame: &mut Frame, area: Rect, scan: &mut Scan, theme: Theme, now: Instant) {
    let block = Block::bordered();
    let inner = block.inner(area);
    let Some(host) = scan.selected_host() else {
        frame.render_widget(block, area);
        return;
    };

    let name = host.name.as_ref().map(|name| format!("({name}) "));
    let title = format!(" {} {}", host.ip, name.unwrap_or_default());
    let mut lines = describe_host(host, usize::from(inner.width), theme, now);

    let height = usize::from(inner.height);
    let last_scroll = lines.len().saturating_sub(height);
    let scroll = scan.scroll.min(last_scroll);
    let mut block = block.title(Span::styled(title, theme.heading));
    if last_scroll > 0 {
        let position = format!(
            " lines {}-{} of {} ",
            scroll + 1,
            (scroll + height).min(lines.len()),
            lines.len()
        );
        block = block.title_bottom(Line::raw(position).right_aligned());
    }
    let visible: Vec<Line> = lines.drain(scroll..).take(height).collect();
    frame.render_widget(Paragraph::new(visible).block(block), area);
    scan.scroll = scroll;
}

/// The open ports of a host, and what its scripts printed.
fn describe_host(host: &Host, width: usize, theme: Theme, now: Instant) -> Vec<Line<'static>> {
    let mut lines = Vec::new();
    if host.open_ports.is_empty() {
        lines.push(Line::raw("No open ports found yet."));
    } else {
        lines.push(Line::styled("Open ports", theme.good));
        let ports: Vec<String> = host
            .open_ports
            .iter()
            .map(|port| name_port(*port))
            .collect();
        let column = ports.iter().map(String::len).max().unwrap_or_default() + 2;
        for row in ports.chunks((width / column).max(1)) {
            let cells = row.iter().map(|port| Span::raw(format!("{port:column$}")));
            lines.push(cells.collect());
        }
    }
    if !host.closed_ports.is_empty() {
        let ports: Vec<String> = host.closed_ports.iter().map(ToString::to_string).collect();
        lines.push(Line::styled("Closed ports", theme.heading));
        lines.extend(wrap(&ports.join(", "), width).map(Line::raw));
    }

    for result in &host.results {
        lines.push(Line::raw(""));
        describe_result(result, width, theme, &mut lines);
    }
    if let Some(running) = &host.running {
        let time = describe_duration(now.saturating_duration_since(running.since));
        lines.push(Line::raw(""));
        lines.extend(wrap(&running.command, width).map(|line| Line::styled(line, theme.heading)));
        lines.push(Line::raw(format!("Running for {time}")));
    }
    lines
}

fn describe_result(
    result: &ScriptResult,
    width: usize,
    theme: Theme,
    lines: &mut Vec<Line<'static>>,
) {
    let command = if result.command.is_empty() {
        &result.script
    } else {
        &result.command
    };
    lines.extend(wrap(command, width).map(|line| Line::styled(line, theme.heading)));
    lines.extend(wrap(result.stdout.trim_end(), width).map(Line::raw));
    if let Some(error) = &result.error {
        lines.extend(wrap(error, width).map(|line| Line::styled(line, theme.bad)));
        lines.extend(wrap(result.stderr.trim_end(), width).map(Line::raw));
    }
}

fn draw_form(frame: &mut Frame, area: Rect, form: &Form, theme: Theme) {
    const LABEL_WIDTH: u16 = 12;

    let block = Block::bordered().title(Span::styled(" RustScan ", theme.heading));
    let inner = block.inner(area);
    frame.render_widget(block, area);

    let [targets, ports, batch_size, timeout, udp, buttons, _, command, error] =
        Layout::vertical([
            Constraint::Length(2),
            Constraint::Length(2),
            Constraint::Length(2),
            Constraint::Length(2),
            Constraint::Length(2),
            Constraint::Length(1),
            Constraint::Length(1),
            Constraint::Length(4),
            Constraint::Min(1),
        ])
        .areas(inner);

    let fields = [
        (
            targets,
            Part::Targets,
            "Targets",
            "Addresses, CIDR blocks, host names or files with them, with commas in between",
        ),
        (ports, Part::Ports, "Ports", "Such as 22,80,8000-8090"),
        (
            batch_size,
            Part::BatchSize,
            "Batch size",
            "How many ports to scan at the same time",
        ),
        (
            timeout,
            Part::Timeout,
            "Timeout",
            "How many milliseconds to wait for an answer",
        ),
    ];
    for (area, part, label, help) in fields {
        let [label_area, value] =
            Layout::horizontal([Constraint::Length(LABEL_WIDTH), Constraint::Fill(1)]).areas(area);
        let has_focus = form.focus == part;
        let style = if has_focus {
            theme.heading
        } else {
            Style::new()
        };
        frame.render_widget(Line::styled(label, style), label_area);
        draw_text_field(frame, value, form.field(part), has_focus);
        if value.height > 1 {
            let below = Rect {
                y: value.y + 1,
                height: 1,
                ..value
            };
            frame.render_widget(Line::styled(help, Style::new().italic()), below);
        }
    }

    let switch = format!("[{}]", if form.udp { "x" } else { " " });
    let line = Line::from(vec![
        Span::raw(format!("{:1$}", "UDP", usize::from(LABEL_WIDTH))),
        focusable(switch, form.focus == Part::Udp),
    ]);
    frame.render_widget(line, udp);

    let line = Line::from(vec![
        focusable("[ Scan ]".to_owned(), form.focus == Part::Scan),
        Span::raw("  "),
        focusable(
            "[ Quit and print the command ]".to_owned(),
            form.focus == Part::PrintCommand,
        ),
    ]);
    frame.render_widget(line, buttons);

    let mut lines = vec![Line::styled("The same as a command", theme.heading)];
    lines.extend(wrap(&form.command(), usize::from(command.width)).map(Line::raw));
    frame.render_widget(Paragraph::new(lines), command);

    if let Some(message) = &form.error {
        let text = Paragraph::new(message.as_str()).style(theme.bad);
        frame.render_widget(text.wrap(Wrap { trim: true }), error);
    }
}

fn focusable(text: String, has_focus: bool) -> Span<'static> {
    let style = if has_focus {
        Style::new().reversed()
    } else {
        Style::new()
    };
    Span::styled(text, style)
}

/// Draws the first line of `area` as a text field, scrolled to its cursor.
fn draw_text_field(frame: &mut Frame, area: Rect, field: &TextField, has_focus: bool) {
    let area = Rect {
        height: area.height.min(1),
        ..area
    };
    let cursor = field.before_cursor().width();
    let hidden = (cursor + 1).saturating_sub(usize::from(area.width));

    let style = Style::new().underlined();
    // Underline the free space as well, so that it looks like a field.
    let text = format!("{:1$}", field.text(), hidden + usize::from(area.width));
    let scroll = if has_focus { hidden } else { 0 };
    let scroll = u16::try_from(scroll).unwrap_or(u16::MAX);
    frame.render_widget(Paragraph::new(text).style(style).scroll((0, scroll)), area);

    if has_focus && !area.is_empty() {
        let column = u16::try_from(cursor - hidden).unwrap_or(u16::MAX);
        frame.set_cursor_position(Position::new(area.x + column, area.y));
    }
}

fn draw_window(frame: &mut Frame, area: Rect, app: &App, window: &ScriptWindow, theme: Theme) {
    let block = Block::bordered().title(Span::styled(
        format!(" Run scripts on {} ", window.ip),
        theme.heading,
    ));
    let width = area.width.min(76);
    let text_width = usize::from(width.saturating_sub(2));

    let mut lines = Vec::new();
    match &window.step {
        ScriptStep::Choose(_) | ScriptStep::Find => {
            for choice in ScriptChoice::ALL {
                let mark = if app.choice == choice { "(x)" } else { "( )" };
                let name = match choice {
                    ScriptChoice::Nmap => "Nmap, as after a normal scan",
                    ScriptChoice::Custom => "Your scripts, as with --scripts custom",
                    ScriptChoice::Nse => "NSE scripts:",
                };
                lines.push(Line::raw(format!("{mark} {name}")));
            }
        }
        ScriptStep::Confirm(_, warnings) => {
            for warning in warnings {
                lines.extend(wrap_words(warning, text_width).into_iter().map(Line::raw));
                lines.push(Line::raw(""));
            }
            lines.push(Line::styled("Run them anyway?", theme.heading));
        }
    }
    // The text field comes right after the last choice.
    let field_line = u16::try_from(lines.len()).unwrap_or(u16::MAX);
    match &window.step {
        ScriptStep::Choose(error) => {
            lines.push(Line::raw(""));
            for line in error.iter().flat_map(|error| wrap_words(error, text_width)) {
                lines.push(Line::styled(line, theme.bad));
            }
        }
        ScriptStep::Find => {
            lines.push(Line::raw(""));
            lines.push(Line::raw("Looking for the scripts..."));
        }
        ScriptStep::Confirm(..) => {}
    }

    let height = u16::try_from(lines.len())
        .unwrap_or(u16::MAX)
        .saturating_add(2);
    let outer = area.centered(Constraint::Length(width), Constraint::Length(height));
    let inner = block.inner(outer);
    frame.render_widget(Clear, outer);
    frame.render_widget(Paragraph::new(lines).block(block), outer);

    if !matches!(window.step, ScriptStep::Confirm(..)) && field_line < inner.height {
        const INDENT: u16 = 4;
        let field = Rect {
            x: inner.x + INDENT.min(inner.width),
            y: inner.y + field_line,
            width: inner.width.saturating_sub(INDENT),
            height: 1,
        };
        let has_focus =
            app.choice == ScriptChoice::Nse && matches!(window.step, ScriptStep::Choose(_));
        draw_text_field(frame, field, &app.nse, has_focus);
    }
}

/// A port and the service that usually has it.
fn name_port(port: u16) -> String {
    match service_name(port) {
        Some(service) => format!("{port} {service}"),
        None => port.to_string(),
    }
}

fn percent(part: usize, total: usize) -> usize {
    (part * 100).checked_div(total).unwrap_or_default().min(100)
}

/// A progress bar of `width` characters.
fn bar(part: usize, total: usize, width: usize) -> String {
    let full = (part * width)
        .checked_div(total)
        .unwrap_or_default()
        .min(width);
    format!("{}{}", "█".repeat(full), "░".repeat(width - full))
}

/// How long the rest takes at the same speed, once there is enough to tell.
fn time_left(done: usize, total: usize, duration: Duration) -> Option<Duration> {
    if done == 0 || duration < Duration::from_secs(2) {
        return None;
    }
    let left = duration.as_millis() * total.saturating_sub(done) as u128 / done as u128;
    u64::try_from(left).ok().map(Duration::from_millis)
}

fn describe_duration(duration: Duration) -> String {
    let seconds = duration.as_secs();
    match seconds {
        0..=9 => format!("{seconds}.{} s", duration.subsec_millis() / 100),
        10..=59 => format!("{seconds} s"),
        60..=3599 => format!("{} min {} s", seconds / 60, seconds % 60),
        _ => format!("{} h {} min", seconds / 3600, seconds / 60 % 60),
    }
}

/// Writes 1234567 as 1,234,567.
fn thousands(number: usize) -> String {
    let digits = number.to_string();
    let mut text = String::new();
    for (i, digit) in digits.chars().enumerate() {
        if i > 0 && (digits.len() - i).is_multiple_of(3) {
            text.push(',');
        }
        text.push(digit);
    }
    text
}

/// Breaks lines after `width` columns, wherever that is. The output of scripts
/// often has columns, which would not survive breaking it between words.
///
/// Control characters are left out: whoever is behind an open port must not be
/// able to control the terminal.
fn wrap(text: &str, width: usize) -> impl Iterator<Item = String> + '_ {
    text.lines().flat_map(move |line| {
        let mut lines = vec![String::new()];
        let mut used = 0;
        let line = line.replace('\t', "    ");
        for c in line.chars() {
            let Some(columns) = c.width() else { continue };
            if used + columns > width.max(1) {
                lines.push(String::new());
                used = 0;
            }
            if let Some(last) = lines.last_mut() {
                last.push(c);
            }
            used += columns;
        }
        lines
    })
}

/// Breaks lines between words.
fn wrap_words(text: &str, width: usize) -> Vec<String> {
    let mut lines = Vec::new();
    for paragraph in text.lines() {
        let mut line = String::new();
        for word in paragraph.split_whitespace() {
            if !line.is_empty() && line.width() + 1 + word.width() > width {
                lines.push(std::mem::take(&mut line));
            }
            if !line.is_empty() {
                line.push(' ');
            }
            line.push_str(word);
        }
        // For words that are longer than a line, such as paths.
        lines.extend(wrap(&line, width));
    }
    lines
}

#[cfg(test)]
mod tests {
    use super::super::app::tests::{ip, press, scanned, scanning};
    use super::super::app::Event;
    use super::*;
    use ratatui::backend::TestBackend;
    use ratatui::buffer::{Buffer, Cell};
    use ratatui::crossterm::event::KeyCode;
    use ratatui::Terminal;
    use rustscan::input::Opts;
    use rustscan::scripts::ScriptEvent;

    fn render(app: &mut App, width: u16, height: u16, has_colors: bool) -> Buffer {
        let mut terminal = Terminal::new(TestBackend::new(width, height)).unwrap();
        let theme = Theme::new(has_colors);
        terminal
            .draw(|frame| draw(frame, app, theme, Instant::now()))
            .unwrap();
        terminal.backend().buffer().clone()
    }

    fn screen(app: &mut App, width: u16, height: u16) -> String {
        let buffer = render(app, width, height, true);
        let lines: Vec<String> = buffer
            .content()
            .chunks(usize::from(width))
            .map(|line| line.iter().map(Cell::symbol).collect())
            .collect();
        lines.join("\n")
    }

    /// A scan with one open port, and a script that ran there.
    fn with_result() -> App {
        let mut app = scanning(3, Opts::default());
        scanned(&mut app, 1, 80, true);
        scanned(&mut app, 1, 1, false);
        scanned(&mut app, 2, 1, false);
        let result = ScriptResult {
            command: "nmap -p 80".to_owned(),
            stdout: format!("80/tcp\topen\x1b[31m\n{}", "line\n".repeat(50)),
            error: Some("Exit code = 1".to_owned()),
            ..ScriptResult::default()
        };
        let event = Event::Script(ip(1), ScriptEvent::Finished(result));
        app.on_event(event, Instant::now());
        app
    }

    #[test]
    fn scan_shows_hosts_ports_and_output() {
        let text = screen(&mut with_result(), 100, 20);
        for expected in [
            "3 hosts, 4 ports each",
            " 25%  3 of 12 ports  1 open",
            "> 192.0.2.1",
            "█████░░░░░  50%     1 done",
            "██░░░░░░░░  25%     0 ",
            "192.0.2.1 (example.com)",
            "80 http",
            "nmap -p 80",
            "80/tcp    open[31m",
            "lines 1-14 of 56",
            "q quit",
        ] {
            assert!(
                text.contains(expected),
                "{:?} is not in\n{}",
                expected,
                text
            );
        }
        assert!(!text.contains('\x1b'));
    }

    #[test]
    fn scrolling_ends_at_the_last_line() {
        let mut app = with_result();
        for _ in 0..20 {
            press(&mut app, KeyCode::PageDown);
        }
        let text = screen(&mut app, 100, 20);
        assert!(text.contains("Exit code = 1"), "{}", text);
        assert!(text.contains("lines 43-56 of 56"), "{}", text);

        press(&mut app, KeyCode::PageUp);
        assert!(screen(&mut app, 100, 20).contains("lines 33-46 of 56"));
    }

    #[test]
    fn list_follows_the_selected_host() {
        let mut app = scanning(100, Opts::default());
        assert!(screen(&mut app, 100, 14).contains("> 192.0.2.1 "));
        press(&mut app, KeyCode::End);
        let text = screen(&mut app, 100, 14);
        assert!(text.contains("  192.0.2.94 "), "{}", text);
        assert!(!text.contains("192.0.2.93 "), "{}", text);
        assert!(text.contains("> 192.0.2.100 "), "{}", text);

        // The list only moves once the selected host is at the edge.
        for _ in 0..6 {
            press(&mut app, KeyCode::Up);
        }
        let text = screen(&mut app, 100, 14);
        assert!(text.contains("> 192.0.2.94 "), "{}", text);
        assert!(text.contains("  192.0.2.100 "), "{}", text);
    }

    #[test]
    fn form_shows_the_command_and_errors() {
        let mut app = scanning(1, Opts::default());
        press(&mut app, KeyCode::Char('n'));
        press(&mut app, KeyCode::Tab);
        press(&mut app, KeyCode::Char('-'));
        press(&mut app, KeyCode::Enter);
        let text = screen(&mut app, 80, 24);
        for expected in [
            "Targets     example.com",
            "Ports       1-4-",
            "UDP         [ ]",
            "rustscan -a example.com -p 1-4-",
            "invalid port or range `1-4-`",
            "Esc back",
        ] {
            assert!(
                text.contains(expected),
                "{:?} is not in\n{}",
                expected,
                text
            );
        }
    }

    #[test]
    fn window_asks_for_scripts() {
        let mut app = with_result();
        press(&mut app, KeyCode::Char('s'));
        let text = screen(&mut app, 80, 24);
        for expected in ["Run scripts on 192.0.2.1", "(x) Nmap", "default and safe"] {
            assert!(
                text.contains(expected),
                "{:?} is not in\n{}",
                expected,
                text
            );
        }

        app.window.as_mut().unwrap().step =
            ScriptStep::Confirm(Vec::new(), vec!["They can crash a service.".to_owned()]);
        let text = screen(&mut app, 80, 24);
        assert!(text.contains("They can crash a service."), "{}", text);
        assert!(text.contains("y run them"), "{}", text);
    }

    #[test]
    fn colors_are_optional() {
        let has_color = |buffer: &Buffer| {
            let mut cells = buffer.content().iter();
            cells.any(|cell| cell.fg != Color::Reset || cell.bg != Color::Reset)
        };
        assert!(has_color(&render(&mut with_result(), 100, 20, true)));
        assert!(!has_color(&render(&mut with_result(), 100, 20, false)));
    }

    #[test]
    fn every_size_can_be_drawn() {
        let mut app = with_result();
        for keys in [
            [KeyCode::Null, KeyCode::Null],
            [KeyCode::Char('s'), KeyCode::Up],
            [KeyCode::Down, KeyCode::Down],
            [KeyCode::Esc, KeyCode::Char('o')],
            [KeyCode::Char('n'), KeyCode::End],
        ] {
            for key in keys {
                press(&mut app, key);
            }
            for width in [1, 2, 3, 5, 14, 40, 89, 90, 250] {
                for height in [1, 2, 3, 4, 5, 6, 10, 24, 80] {
                    render(&mut app, width, height, true);
                }
            }
        }
        // Before the targets are known.
        press(&mut app, KeyCode::Enter);
        assert!(screen(&mut app, 100, 20).contains("Looking up the targets"));
    }

    #[test]
    fn text_is_wrapped() {
        let lines: Vec<String> = wrap("abcdef\n\n\tx日本\x07", 5).collect();
        assert_eq!(lines, ["abcde", "f", "", "    x", "日本"]);
        assert_eq!(
            wrap_words("one two  three\nabcdefghij", 8),
            ["one two", "three", "abcdefgh", "ij"]
        );
    }

    #[test]
    fn numbers_are_readable() {
        assert_eq!(thousands(0), "0");
        assert_eq!(thousands(999), "999");
        assert_eq!(thousands(1_234_567), "1,234,567");

        assert_eq!(bar(0, 0, 4), "░░░░");
        assert_eq!(bar(2, 4, 4), "██░░");
        assert_eq!(bar(5, 4, 4), "████");
        assert_eq!((percent(1, 0), percent(1, 3), percent(4, 3)), (0, 33, 100));

        let describe = |millis| describe_duration(Duration::from_millis(millis));
        assert_eq!(describe(1_250), "1.2 s");
        assert_eq!(describe(59_999), "59 s");
        assert_eq!(describe(61_000), "1 min 1 s");
        assert_eq!(describe(3_720_000), "1 h 2 min");

        let left = |done| time_left(done, 100, Duration::from_secs(10));
        assert_eq!(left(0), None);
        assert_eq!(left(25), Some(Duration::from_secs(30)));
        assert_eq!(time_left(1, 100, Duration::from_secs(1)), None);
    }
}
