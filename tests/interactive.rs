//! Runs `rustscan --tui` in a terminal that nobody looks at.

#[cfg(feature = "tui")]
mod in_a_terminal {
    use portable_pty::{native_pty_system, Child, CommandBuilder, ExitStatus, MasterPty, PtySize};
    use std::fs;
    use std::io::{Read, Write};
    use std::net::{Ipv4Addr, TcpListener};
    use std::num::NonZeroU16;
    use std::path::PathBuf;
    use std::process::{Command, Stdio};
    use std::sync::{Arc, Mutex};
    use std::thread::{self, JoinHandle};
    use std::time::{Duration, Instant};

    const PATIENCE: Duration = Duration::from_secs(30);
    const ROWS: u16 = 30;
    const COLUMNS: u16 = 100;

    /// RustScan and the terminal it runs in.
    struct Tui {
        child: Box<dyn Child + Send + Sync>,
        terminal: Box<dyn MasterPty + Send>,
        keyboard: Arc<Mutex<Box<dyn Write + Send>>>,
        screen: Arc<Mutex<vt100::Parser>>,
        reader: JoinHandle<()>,
    }

    impl Tui {
        fn start(arguments: &[&str], no_color: &str) -> Self {
            let size = PtySize {
                rows: ROWS,
                cols: COLUMNS,
                ..PtySize::default()
            };
            let pty = native_pty_system().openpty(size).unwrap();
            let mut command = CommandBuilder::new(env!("CARGO_BIN_EXE_rustscan"));
            command.args(["--no-config", "--tui", "-b", "10"]);
            command.args(arguments);
            command.env("TERM", "xterm-256color");
            command.env("NO_COLOR", no_color);
            let child = pty.slave.spawn_command(command).unwrap();

            let [rows, columns] = [ROWS, COLUMNS].map(|size| NonZeroU16::new(size).unwrap());
            let screen = Arc::new(Mutex::new(vt100::Parser::new(rows, columns, 0)));
            let keyboard = Arc::new(Mutex::new(pty.master.take_writer().unwrap()));
            let mut output = pty.master.try_clone_reader().unwrap();
            let reader = thread::spawn({
                let screen = Arc::clone(&screen);
                let keyboard = Arc::clone(&keyboard);
                move || {
                    let mut chunk = [0; 4096];
                    // Linux reports an error once the other side is closed.
                    while let Ok(size @ 1..) = output.read(&mut chunk) {
                        let chunk = &chunk[..size];
                        // Windows waits until it knows where the cursor is.
                        if chunk.windows(4).any(|text| text == b"\x1b[6n") {
                            write!(keyboard.lock().unwrap(), "\x1b[1;1R").unwrap();
                        }
                        screen.lock().unwrap().process(chunk);
                    }
                }
            });

            Self {
                child,
                terminal: pty.master,
                keyboard,
                screen,
                reader,
            }
        }

        fn press(&self, keys: &str) {
            let mut keyboard = self.keyboard.lock().unwrap();
            keyboard.write_all(keys.as_bytes()).unwrap();
            keyboard.flush().unwrap();
        }

        fn text(&self) -> String {
            self.screen.lock().unwrap().screen().contents()
        }

        fn has_colors(&self) -> bool {
            let parser = self.screen.lock().unwrap();
            let screen = parser.screen();
            (0..ROWS)
                .flat_map(|row| (0..COLUMNS).map(move |column| (row, column)))
                .filter_map(|(row, column)| screen.cell(row, column))
                .any(|cell| cell.fgcolor() != vt100::Color::Default)
        }

        /// Waits until `text` is on the screen.
        fn wait_for(&self, text: &str) {
            let start = Instant::now();
            while !self.text().contains(text) {
                assert!(
                    start.elapsed() < PATIENCE,
                    "{:?} does not appear on\n{}",
                    text,
                    self.text()
                );
                thread::sleep(Duration::from_millis(20));
            }
        }

        /// Waits until RustScan has quit. Returns what is on the screen then.
        fn finish(mut self) -> (ExitStatus, String) {
            let start = Instant::now();
            let status = loop {
                if let Some(status) = self.child.try_wait().unwrap() {
                    break status;
                }
                assert!(start.elapsed() < PATIENCE, "still runs\n{}", self.text());
                thread::sleep(Duration::from_millis(20));
            };
            drop(self.terminal);
            self.reader.join().unwrap();

            let parser = self.screen.lock().unwrap();
            assert!(!parser.screen().alternate_screen());
            assert!(!parser.screen().hide_cursor());
            (status, parser.screen().contents())
        }
    }

    fn listen() -> (TcpListener, String) {
        let listener = TcpListener::bind((Ipv4Addr::LOCALHOST, 0)).unwrap();
        let port = listener.local_addr().unwrap().port().to_string();
        (listener, port)
    }

    /// A script config that selects one script, removed when the test is over.
    struct Script {
        folder: PathBuf,
        config: String,
    }

    impl Script {
        fn new(test: &str, call_format: &str) -> Self {
            let name = format!("rustscan-tui-{test}-{}", std::process::id());
            let folder = std::env::temp_dir().join(name);
            fs::create_dir_all(folder.join("scripts")).unwrap();
            let header = format!("#tags = [\"test\"]\n#call_format = '''{call_format}'''\n");
            fs::write(folder.join("scripts").join("test.txt"), header).unwrap();
            let config = folder.join("config.toml");
            let scripts = folder.join("scripts");
            let settings = format!("tags = [\"test\"]\ndirectory = '{}'\n", scripts.display());
            fs::write(&config, settings).unwrap();
            Self {
                folder,
                config: config.to_string_lossy().into_owned(),
            }
        }
    }

    impl Drop for Script {
        fn drop(&mut self) {
            let _ = fs::remove_dir_all(&self.folder);
        }
    }

    #[test]
    fn starts_with_the_form_and_quits() {
        let tui = Tui::start(&[], "");
        tui.wait_for("Quit and print the command");
        tui.press("192.0.2.1");
        tui.wait_for("rustscan -a 192.0.2.1 -b 10");
        tui.press("\x03");

        let (status, text) = tui.finish();
        assert!(status.success());
        assert_eq!(text.trim(), "");
    }

    #[test]
    fn scans_what_the_form_says() {
        let (_listener, port) = listen();
        let tui = Tui::start(&[], "");
        tui.wait_for("Quit and print the command");
        tui.press("127.0.0.1\t\x15");
        tui.press(&port);
        tui.wait_for(&format!("rustscan -a 127.0.0.1 -p {port} -b 10"));
        tui.press("\r");
        tui.wait_for("1 of 1 ports  1 open");
        tui.wait_for("Done in");
        assert!(tui.has_colors());
        tui.press("q");

        let (status, text) = tui.finish();
        assert!(status.success());
        assert_eq!(text.trim(), format!("127.0.0.1 -> [{port}]"));
    }

    #[test]
    fn prints_the_command() {
        let tui = Tui::start(&["-p", "80", "--closed"], "");
        tui.wait_for("Quit and print the command");
        // Go back from the first field to the last button.
        tui.press("192.0.2.1\x1b[A\r");

        let (status, text) = tui.finish();
        assert!(status.success());
        assert_eq!(
            text.trim(),
            "rustscan -a 192.0.2.1 -p 80 -b 10 --no-config --closed"
        );
    }

    /// Scans `port` and runs `script` once it has been found.
    fn run_script(port: &str, script: &Script, no_color: &str) -> Tui {
        let scan = ["-a", "127.0.0.1", "-p", port];
        let scripts = ["--scripts", "custom", "--scripts-config", &script.config];
        let tui = Tui::start(&[scan, scripts].concat(), no_color);
        tui.wait_for("1 open");
        tui.press("s");
        tui.wait_for("(x) Your scripts");
        tui.press("\r");
        tui
    }

    #[test]
    fn runs_scripts_on_a_host() {
        let (_listener, port) = listen();
        let script = Script::new("run", "echo ports of {{ip}}: {{port}}");
        let tui = run_script(&port, &script, "1");
        let output = format!("ports of 127.0.0.1: {port}");
        tui.wait_for(&format!("│{output}"));
        assert!(!tui.has_colors());
        tui.press("q");

        let (status, text) = tui.finish();
        assert!(status.success());
        assert!(text.contains(&format!("127.0.0.1 -> [{port}]")), "{}", text);
        assert!(text.contains(&format!("\n{output}")), "{}", text);
    }

    #[test]
    #[cfg(unix)]
    fn scripts_can_not_read_the_keys() {
        let (_listener, port) = listen();
        let script = Script::new("keys", "head -c 1 /dev/tty; echo $((6 * 7)) is the answer");
        let tui = run_script(&port, &script, "");
        tui.wait_for("│42 is the answer");
        tui.press("q");
        assert!(tui.finish().0.success());
    }

    /// Nmap reads keys from the terminal as well, if it can. It rarely wins the
    /// race for them, so `scripts_can_not_read_the_keys` is the stricter test.
    #[test]
    fn keys_work_while_nmap_runs() {
        if Command::new("nmap").arg("--version").output().is_err() {
            eprintln!("skipped, Nmap is not installed");
            return;
        }
        let (_listener, port) = listen();
        let script = Script::new("nmap", "");
        let nse = script.folder.join("wait.nse");
        let code = "local stdnse = require 'stdnse'\n\
            description = 'Waits.'\n\
            categories = {'safe'}\n\
            portrule = function() return true end\n\
            action = function() stdnse.sleep(20) end\n";
        fs::write(&nse, code).unwrap();
        let nse = nse.to_string_lossy();

        let tui = Tui::start(&["-a", "127.0.0.1", "-p", &port, "--nse", &nse], "");
        tui.wait_for("1 open");
        tui.press("s");
        tui.wait_for("(x) NSE scripts");
        tui.press("\r");
        tui.wait_for("Running for 1.");
        for _ in 0..5 {
            tui.press("o");
            tui.wait_for("Hosts with open ports (1)");
            tui.press("o");
            tui.wait_for("Hosts (1)");
        }
        tui.wait_for("Running for");
        tui.press("q");

        let (status, text) = tui.finish();
        assert!(status.success());
        assert!(text.contains("Stopped"), "{}", text);
    }

    #[test]
    #[cfg(unix)]
    fn quitting_stops_the_scripts() {
        let (_listener, port) = listen();
        let script = Script::new("quit", "echo $$ > {{script}}.pid; sleep 300; echo end");
        let pid_file = script.folder.join("scripts").join("test.txt.pid");
        let tui = run_script(&port, &script, "");
        tui.wait_for("Running for");
        let start = Instant::now();
        let pid = loop {
            match fs::read_to_string(&pid_file) {
                Ok(pid) if pid.ends_with('\n') => break pid,
                _ => assert!(start.elapsed() < PATIENCE),
            }
            thread::sleep(Duration::from_millis(20));
        };
        let is_running = || {
            let mut check = Command::new("kill");
            check.args(["-0", pid.trim()]).stderr(Stdio::null());
            check.status().unwrap().success()
        };
        assert!(is_running());
        tui.press("q");

        let (status, text) = tui.finish();
        assert!(status.success());
        assert!(text.contains("Stopped"), "{}", text);
        assert!(!is_running());
    }

    #[test]
    fn needs_a_terminal() {
        let output = Command::new(env!("CARGO_BIN_EXE_rustscan"))
            .args(["--no-config", "--tui"])
            .stdin(Stdio::null())
            .output()
            .unwrap();
        assert_eq!(output.status.code(), Some(1));
        let stderr = String::from_utf8_lossy(&output.stderr).into_owned();
        assert!(stderr.contains("needs a terminal"), "{}", stderr);
        assert!(output.stdout.is_empty());
    }
}

/// Without the feature, `--tui` says how to get it.
#[test]
#[cfg(not(feature = "tui"))]
fn tui_is_optional() {
    let output = std::process::Command::new(env!("CARGO_BIN_EXE_rustscan"))
        .args(["--no-config", "--tui"])
        .output()
        .unwrap();
    assert_eq!(output.status.code(), Some(2));
    let stderr = String::from_utf8_lossy(&output.stderr).into_owned();
    assert!(stderr.contains("--features tui"), "{}", stderr);
}
