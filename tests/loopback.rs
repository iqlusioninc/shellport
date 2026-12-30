//! Live, display-server-free tests using Shellport's real loopback launcher.
//! Run as a non-root user with ssh-keygen and local builds of sg and sgd.

use std::{
    env,
    io::{BufRead, BufReader},
    process::{Child, Command, Stdio},
    sync::{Arc, mpsc},
    time::{Duration, Instant},
};

use anyhow::{Context, Result, bail, ensure};
use clap::Parser;
use shellguard_client::{activity::Activity, protocol::signals::SignalParser};
use shellport::{Args, Key, Shellport};

struct Demo {
    process: Child,
    operation: String,
    reader_args: String,
    jobs_endpoint: String,
}

impl Drop for Demo {
    fn drop(&mut self) {
        // Give the launcher its normal cleanup path even on assertion failure.
        // The child owns the temporary keys and reaps its own sgd listener.
        if let Ok(None) = self.process.try_wait() {
            let _ = Command::new("/bin/kill")
                .args(["-TERM", &self.process.id().to_string()])
                .status();
        }
        let _ = self.process.wait();
    }
}

impl Demo {
    fn start(hybrid: bool, workload: &[&str]) -> Result<(Self, String)> {
        let mut cmd = Command::new(env!("CARGO_BIN_EXE_shellport-demo"));
        cmd.arg("--sgd")
            .arg(
                env::var_os("SHELLPORT_SGD")
                    .unwrap_or_else(|| "deps/shellguard/target/debug/sgd".into()),
            )
            .arg("--sg")
            .arg(
                env::var_os("SHELLPORT_SG")
                    .unwrap_or_else(|| "deps/shellguard/target/debug/sg".into()),
            )
            .args(["--seconds", "120"])
            .args(workload)
            .stdout(Stdio::piped());
        if hybrid {
            cmd.arg("--ml-kem");
        }
        let mut demo = Self {
            process: cmd.spawn()?,
            operation: String::new(),
            reader_args: String::new(),
            jobs_endpoint: String::new(),
        };
        let mut args = None;
        let reader = BufReader::new(demo.process.stdout.take().unwrap());
        for line in reader.lines() {
            let line = line?;
            if let Some(op) = line.strip_prefix("Operation ") {
                demo.operation = op.to_owned();
            }
            if let Some(reader) = line.strip_prefix("Reader: ") {
                demo.reader_args = reader.to_owned();
            }
            if let Some(endpoint) = line.strip_prefix("Jobs endpoint: ") {
                demo.jobs_endpoint = endpoint.to_owned();
            }
            if let Some(target) = line.strip_prefix(if hybrid {
                "cargo run --locked --features ml-kem -- "
            } else {
                "cargo run --locked -- "
            }) {
                args = Some(target.to_owned());
            }
            if line.starts_with("Listener stops") {
                break;
            }
        }
        Ok((
            demo,
            args.context("demo did not print a connection command")?,
        ))
    }
}

struct Client {
    app: Shellport,
    wake: mpsc::Receiver<()>,
}

impl Client {
    fn connect(target: &str, resume: bool) -> Result<Self> {
        let args = Args::try_parse_from(
            ["shellport", "-S", "lorem"]
                .into_iter()
                .chain(resume.then_some("-r"))
                .chain(target.split_ascii_whitespace()),
        )?;
        let (tx, wake) = mpsc::sync_channel(1);
        let app = Shellport::new(
            args,
            Arc::new(move || {
                let _ = tx.try_send(());
            }),
        );
        Ok(Self { app, wake })
    }

    // Wait for real notifications. Intermediate repaints can be coalesced,
    // so require progress rather than a particular PTY line or frame count.
    fn wait(&mut self, goal: &str, mut ready: impl FnMut(&Shellport) -> bool) -> Result<()> {
        let deadline = Instant::now() + Duration::from_secs(20);
        loop {
            self.wake
                .recv_timeout(
                    deadline
                        .checked_duration_since(Instant::now())
                        .context("deadline")?,
                )
                .with_context(|| format!("waiting for {goal}"))?;
            self.app.poll();
            if let Some(error) = self
                .app
                .frame()
                .rows
                .iter()
                .find(|row| row.text.starts_with("ShellGuard error."))
            {
                bail!("{}", error.text.trim_end());
            }
            if ready(&self.app) {
                return Ok(());
            }
        }
    }

    fn detach(&mut self) -> Result<()> {
        ensure!(self.app.is_live());
        self.app.key(Key::Text("]".into()), true, false, false);
        self.wait("detach receipt", |app| {
            !app.is_live()
                && app
                    .frame()
                    .rows
                    .iter()
                    .any(|row| row.text.trim_end() == "Detached. Resume with -r -S 1.")
        })
    }
}

fn counter(app: &Shellport) -> u64 {
    app.frame()
        .rows
        .iter()
        .rev()
        .find_map(|row| {
            let (value, _) = row.text.split_once(" Lorem ipsum")?;
            value.parse().ok()
        })
        .unwrap_or(0)
}

#[test]
#[ignore = "requires non-root, ssh-keygen, and sgd"]
fn hidden_terminal_reports_a_question_without_consuming_the_repaint() -> Result<()> {
    let (_demo, target) = Demo::start(false, &["--question", "--rate", "20", "--burst", "1"])?;
    let mut client = Client::connect(&target, false)?;
    client.app.set_focused(false);
    let mut parser = SignalParser::new();
    assert!(parser.feed(b"\x1b]7501;state=blocked:kind=question\x07"));
    let question = Activity::terminal(parser.signals());
    assert_ne!(question, Activity::interactive());

    // Only consume activity wakes. The first image stays pending while
    // the server continues to send the most recent statement of status.
    let deadline = Instant::now() + Duration::from_secs(20);
    while client.app.activity() != Some(question) {
        client
            .wake
            .recv_timeout(deadline.saturating_duration_since(Instant::now()))?;
        client.app.poll_activity();
    }
    assert!(!client.app.is_live());
    assert!(client.app.input_writer().is_none());

    client.app.set_focused(true);
    client.app.poll();
    if counter(&client.app) == 0 {
        client.wait("visible terminal", |app| counter(app) > 0)?;
    }
    assert_eq!(client.app.activity(), Some(question));
    client.detach()?;
    assert_eq!(client.app.activity(), None);
    Ok(())
}

#[test]
#[ignore = "requires non-root, ssh-keygen, and sgd"]
fn new_tab_leaves_the_original_listener_attached() -> Result<()> {
    let (_demo, target) = Demo::start(false, &["--rate", "30", "--burst", "1"])?;
    let args = Args::try_parse_from(
        ["shellport", "--tailscale", "/nonexistent"]
            .into_iter()
            .chain(target.split_ascii_whitespace()),
    )?;
    let host = args.target().context("missing listener")?.to_owned();
    let (tx, wake) = mpsc::sync_channel(1);
    let mut first = Client {
        app: Shellport::new(
            args,
            Arc::new(move || {
                let _ = tx.try_send(());
            }),
        ),
        wake,
    };
    first.wait("first attachment", |app| counter(app) > 0)?;
    ensure!(first.app.tab_host() == Some("localhost"));
    let before = counter(&first.app);
    let mut extra = first.app.new_tab();
    ensure!(extra.can_close() && extra.tab_host().is_none() && !first.app.can_close());
    // Use the same direct-entry keys as the local picker. The original
    // pane is hidden, so its latest image is deliberately left unread.
    extra.key(Key::Text("l".into()), true, false, false);
    extra.key(Key::Text(host), false, false, false);
    extra.key(Key::Enter, false, false, false);
    ensure!(!extra.can_close());
    let deadline = Instant::now() + Duration::from_secs(5);
    while !extra.poll() {
        ensure!(Instant::now() < deadline, "waiting for local notice");
        std::thread::sleep(Duration::from_millis(5));
    }
    ensure!(
        extra.can_close()
            && extra.tab_host().is_none()
            && extra
                .frame()
                .rows
                .iter()
                .any(|r| r.text.contains("Another tab is already using this address"))
    );
    first.wait("continued output", |app| counter(app) > before)?;
    ensure!(first.app.tab_host() == Some("localhost"));
    first.detach()?;
    ensure!(first.app.tab_host().is_none());
    Ok(())
}

#[test]
#[ignore = "requires non-root, ssh-keygen, and sgd (SHELLPORT_SGD overrides the local build)"]
fn scrolling_resize_detach_and_resume() -> Result<()> {
    let (_demo, target) = Demo::start(false, &["--rate", "120", "--burst", "1"])?;
    let mut client = Client::connect(&target, false)?;
    client.wait("scrolling output", |app| app.is_live() && counter(app) > 36)?;
    let before = counter(&client.app);
    client.app.resize(96, 24);
    client.wait("resized image", |app| {
        app.frame().cols == 96 && app.frame().rows.len() == 24 && counter(app) > before
    })?;
    let last = counter(&client.app);
    client.detach()?;
    drop(client);

    let mut resumed = Client::connect(&target, true)?;
    resumed.wait("same running generator", |app| {
        app.is_live() && counter(app) > last
    })?;
    // A real key must reach the foreground PTY after reattachment.
    // Ctrl-C interrupts the generator and closes this shell.
    resumed.app.key(Key::Text("c".into()), true, false, false);
    resumed.wait("generator exit", |app| {
        !app.is_live()
            && app
                .frame()
                .rows
                .iter()
                .any(|row| row.text.starts_with("Shell closed."))
    })
}

#[test]
#[ignore = "requires non-root, ssh-keygen, and sgd (SHELLPORT_SGD overrides the local build)"]
fn scrollback_survives_reattachment_with_a_different_viewer_limit() -> Result<()> {
    // One burst followed by 64 seconds of silence. The 36-row grid has
    // lines 30..=64 plus one blank row. A history request must wake the
    // driver without another repaint or a keystroke.
    let (_demo, target) = Demo::start(
        false,
        &["--scrollback-lines", "24", "--rate", "1", "--burst", "64"],
    )?;
    for (resume, depth) in [(false, 12), (true, 24)] {
        // A narrow first viewer must leave all 24 retained rows available
        // to a later attachment. Both viewers start at the same live grid.
        let limit = if resume { 48 } else { 12 };
        let mut client = Client::connect(&format!("--scrollback-lines {limit} {target}"), resume)?;
        client.wait("live grid and history bounds", |app| {
            counter(app) == 64 && app.scrollback_available() == depth
        })?;
        assert_eq!(client.app.scrollback_offset(), 0);
        let live = client.app.frame().clone();
        assert!(live.rows[0].text.starts_with("0000000030 Lorem ipsum"));

        client.app.scrollback_to(depth);
        client.wait("history page", |app| app.scrollback_offset() == depth)?;
        let view = client.app.frame();
        assert_eq!(view.cursor, None);
        for (index, row) in view.rows.iter().enumerate() {
            let line = 30 - usize::from(depth) + index;
            assert!(row.text.starts_with(&format!("{line:010} Lorem ipsum")));
        }

        // Returning to live must neither mutate the grid nor echo input.
        client.app.scrollback_to(0);
        assert_eq!(client.app.frame().rows, live.rows);
        assert_eq!(client.app.frame().cursor, live.cursor);
        client.detach()?;
        assert_eq!(client.app.scrollback_available(), 0);
        assert_eq!(client.app.scrollback_offset(), 0);
    }
    Ok(())
}

#[test]
#[ignore = "requires non-root, ssh-keygen, and sgd (SHELLPORT_SGD overrides the local build)"]
fn resize_without_a_new_repaint() -> Result<()> {
    // After the first write, the generator sleeps for 32 seconds, longer
    // than the wait deadline. Grow only the height to keep the serialized
    // bytes identical. The ACK must wake the pane even with Current.
    let (_demo, target) = Demo::start(false, &["--sparse", "--rate", "1", "--burst", "32"])?;
    let mut client = Client::connect(&target, false)?;
    client.wait("first burst", |app| app.is_live() && counter(app) == 32)?;
    let first = client.app.frame().rows[0].clone();
    assert!(!client.app.resize(120, 42));
    assert_eq!(client.app.frame().rows.len(), 36);
    client.wait("resize ACK on an idle screen", |app| {
        app.is_live() && app.frame().cols == 120 && app.frame().rows.len() == 42
    })?;
    assert_eq!(counter(&client.app), 32);
    assert!(Arc::ptr_eq(&first, &client.app.frame().rows[0]));
    client.detach()
}

#[test]
#[ignore = "requires non-root, ssh-keygen, and sgd (SHELLPORT_SGD overrides the local build)"]
fn clipboard_read_cannot_be_overtaken_by_enter() -> Result<()> {
    // The PTY echoes input while the generator is asleep. Deliver the
    // clipboard replies in reverse order and check the line at the server.
    let (_demo, target) = Demo::start(false, &["--sparse", "--rate", "1", "--burst", "32"])?;
    let mut client = Client::connect(&target, false)?;
    client.wait("first burst", |app| app.is_live() && counter(app) == 32)?;
    // The old clipboard callback arrives after the pane has been selected
    // again. The server must see only the two new fragments, in queue order.
    let stale = client.app.begin_paste().unwrap();
    client
        .app
        .key(Key::Text("old-typeahead".into()), false, false, false);
    client.app.set_window_focus(true, None, 0);
    client.app.set_window_focus(false, Some(0), 0);
    assert!(client.app.input_writer().is_none());
    assert!(client.app.detach_handle().is_none());
    assert!(client.app.begin_paste().is_none());
    client.app.set_window_focus(true, Some(0), 0);
    let first = client.app.begin_paste().unwrap();
    let second = client.app.begin_paste().unwrap();
    assert!(!client.app.finish_paste(stale, "stale"));
    client.app.key(Key::Enter, false, false, false);
    client.app.finish_paste(second, "second");
    client.app.finish_paste(first, "first-");
    client.wait("ordered PTY echo", |app| {
        app.frame().rows[0].text.starts_with("first-second") && app.frame().cursor == Some((0, 1))
    })?;
    client.detach()
}

#[test]
#[ignore = "requires non-root, ssh-keygen, and sgd (SHELLPORT_SGD overrides the local build)"]
fn sparse_update_retains_unchanged_rows() -> Result<()> {
    sparse(false)
}

#[cfg(feature = "ml-kem")]
#[test]
#[ignore = "requires an sgd built with --features ml-kem"]
fn hybrid_sparse_update() -> Result<()> {
    sparse(true)
}

fn sparse(hybrid: bool) -> Result<()> {
    let (_demo, target) = Demo::start(hybrid, &["--sparse", "--rate", "120", "--burst", "1"])?;
    let mut client = Client::connect(&target, false)?;
    client.wait("first sparse update", |app| {
        app.is_live() && counter(app) > 0
    })?;
    let before = client.app.frame().rows.clone();
    let first = counter(&client.app);
    client.wait("later sparse update", |app| counter(app) > first)?;
    let after = &client.app.frame().rows;
    assert_eq!(before.len(), after.len());
    assert!(before.len() > 1);
    assert!(!Arc::ptr_eq(&before[0], &after[0]));
    for (old, new) in before[1..].iter().zip(&after[1..]) {
        assert!(Arc::ptr_eq(old, new));
    }
    client.detach()
}

#[test]
#[ignore = "requires non-root, ssh-keygen, SHELLPORT_SGD and SHELLPORT_SG"]
fn inspect_without_collecting_or_replacing_the_terminal() -> Result<()> {
    let (demo, target) = Demo::start(false, &["--jobs", "--burst", "1", "--rate", "20"])?;
    let parse = |s: &str| {
        Args::try_parse_from(std::iter::once("shellport").chain(s.split_ascii_whitespace()))
    };
    let mut args = parse(&target)?;
    let (host, id, reader) = args.take_inspection().context("missing job")?;
    ensure!(!reader);
    let (tx, wake) = mpsc::sync_channel(1);
    let mut terminal = Client {
        app: Shellport::new(
            args.clone(),
            Arc::new(move || {
                let _ = tx.try_send(());
            }),
        ),
        wake,
    };
    terminal.wait("initial terminal", |p| counter(p) > 0)?;
    let first = counter(&terminal.app);
    let query =
        |opts: &Args, shell: Option<&Shellport>, target: &str, reference: &str, reader: bool| {
            let (tx, rx) = mpsc::sync_channel(1);
            let endpoint = opts.jobs_at(shell, target.into())?;
            let wake = Arc::new(move || {
                let _ = tx.try_send(());
            });
            let pending = if reader {
                endpoint
                    .status(reference.parse().map_err(anyhow::Error::msg)?)?
                    .refresh(wake)?
            } else if reference.len() == 64 {
                endpoint
                    .lookup(reference.parse().map_err(anyhow::Error::msg)?)?
                    .refresh(wake)?
            } else {
                endpoint
                    .inspect(reference.parse().map_err(anyhow::Error::msg)?)?
                    .refresh(wake)?
            };
            rx.recv_timeout(Duration::from_secs(35))?;
            pending.poll().context("missing inspection result")?
        };
    // Even a query without a pane handle shares this launch's reservation.
    // A server denial would be too late to protect the existing attachment.
    let endpoint = args.target().unwrap();
    for pane in [None, Some(&terminal.app)] {
        let error = query(&args, pane, endpoint, &id, false)
            .err()
            .context("duplicate route")?;
        ensure!(error.to_string().contains("already in use"));
    }
    let read = |opts: &Args, target: &str, reference: &str, reader: bool| {
        query(opts, Some(&terminal.app), target, reference, reader)
    };
    let original = read(&args, &host, &id, false)?;
    assert_eq!(original.job.to_string(), id);
    assert_eq!(original.state, "In progress");
    let streams = original.streams.unwrap();
    for stream in &streams {
        assert_eq!((stream.first, stream.sent), (0, 0));
    }

    // A --status invocation with the owner's key must still refuse an
    // owner request, even if a caller passes the wrong profile to start().
    let pairing = target.split_once(endpoint).context("missing pairing")?.0;
    let mut restricted = parse(&format!("{pairing}--status {id} {host}"))?;
    restricted
        .take_inspection()
        .context("missing restricted launch")?;
    let error = read(&restricted, &host, &id, false)
        .err()
        .context("owner data released")?;
    ensure!(error.to_string().contains("Status reader"));

    // Status must succeed even without any owner credentials at the
    // selected key path. A full inspect using that key must be denied.
    let mut reader_args = parse(&demo.reader_args)?;
    let (route, job, reader) = reader_args.take_inspection().context("missing reader")?;
    assert!(reader && reader_args.target().is_none());
    let summary = read(&reader_args, &route, &job, true)?;
    assert_eq!(summary.state, "Dispatch possible");
    assert_eq!(
        summary.activity(),
        Activity::reader(shellguard_protocol::jobs::Summary::DispatchPossible)
    );
    assert!(summary.streams.is_none());
    // Independently exercise server denial with the reader's credentials
    // in an unrestricted invocation, so a local check cannot mask a bug.
    let reader_key = parse(&demo.reader_args.replace("--status", "--inspect"))?;
    let denial = read(&reader_key, &route, &job, false)
        .err()
        .context("reader got owner data")?;
    ensure!(denial.to_string() == "Access denied", "{denial}");

    // A local owner can lend a summary handle without retaining an
    // inspector in the recipient. Only the server's reader credential
    // can satisfy it. The owner credential must never trigger a retry
    // with Inspect, which would otherwise succeed on this job.
    let attenuated = |opts: &Args| {
        let handle = opts
            .jobs_at(Some(&terminal.app), host.clone())?
            .inspect(original.job)?
            .status()?;
        let (tx, rx) = mpsc::sync_channel(1);
        let pending = handle.refresh(Arc::new(move || {
            let _ = tx.try_send(());
        }))?;
        rx.recv_timeout(Duration::from_secs(35))?;
        pending.poll().context("missing attenuated result")?
    };
    let rejection = attenuated(&args).err().context("owner fallback")?;
    ensure!(rejection.to_string() == "Access denied", "{rejection}");
    let limited = attenuated(&reader_key)?;
    assert_eq!(limited.job, original.job);
    assert_eq!(limited.state, summary.state);
    assert!(limited.streams.is_none());

    // Recover the reference from an operation. The command still owns
    // the entire buffered prefix after the independent exchanges.
    let result = read(&args, &host, &demo.operation, false)?;
    assert_eq!(result.job, original.job);
    let latest = result.streams.unwrap();
    for (after, before) in latest.iter().zip(&streams) {
        assert_eq!((after.first, after.sent), (0, 0));
        assert!(after.end >= before.end);
    }
    terminal.wait("terminal progress", |p| counter(p) > first)?;
    terminal.detach()
}

#[test]
#[ignore = "requires non-root, ssh-keygen, SHELLPORT_SGD and SHELLPORT_SG"]
fn observer_rejects_credential_substitution() -> Result<()> {
    use shellport::observe::State;

    let (_demo, target) = Demo::start(false, &["--jobs", "--watch"])?;
    let arg = |name: &str| {
        let mut words = target.split_ascii_whitespace();
        words.find(|&s| s == name)?;
        words.next()
    };
    let dir = arg("--config-dir").context("missing pairing")?;
    let host = arg("--jobs-endpoint").context("missing endpoint")?;
    let key = arg("--observer-identity").context("missing viewer")?;
    let job = arg("--observe").context("missing job")?;
    let rejected = |mut args: Args, expected: &str| -> Result<()> {
        let handle = args.take_observer().context("missing observer")?;
        let (tx, rx) = mpsc::sync_channel(1);
        let reader = handle.start(Arc::new(move || {
            let _ = tx.try_send(());
        }))?;
        let until = Instant::now() + Duration::from_secs(15);
        loop {
            rx.recv_timeout(until.saturating_duration_since(Instant::now()))?;
            let Some(s) = reader.poll() else { continue };
            ensure!(
                s.stdout.is_empty() && s.stderr.is_empty(),
                "unexpected disclosure"
            );
            match s.state {
                State::Connecting => (),
                State::Failed(error) if error.contains(expected) => return Ok(()),
                state => bail!("expected local rejection, got {state:?}"),
            }
        }
    };

    // There is a valid default next to the observer key. Ignoring this
    // explicit override would disclose real output from the live command.
    rejected(
        Args::try_parse_from([
            "shellport",
            "--config-dir",
            dir,
            "--observe",
            job,
            "--observer-identity",
            key,
            "--certificate",
            &format!("{dir}/missing-cert.pub"),
            host,
        ])?,
        "read OpenSSH user certificate",
    )?;

    // Different files and certificates, same public subject. Use a
    // disposable fixture key as issuer. Only the jobs listener is contacted
    // if this check regresses, and it would accept the observer certificate.
    let copy = format!("{dir}/another");
    for suffix in ["", ".pub"] {
        std::fs::copy(format!("{key}{suffix}"), format!("{copy}{suffix}"))?;
    }
    let issued = Command::new("ssh-keygen")
        .current_dir(dir)
        .args([
            "-q",
            "-s",
            "id_ed25519",
            "-I",
            "shellport-copy",
            "-n",
            "shell",
            "another.pub",
        ])
        .stdin(Stdio::null())
        .status()?;
    ensure!(issued.success(), "could not certify the copied test key");
    // This directory has no tailscale.authkey. Local role separation
    // must reject the credentials before even reading an enrollment key.
    #[cfg(feature = "tailscale")]
    rejected(
        Args::try_parse_from([
            "shellport",
            "--embedded-tailscale",
            "--config-dir",
            dir,
            "--observe",
            job,
            "--observer-identity",
            key,
            "--jobs-endpoint",
            "jobs:51822",
            "-i",
            &copy,
            "terminal",
        ])?,
        "different SSH keys",
    )?;
    rejected(
        Args::try_parse_from([
            "shellport",
            "--config-dir",
            dir,
            "--observe",
            job,
            "--observer-identity",
            key,
            "--jobs-endpoint",
            host,
            "-i",
            &copy,
            "terminal",
        ])?,
        "different SSH keys",
    )
}

#[test]
#[ignore = "requires non-root, ssh-keygen, SHELLPORT_SGD and SHELLPORT_SG"]
fn observer_reads_both_streams_without_consuming_owner_output() -> Result<()> {
    use shellport::observe::State;

    let (_demo, target) = Demo::start(
        false,
        &["--jobs", "--watch", "--rate", "20", "--burst", "1"],
    )?;
    let mut args =
        Args::try_parse_from(std::iter::once("shellport").chain(target.split_ascii_whitespace()))?;
    let job = args.take_observer().context("missing observer")?;
    let (tx, wake) = mpsc::sync_channel(1);
    let mut terminal = Client {
        app: Shellport::new(
            args.clone(),
            Arc::new(move || {
                let _ = tx.try_send(());
            }),
        ),
        wake,
    };
    let (tx, rx) = mpsc::sync_channel(1);
    let mut reader = job.start(Arc::new(move || {
        let _ = tx.try_send(());
    }))?;
    terminal.wait("initial terminal", |p| counter(p) > 0)?;
    let first = counter(&terminal.app);
    let deadline = Instant::now() + Duration::from_secs(30);
    let offsets = loop {
        rx.recv_timeout(deadline.saturating_duration_since(Instant::now()))?;
        let Some(s) = reader.poll() else { continue };
        ensure!(
            matches!(s.state, State::Connecting | State::Live),
            "{:?}",
            s.state
        );
        if s.stdout.contains("block ") && s.stderr.contains("checkpoint ") {
            assert!(!s.stdout.contains("checkpoint ") && !s.stderr.contains("block "));
            break s.offsets;
        }
    };
    assert!(reader.resume().is_err());

    // Both roles share this window's route reservations. An owner cannot
    // displace the viewer with another login, even from a different pane.
    let inspect = args
        .jobs_at(Some(&terminal.app), job.endpoint().into())?
        .inspect(job.job())?;
    let query = || {
        let (tx, rx) = mpsc::sync_channel(1);
        let pending = inspect.refresh(Arc::new(move || {
            let _ = tx.try_send(());
        }))?;
        rx.recv_timeout(Duration::from_secs(20))?;
        pending.poll().context("missing owner inspection")?
    };
    let error = query().err().context("displaced observer")?;
    ensure!(error.to_string().contains("already in use"), "{error}");
    reader.stop();
    assert_eq!(reader.poll().unwrap().state, State::Stopped);

    // Local stop is immediate. Let Leave retire its route before retrying.
    let deadline = Instant::now() + Duration::from_secs(5);
    let result = loop {
        match query() {
            Err(error)
                if error.to_string().contains("already in use") && Instant::now() < deadline =>
            {
                std::thread::sleep(Duration::from_millis(20));
            }
            value => break value?,
        }
    };
    assert_eq!(result.job, job.job());
    for (stream, seen) in result.streams.unwrap().iter().zip(offsets) {
        assert_eq!((stream.first, stream.sent), (0, 0));
        assert!(stream.end >= seen && seen > 0);
    }
    assert!(reader.poll().is_none());
    terminal.wait("continued terminal output", |p| counter(p) > first)?;
    terminal.detach()
}

#[test]
#[ignore = "requires non-root, ssh-keygen, and sgd"]
fn find_fetches_multiple_pages_without_moving_the_live_grid() -> Result<()> {
    let (_demo, target) = Demo::start(
        false,
        &["--scrollback-lines", "128", "--rate", "1", "--burst", "160"],
    )?;
    let mut client = Client::connect(&target, false)?;
    client.wait("all rows", |app| {
        counter(app) == 160 && app.scrollback_available() == 125
    })?;
    let mut search = client.app.snapshot(true);
    client.wait("complete search window", |_| search.refresh())?;
    assert!(search.current());
    assert!(!search.loading());
    let doc = search.frame();
    assert_eq!(doc.find("Lorem ipsum").len(), 160);
    let first = doc.find("0000000001 Lorem")[0];
    assert_eq!(doc.selected_text(first), "0000000001 Lorem");
    assert_eq!(client.app.scrollback_offset(), 0);
    assert_eq!(counter(&client.app), 160);
    client.detach()?;
    assert!(!search.current());
    Ok(())
}

#[cfg(feature = "tailscale")]
#[test]
fn embedded_picker_never_starts_cli_discovery() -> Result<()> {
    let args = Args::try_parse_from(["shellport", "--embedded-tailscale"])?;
    let first = Shellport::new(args, Arc::new(|| {}));
    for mut pane in [first.new_tab(), first] {
        assert_eq!(pane.window_title(), "Shellport - Embedded Tailscale");
        assert!(pane.ready_to_capture());
        assert!(
            pane.frame()
                .rows
                .iter()
                .any(|row| row.text.contains("experimental"))
        );
        assert!(pane.can_close() && pane.selected_peer().is_none());
        assert!(!pane.key(Key::Enter, false, false, false));
        assert!(pane.key(Key::Text("demo@peer.invalid".into()), false, false, false));
        assert!(pane.key(Key::Escape, false, false, false));
        assert!(!pane.key(Key::Enter, false, false, false));
        assert!(pane.key(Key::Function(5), false, false, false));
        assert_eq!(pane.window_title(), "Shellport - Embedded Tailscale");
        assert!(pane.can_close() && pane.activity().is_none());
    }
    Ok(())
}

#[cfg(feature = "tailscale")]
#[test]
#[ignore = "requires non-root, ssh-keygen, and sgd"]
fn missing_embedded_key_stays_on_the_selected_transport() -> Result<()> {
    // The fixture has a real ShellGuard pairing and no Tailscale credentials.
    // This exercises SDK startup without contacting the control plane.
    let (_demo, target) = Demo::start(false, &[])?;
    let (pairing, _) = target.rsplit_once(' ').context("missing demo listener")?;
    let mut client = Client::connect(
        &format!("--embedded-tailscale {pairing} demo@peer.invalid"),
        false,
    )?;
    let error = client
        .wait("enrollment refusal", Shellport::is_live)
        .err()
        .context("unexpected shell attachment")?;
    ensure!(
        error.to_string().contains("open tailscale.authkey"),
        "{error}"
    );
    assert!(client.app.can_close());
    assert!(client.app.key(Key::Enter, false, false, false));
    assert_eq!(client.app.window_title(), "Shellport - Embedded Tailscale");
    Ok(())
}

#[test]
#[ignore = "requires non-root, ssh-keygen, and sgd"]
fn review_submit_and_lookup_one_command() -> Result<()> {
    use std::{fs, path::Path};
    let (demo, target) = Demo::start(false, &["--empty-jobs"])?;
    let args =
        Args::try_parse_from(std::iter::once("shellport").chain(target.split_ascii_whitespace()))?;
    let endpoint = || args.jobs_at(None, demo.jobs_endpoint.clone());
    let review = || {
        endpoint()?.command(
            "literal",
            &["/bin/echo".into(), "two words".into(), "".into()],
            30,
        )
    };
    let wake = || {
        let (tx, rx) = mpsc::sync_channel(1);
        (
            Arc::new(move || {
                let _ = tx.try_send(());
            }),
            rx,
        )
    };
    let timeout = Duration::from_secs(25);

    // Replacing the peer file after review must fail locally, even with
    // the original owner certificate and a syntactically valid public key.
    let choice = review()?;
    let dir = Path::new(choice.config_dir());
    let pin = dir.join("peer.pub");
    let original = fs::read(&pin)?;
    fs::write(&pin, fs::read(dir.join("public.key"))?)?;
    let (notify, rx) = wake();
    let mut changed = choice.submit(notify, |_| bail!("unexpected window"))?;
    rx.recv_timeout(timeout)?;
    fs::write(&pin, original)?;
    let error = changed.poll().context("missing result")?.unwrap_err();
    ensure!(
        error
            .to_string()
            .contains("Pairing or command credentials changed")
    );
    ensure!(changed.operation().is_none() && changed.poll().is_none());

    // The listener permits only one operation. Failing to save the ID
    // must leave that slot free for the independently approved request.
    let (notify, rx) = wake();
    let mut failed = review()?.submit(notify, |_| bail!("journal unavailable"))?;
    rx.recv_timeout(timeout)?;
    let error = failed.poll().context("missing record error")?.unwrap_err();
    ensure!(error.to_string().contains("No reservation sent"));
    ensure!(format!("{error:#}").contains("journal unavailable"));
    ensure!(failed.operation().is_none() && failed.poll().is_none());

    let choice = review()?;
    assert_eq!(choice.argv(), ["/bin/echo", "two words", ""]);
    assert_eq!(choice.host(), demo.jobs_endpoint);
    let temp = tempfile::tempdir()?;
    let store = shellport::recipes::Store::at(temp.path().canonicalize()?.join("local"));
    let disk = store.clone();
    let destination = choice.destination();
    let (notify, rx) = wake();
    let mut pending = choice.submit(notify, move |op| disk.begin(&destination, op))?;
    rx.recv_timeout(timeout)?;
    let job = pending.poll().context("missing dispatch receipt")??;
    // Reopen the unconfirmed receipt as if the app had lost the reply.
    let entry = store.journal()?.pop().context("missing operation")?;
    let operation = entry.operation;
    assert_eq!(pending.operation(), Some(operation));
    ensure!(pending.poll().is_none());

    // Even the first request from a new window must check the recorded
    // keys. In each case change exactly one identity after opening.
    let (_other, target) = Demo::start(false, &["--empty-jobs"])?;
    let other =
        Args::try_parse_from(std::iter::once("shellport").chain(target.split_ascii_whitespace()))?;
    let other_choice =
        other
            .jobs_at(None, demo.jobs_endpoint.clone())?
            .command("test", &["true".into()], 30)?;
    let original = review()?;
    ensure!(original.peer() != other_choice.peer() && original.subject() != other_choice.subject());
    for (profile, directory) in [
        (&args, original.config_dir()),
        (&other, other_choice.config_dir()),
    ] {
        let recovery = entry.recovery(profile)?;
        let pin = Path::new(directory).join("peer.pub");
        let restore = fs::read(&pin)?;
        let replacement = if directory == original.config_dir() {
            other_choice.config_dir()
        } else {
            original.config_dir()
        };
        fs::write(&pin, fs::read(Path::new(replacement).join("peer.pub"))?)?;
        let (notify, rx) = wake();
        let rejected = recovery.refresh(notify)?;
        rx.recv_timeout(timeout)?;
        fs::write(&pin, restore)?;
        let result = rejected.poll().context("missing recovery result")?;
        let error = result
            .err()
            .context("recovered with a different identity")?;
        ensure!(error.to_string().contains("Journal pairing"), "{error:#}");
    }

    let (notify, rx) = wake();
    let inspection = entry.recovery(&args)?.refresh(notify)?;
    rx.recv_timeout(timeout)?;
    let result = inspection.poll().context("missing lookup receipt")??;
    assert_eq!(result.job, job);
    // Start can be acknowledged before the first worker report.
    ensure!(result.streams.is_some() || result.state == "Dispatch possible");
    store.update(operation, job, shellport::recipes::Outcome::Started)?;
    let confirmed = store.journal()?.pop().context("missing start receipt")?;
    let (notify, rx) = wake();
    let inspection = confirmed.recovery(&args)?.refresh(notify)?;
    rx.recv_timeout(timeout)?;
    assert_eq!(inspection.poll().context("missing inspection")??.job, job);
    Ok(())
}
