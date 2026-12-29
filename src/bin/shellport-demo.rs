//! A disposable loopback ShellGuard listener. Its PTY starts a text generator
//! in this binary, so the workload crosses the same server emulator, delta
//! encoder, UDP socket, and authentication path as an interactive shell.

use std::{
    env, fs,
    io::{self, BufRead, BufReader, Write},
    net::{Ipv4Addr, SocketAddrV4},
    os::unix::fs::PermissionsExt,
    path::{Path, PathBuf},
    process::{Child, Command, Stdio},
    sync::{
        atomic::{AtomicBool, Ordering},
        mpsc,
    },
    thread,
    time::{Duration, Instant},
};

use anyhow::{Context, Result, ensure};
use clap::Parser;
use serde::{Deserialize, Serialize};
use shellguard_protocol::{account, history::MAX_LINES, keys};
use signal_hook::consts::{SIGHUP, SIGINT, SIGTERM};

#[derive(Parser)]
#[command(about = "Serve a temporary Shellport scrolling demo on 127.0.0.1")]
struct Args {
    /// Path to the ShellGuard server.
    #[arg(long, env = "SHELLPORT_SGD", default_value = "sgd")]
    sgd: PathBuf,
    /// Also start a dedicated jobs listener and a bounded sample command.
    #[arg(long)]
    jobs: bool,
    /// Start an empty jobs listener for one reviewed command from Shellport.
    #[arg(long, conflicts_with = "jobs")]
    empty_jobs: bool,
    /// Open a shell and a separate, read-only view of the sample output.
    #[arg(long, requires = "jobs")]
    watch: bool,
    /// Review a single sample download beside the scrolling shell.
    #[cfg(feature = "network")]
    #[arg(long, conflicts_with_all = ["jobs", "empty_jobs"])]
    network: bool,
    /// Client used only to submit the disposable sample.
    #[arg(long, env = "SHELLPORT_SG", default_value = "sg")]
    sg: PathBuf,
    /// Open the sibling Shellport binary. Stop both listeners on window close.
    #[arg(long)]
    launch: bool,
    /// Use a hybrid-enabled sgd and print a matching client command.
    #[arg(long)]
    ml_kem: bool,
    /// UDP port. By default the OS assigns a free port.
    #[arg(long, default_value_t = 0)]
    port: u16,
    /// Retain primary-screen rows on the shell listener for scrollback tests.
    #[arg(long, value_parser = clap::value_parser!(u16).range(0..=i64::from(MAX_LINES)))]
    scrollback_lines: Option<u16>,
    /// Listener lifetime in seconds, including time spent waiting for login.
    #[arg(long, default_value_t = 600, value_parser = clap::value_parser!(u32).range(1..=600))]
    seconds: u32,
    #[command(flatten)]
    workload: Workload,
}

#[derive(clap::Args, Serialize, Deserialize)]
struct Workload {
    /// Target lines per second at the PTY, before display updates coalesce.
    #[arg(long, default_value_t = 4000, value_parser = clap::value_parser!(u32).range(1..=1_000_000))]
    rate: u32,
    /// Lines per write. Reduce to one for low rates.
    #[arg(long, default_value_t = 32, value_parser = clap::value_parser!(u32).range(1..=4096))]
    burst: u32,
    /// Overwrite a single line instead of scrolling.
    #[arg(long)]
    sparse: bool,
    /// Report a pending question in the terminal's activity row.
    #[arg(long)]
    question: bool,
}

fn generate() -> Result<()> {
    // sgd deliberately clears the environment and changes into the private
    // demo home before starting this binary with the interactive -i flag.
    let work: Workload = serde_json::from_slice(&fs::read("workload.json")?)?;
    let mut out = io::stdout().lock();
    if work.question {
        // Only the PTY emits this advisory signal. The independent sample
        // job and the local window have no knowledge of the generator.
        out.write_all(b"\x1b]7501;state=blocked:kind=question\x07")?;
    }
    let mut batch = String::new();
    let mut count = 0u64;
    let start = Instant::now();
    loop {
        batch.clear();
        for _ in 0..work.burst {
            use std::fmt::Write;
            count += 1;
            write!(
                batch,
                "{count:010} Lorem ipsum dolor sit amet, consectetur adipiscing elit."
            )?;
            batch.push(if work.sparse { '\r' } else { '\n' });
        }
        out.write_all(batch.as_bytes())?;
        out.flush()?;

        // An absolute schedule includes time spent blocked on the PTY.
        // A relative sleep after each write would drift at high rates.
        let due = Duration::from_secs_f64(count as f64 / f64::from(work.rate));
        if let Some(delay) = due.checked_sub(start.elapsed()) {
            thread::sleep(delay);
        }
    }
}

fn keygen(dir: &Path, args: &[&str]) -> Result<()> {
    let status = Command::new("ssh-keygen")
        .current_dir(dir)
        .arg("-q")
        .args(args)
        .stdin(Stdio::null())
        .status()
        .context("install OpenSSH ssh-keygen for the demo credentials")?;
    ensure!(status.success(), "ssh-keygen failed with {status}");
    Ok(())
}

fn pair(client: &Path, host: &Path, readers: bool) -> Result<()> {
    for (dir, key) in [(client, "id_ed25519"), (host, "user_ca")] {
        keys::init(dir)?;
        keygen(dir, &["-t", "ed25519", "-N", "", "-f", key])?;
    }
    fs::copy(client.join("public.key"), host.join("peer.pub"))?;
    fs::copy(host.join("public.key"), client.join("peer.pub"))?;
    keygen(
        client,
        &[
            "-s",
            "../host/user_ca",
            "-I",
            "shellport-demo",
            "-n",
            &account()?,
            "-O",
            "clear",
            "-O",
            "permit-pty",
            "-V",
            "-1m:+11m",
            "id_ed25519.pub",
        ],
    )?;
    if readers {
        // A lifecycle query and a live output stream require different
        // principals. The fixture exercises both with independent keys.
        for (file, role) in [("reader", "status"), ("observer", "observe")] {
            keygen(client, &["-t", "ed25519", "-N", "", "-f", file])?;
            keygen(
                client,
                &[
                    "-s",
                    "../host/user_ca",
                    "-I",
                    &format!("shellport-{role}"),
                    "-n",
                    &format!("shellguard-{role}:{}", account()?),
                    "-O",
                    "clear",
                    "-V",
                    "-1m:+11m",
                    &format!("{file}.pub"),
                ],
            )?;
        }
    }
    fs::remove_file(host.join("user_ca"))?;
    Ok(())
}

struct Listener(Child);

impl Drop for Listener {
    fn drop(&mut self) {
        let _ = self.0.kill();
        let _ = self.0.wait();
    }
}

fn start(args: &Args, host: &Path, client: &Path, jobs: bool) -> Result<(Listener, SocketAddrV4)> {
    let mut command = Command::new(&args.sgd);
    if jobs {
        let pin = |file| -> Result<String> {
            let key = Command::new("ssh-keygen")
                .current_dir(client)
                .args(["-E", "sha256", "-lf", file])
                .output()?;
            ensure!(key.status.success(), "cannot fingerprint demo key");
            Ok(str::from_utf8(&key.stdout)?
                .split_whitespace()
                .nth(1)
                .context("missing fingerprint")?
                .to_owned())
        };
        command.args(["--jobs", "--job-owner", &pin("id_ed25519.pub")?]);
        if args.jobs {
            command.args([
                "--status-reader",
                &pin("reader.pub")?,
                "--status-seconds",
                "600",
                "--output-observer",
                &pin("observer.pub")?,
                "--observe-seconds",
                "600",
            ]);
        }
    } else if let Some(lines) = args.scrollback_lines {
        command.arg("--scrollback-lines").arg(lines.to_string());
    }
    let server = Listener(
        command
            .args(args.ml_kem.then_some("--ml-kem"))
            .arg("--config-dir")
            .arg(host)
            .arg("--listen")
            .arg(
                SocketAddrV4::new(Ipv4Addr::LOCALHOST, if jobs { 0 } else { args.port })
                    .to_string(),
            )
            .env("HOME", host)
            .env("SHELL", env::current_exe()?)
            .stdin(Stdio::null())
            .stderr(Stdio::piped())
            .spawn()
            .context("start sgd (use --sgd PATH to select a local build)")?,
    );

    bound(server, "Listening on ")
}

fn bound(mut server: Listener, prefix: &'static str) -> Result<(Listener, SocketAddrV4)> {
    // Ask sgd for the actual bound address instead of guessing an unused
    // port. Continue draining the pipe for diagnostics after startup.
    let logs = server.0.stderr.take().context("missing sgd stderr")?;
    let (tx, rx) = mpsc::channel();
    thread::spawn(move || {
        for line in BufReader::new(logs).lines().map_while(Result::ok) {
            eprintln!("{line}");
            if let Some(endpoint) = line
                .strip_prefix(prefix)
                .and_then(|rest| rest.split_whitespace().next())
                .and_then(|s| s.parse::<SocketAddrV4>().ok())
            {
                let _ = tx.send(endpoint);
            }
        }
    });
    let endpoint = rx
        .recv_timeout(Duration::from_secs(5))
        .context("waiting for sgd")?;
    ensure!(endpoint.ip().is_loopback(), "expected a loopback address");
    Ok((server, endpoint))
}

/// Use a fresh device pair and a certificate with only the download
/// extension. Keep all paths under the temporary root for the whole run.
#[cfg(feature = "network")]
fn download(args: &Args, root: &Path, target: &mut String) -> Result<Listener> {
    let client = root.join("receiver");
    let server = root.join("sender");
    keys::init(&client)?;
    keys::init(&server)?;
    fs::copy(client.join("public.key"), server.join("peer.pub"))?;
    fs::copy(server.join("public.key"), client.join("peer.pub"))?;
    keygen(&server, &["-t", "ed25519", "-N", "", "-f", "ca"])?;
    keygen(&client, &["-t", "ed25519", "-N", "", "-f", "read"])?;
    keygen(
        &client,
        &[
            "-s",
            "../sender/ca",
            "-I",
            "download",
            "-n",
            "shellguard-network:demo",
            "-O",
            "clear",
            "-O",
            "extension:permit-download@shellguard.sh",
            "-V",
            "-1m:+11m",
            "read.pub",
        ],
    )?;
    fs::remove_file(server.join("ca"))?;

    const SAMPLE: &[u8] = b"Hello from a separate ShellGuard service.\n";
    let source = root.join("sample.txt");
    let dest = root.join("received.txt");
    fs::write(&source, SAMPLE)?;
    let listener = Listener(
        Command::new(&args.sgd)
            .args(args.ml_kem.then_some("--ml-kem"))
            .arg("--config-dir")
            .arg(&server)
            .arg("--user-ca")
            .arg(server.join("ca.pub"))
            .args([
                "--listen",
                "127.0.0.1:0",
                "network",
                "--name",
                "sample",
                "--user",
                "demo",
                "--lease-seconds",
                &args.seconds.to_string(),
                "--bytes",
                &SAMPLE.len().to_string(),
                "--download",
            ])
            .arg(source)
            .stdin(Stdio::null())
            .stderr(Stdio::piped())
            .spawn()?,
    );
    let (listener, addr) = bound(listener, "UDP bound ")?;
    let dir = client.display();
    target.push_str(&format!(" --network demo@{addr} --network-dir {dir} --network-identity {dir}/read --name sample --lease-seconds {} --bytes {} --download {}",
        args.seconds, SAMPLE.len(), dest.display()));
    println!(
        "Select Network and click Save file. Inspect {} before closing the demo.",
        dest.display()
    );
    Ok(listener)
}

// The fixture owns submission. The GUI never invokes sg or the generator.
fn submit(args: &Args, client: &Path, endpoint: SocketAddrV4) -> Result<String> {
    let request = |action: &[&str]| -> Result<String> {
        let result = Command::new(&args.sg)
            .arg("--config-dir")
            .arg(client)
            .arg("jobs")
            .args(args.ml_kem.then_some("--ml-kem"))
            .arg("-i")
            .arg(client.join("id_ed25519"))
            .arg(endpoint.to_string())
            .args(action)
            .stdin(Stdio::null())
            .stderr(Stdio::inherit())
            .output()
            .context("run sg (use --sg PATH)")?;
        ensure!(result.status.success(), "sg jobs {} failed", action[0]);
        Ok(String::from_utf8(result.stdout)?.trim().to_owned())
    };
    let op = request(&["prepare"])?;
    let job = request(&[
        "submit",
        &op,
        "--job",
        "sample",
        "--timeout",
        "180",
        "--",
        env::current_exe()?.to_str().context("non-UTF-8 path")?,
        "--sample-job",
    ])?;
    ensure!(request(&["start", &job])? == job, "start reply mismatch");
    println!("Operation {op}");
    Ok(job)
}

fn main() -> Result<()> {
    match env::args_os().nth(1).as_deref().and_then(|v| v.to_str()) {
        Some("-i") => return generate(),
        Some("--sample-job") => {
            // Stay well below the retention limit even with no collector.
            for i in 1..=120 {
                println!("block {i}");
                if i % 10 == 0 {
                    eprintln!("checkpoint {i}");
                }
                thread::sleep(Duration::from_secs(1));
            }
            return Ok(());
        }
        _ => {}
    }
    let args = Args::parse();
    static STOP: AtomicBool = AtomicBool::new(false);
    for signal in [SIGINT, SIGTERM, SIGHUP] {
        signal_hook::flag::register(signal, &STOP)?;
    }

    // Canonicalize /tmp on macOS. The key loader rejects symlinks anywhere
    // in a key path. Keep the temporary home alive until sgd has stopped.
    let tmp = tempfile::Builder::new()
        .prefix("shellport-")
        .permissions(fs::Permissions::from_mode(0o700))
        .tempdir_in("/tmp")?;
    let root = tmp.path().canonicalize()?;
    let client = root.join("client");
    let host = root.join("host");
    pair(&client, &host, args.jobs)?;
    fs::write(
        host.join("workload.json"),
        serde_json::to_vec(&args.workload)?,
    )?;
    let (mut server, endpoint) = start(&args, &host, &client, false)?;
    let dir = client.display();
    let features = if args.ml_kem {
        " --features ml-kem"
    } else {
        ""
    };
    let switch = if args.ml_kem { "--ml-kem " } else { "" };
    let mut target = format!("{switch}--config-dir {dir} -i {dir}/id_ed25519 {endpoint}");
    #[cfg(feature = "network")]
    let _service = args
        .network
        .then(|| download(&args, &root, &mut target))
        .transpose()?;
    let mut jobs = None;
    if args.empty_jobs {
        let (listener, addr) = start(&args, &host, &client, true)?;
        println!("Jobs endpoint: {addr}");
        jobs = Some(listener);
    } else if args.jobs {
        let (listener, addr) = start(&args, &host, &client, true)?;
        let job = submit(&args, &client, addr)?;
        println!("Reader: {switch}--config-dir {dir} -i {dir}/reader --status {job} {addr}");
        println!("Observer: {switch}--config-dir {dir} -i {dir}/observer --observe {job} {addr}");
        if args.watch {
            target.push_str(&format!(
                " --jobs-endpoint {addr} --observer-identity {dir}/observer --observe {job}"
            ));
        } else {
            target.push_str(&format!(" --jobs-endpoint {addr} --inspect {job}"));
        }
        jobs = Some(listener);
    }
    if args.launch {
        println!("Opening Shellport. Close the window to stop the demo.");
        if args.jobs && !args.watch {
            println!("Choose Jobs to inspect the sample. Press Refresh for new offsets.");
        }
    } else {
        println!("Run this command in another terminal in the Shellport project.");
        #[cfg(feature = "network")]
        let features = if args.network {
            if args.ml_kem {
                " --features network,ml-kem"
            } else {
                " --features network"
            }
        } else {
            features
        };
        println!("cargo run --locked{features} -- {target}");
    }
    println!("Listener stops after {} seconds or Ctrl-C.", args.seconds);
    io::stdout().flush()?;

    // All generated paths are under the ASCII temporary root. The binary
    // itself may live in a directory containing spaces.
    let mut app = if args.launch {
        Some(Listener(
            Command::new(env::current_exe()?.with_file_name("shellport"))
                .args(target.split_ascii_whitespace())
                .spawn()
                .context("launch sibling shellport")?,
        ))
    } else {
        None
    };
    let limit = Duration::from_secs(args.seconds.into());
    let start = Instant::now();
    while !STOP.load(Ordering::Relaxed) && start.elapsed() < limit {
        if let Some(app) = &mut app
            && let Some(status) = app.0.try_wait()?
        {
            ensure!(status.success(), "Shellport exited with {status}");
            break;
        }
        if let Some(jobs) = &mut jobs
            && let Some(status) = jobs.0.try_wait()?
        {
            anyhow::bail!("jobs listener exited with {status}");
        }
        if let Some(status) = server.0.try_wait()? {
            ensure!(
                status.success() || STOP.load(Ordering::Relaxed),
                "sgd exited with {status}"
            );
            break;
        }
        thread::sleep(Duration::from_millis(50));
    }
    Ok(())
}
