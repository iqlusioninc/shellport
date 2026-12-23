//! A disposable client, a real sgd, and a dedicated service certificate.
//! No display, login credential, or preassigned port is needed.
#![cfg(feature = "network")]

use anyhow::{Context, Result, ensure};
use std::{
    env, fs,
    io::{ErrorKind, Read, Write},
    net::{Shutdown, SocketAddr, TcpListener, TcpStream},
    os::unix::fs::PermissionsExt,
    path::{Path, PathBuf},
    process::{Child, Command, ExitStatus, Stdio},
    thread,
    time::{Duration, Instant},
};

const LOCAL: &str = "127.0.0.1:0";
const TIMEOUT: Duration = Duration::from_secs(10);

fn private_dir() -> Result<tempfile::TempDir> {
    // File publication requires a private parent even with a shared umask.
    Ok(tempfile::Builder::new()
        .permissions(fs::Permissions::from_mode(0o700))
        .tempdir()?)
}

fn wait<T>(mut next: impl FnMut() -> Result<Option<T>>) -> Result<T> {
    let deadline = Instant::now() + TIMEOUT;
    loop {
        if let Some(value) = next()? {
            return Ok(value);
        }
        ensure!(Instant::now() < deadline, "loopback timed out");
        thread::sleep(Duration::from_millis(10));
    }
}

struct Process {
    child: Child,
    log: PathBuf,
}

impl Drop for Process {
    fn drop(&mut self) {
        let _ = self.child.kill();
        let _ = self.child.wait();
    }
}

impl Process {
    fn spawn(cmd: &mut Command, log: PathBuf) -> Result<Self> {
        let child = cmd.stderr(fs::File::create(&log)?).spawn()?;
        Ok(Self { child, log })
    }

    fn address(&mut self, prefix: &str) -> Result<SocketAddr> {
        wait(|| {
            let log = fs::read_to_string(&self.log)?;
            // Never connect to a partially printed port number.
            for line in log.split_inclusive('\n') {
                if line.ends_with('\n')
                    && let Some(s) = line.strip_prefix(prefix)
                {
                    let addr: SocketAddr = s.trim_end().parse()?;
                    ensure!(addr.ip().is_loopback() && addr.port() != 0);
                    return Ok(Some(addr));
                }
            }
            ensure!(self.child.try_wait()?.is_none(), "{log}");
            Ok(None)
        })
        .with_context(|| format!("waiting for {prefix}"))
    }

    fn exit(&mut self) -> Result<ExitStatus> {
        // Child::wait closes stdin. Here that would request cancellation.
        wait(|| Ok(self.child.try_wait()?))
    }
}

fn program(key: &str, default: &str) -> Result<PathBuf> {
    let path = env::var_os(key).map_or_else(|| PathBuf::from(default), PathBuf::from);
    path.canonicalize()
        .with_context(|| format!("set {key} to a network-enabled binary"))
}

fn pair(dir: &Path, grant: &str, server: &[&str], client: &[&str]) -> Result<(Process, Process)> {
    let sg = program("SHELLPORT_SG", "deps/shellguard/target/debug/sg")?;
    let sgd = program("SHELLPORT_SGD", "deps/shellguard/target/debug/sgd")?;
    let run = |program: &Path, args: &[&str]| -> Result<()> {
        let output = Command::new(program).current_dir(dir).args(args).output()?;
        ensure!(
            output.status.success(),
            "{}",
            String::from_utf8_lossy(&output.stderr)
        );
        Ok(())
    };
    for side in ["client", "server"] {
        run(&sg, &["--config-dir", side, "init"])?;
    }
    fs::copy(dir.join("server/public.key"), dir.join("client/peer.pub"))?;
    fs::copy(dir.join("client/public.key"), dir.join("server/peer.pub"))?;
    let keygen = Path::new("ssh-keygen");
    for key in ["ca", "client/sign"] {
        run(keygen, &["-q", "-t", "ed25519", "-N", "", "-f", key])?;
    }
    run(
        keygen,
        &[
            "-q",
            "-s",
            "ca",
            "-I",
            "fixture",
            "-n",
            "shellguard-network:alice",
            "-V",
            "-1m:+10m",
            "-O",
            "clear",
            "-O",
            grant,
            "client/sign.pub",
        ],
    )?;
    fs::remove_file(dir.join("ca"))?;
    // An implicit fallback to the adjacent certificate must fail this test.
    fs::rename(
        dir.join("client/sign-cert.pub"),
        dir.join("client/explicit.pub"),
    )?;

    let common = [
        "--name",
        "fixture",
        "--user",
        "alice",
        "--lease-seconds",
        "30",
    ];
    let mut daemon = Command::new(sgd);
    daemon.current_dir(dir).env_clear().args([
        "--config-dir",
        "server",
        "--listen",
        LOCAL,
        "--user-ca",
        "ca.pub",
    ]);
    let mut worker = Command::new(env!("CARGO_BIN_EXE_shellport-network"));
    worker
        .current_dir(dir)
        .env_clear()
        .stdin(Stdio::piped())
        .args([
            "--config-dir",
            "client",
            "-i",
            "client/sign",
            "--certificate",
            "client/explicit.pub",
        ]);
    if cfg!(feature = "ml-kem") && client.contains(&"--download") {
        daemon.arg("--ml-kem");
        worker.arg("--ml-kem");
    }
    let mut host = Process::spawn(
        daemon.arg("network").args(common).args(server),
        dir.join("daemon.log"),
    )?;
    let addr = host.address("UDP bound ")?;
    let mut local = Process::spawn(
        worker
            .arg("--connect")
            .arg(addr.to_string())
            .args(common)
            .args(client),
        dir.join("worker.log"),
    )?;
    local.child.stdin.as_mut().unwrap().write_all(b"1")?;
    Ok((host, local))
}

fn transfer(upload: bool, occupied: bool) -> Result<()> {
    let root = private_dir()?;
    let dir = root.path();
    let bytes: Vec<u8> = (0..=255).cycle().take(65539).collect();
    let len = bytes.len().to_string();
    fs::write(dir.join("source file"), &bytes)?;
    let dest = dir.join("destination file");
    if occupied {
        fs::write(&dest, b"keep me")?;
    }
    let (flag, grant) = if upload {
        ("--upload", "extension:permit-upload@shellguard.sh")
    } else {
        ("--download", "extension:permit-download@shellguard.sh")
    };
    let source = [flag, "source file", "--bytes", &len];
    let target = [flag, "destination file", "--bytes", &len];
    let (mut host, mut local) = if upload {
        pair(dir, grant, &target, &source)?
    } else {
        pair(dir, grant, &source, &target)?
    };
    let status = local.exit()?;
    if occupied {
        ensure!(status.code().is_some() && !status.success(), "{status}");
        ensure!(fs::read_to_string(&local.log)?.contains("UDP bound "));
        assert_eq!(fs::read(dest)?, b"keep me");
        for entry in fs::read_dir(dir)? {
            ensure!(!entry?.file_name().to_string_lossy().starts_with(".sg-"));
        }
    } else {
        ensure!(status.success(), "{}", fs::read_to_string(&local.log)?);
        ensure!(host.exit()?.success(), "{}", fs::read_to_string(&host.log)?);
        assert_eq!(fs::metadata(&dest)?.permissions().mode() & 0o777, 0o600);
        assert_eq!(fs::read(dest)?, bytes);
    }
    Ok(())
}

#[test]
#[ignore = "requires non-root, ssh-keygen, and network-enabled sg and sgd"]
fn upload_confirms_publication() -> Result<()> {
    transfer(true, false)
}

#[test]
#[ignore = "requires non-root, ssh-keygen, and network-enabled sg and sgd"]
fn download_never_replaces_a_local_file() -> Result<()> {
    transfer(false, false)?;
    transfer(false, true)
}

fn forward(direction: &str) -> Result<()> {
    let root = private_dir()?;
    let backend = TcpListener::bind(LOCAL)?;
    backend.set_nonblocking(true)?;
    let spec = format!("{LOCAL}:{}", backend.local_addr()?);
    let args = [direction, spec.as_str()];
    let (mut host, mut local) = pair(root.path(), "permit-port-forwarding", &args, &args)?;
    let listener = if direction == "-L" {
        &mut local
    } else {
        &mut host
    };
    let addr = listener.address("Listening on ")?;
    let mut source = TcpStream::connect_timeout(&addr, TIMEOUT)?;
    let mut echo = wait(|| match backend.accept() {
        Ok((socket, _)) => Ok(Some(socket)),
        Err(e) if e.kind() == ErrorKind::WouldBlock => Ok(None),
        Err(e) => Err(e.into()),
    })?;
    for socket in [&source, &echo] {
        socket.set_nonblocking(false)?;
        socket.set_read_timeout(Some(TIMEOUT))?;
        socket.set_write_timeout(Some(TIMEOUT))?;
    }
    // Wait for the request FIN before replying. A relay which closes both
    // directions at the first EOF would lose the echo.
    source.write_all(b"hello")?;
    source.shutdown(Shutdown::Write)?;
    let mut message = [0; 5];
    echo.read_exact(&mut message)?;
    assert_eq!(echo.read(&mut [0])?, 0);
    echo.write_all(&message)?;
    source.read_exact(&mut message)?;
    assert_eq!(&message, b"hello");

    // Stop as the UI does. The worker must exit before its lease expires.
    drop(local.child.stdin.take());
    let status = local.exit()?;
    ensure!(status.code().is_some() && !status.success(), "{status}");
    Ok(())
}

#[test]
#[ignore = "requires non-root, ssh-keygen, and network-enabled sg and sgd"]
fn local_and_reverse_forward_stop_with_the_window() -> Result<()> {
    forward("-L")?;
    forward("-R")
}
