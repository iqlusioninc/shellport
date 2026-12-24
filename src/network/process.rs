//! The supervisor owns the process until wait returns. The UI owns only
//! cancellation and the newest public state. The child's stdin is a lease
//! on its lifetime, with no PID lookup and no further requests.

use super::{Operation, Plan, Summary};
use crate::{Wake, routes::Routes, session};
use anyhow::{Context, Result};
use shellguard::tokio::Cancellation;
use std::{
    env,
    io::{self, BufRead, BufReader, Read, Write},
    path::Path,
    process::{ChildStdin, Command, Stdio},
    sync::{Arc, Mutex, mpsc},
    thread,
};

/// Running describes a local process. Only a local listener announces
/// its port. No terminal state, progress percentage or peer liveness is
/// inferred from silence.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum State {
    Running,
    Listening(u16),
    Stopping,
    Stopped,
    Confirmed,
    Unknown,
    Failed(&'static str),
}

#[derive(Default)]
struct Slot {
    pipe: Option<ChildStdin>,
    stop: Cancellation,
    pending: Option<State>,
}

/// A running operation can be stopped, never retargeted or restarted.
pub struct Running {
    slot: Arc<Mutex<Slot>>,
    routes: Routes,
}

impl Running {
    pub fn poll(&self) -> Option<State> {
        self.slot.lock().unwrap().pending.take()
    }

    pub fn stop(&mut self) {
        revoke(&self.slot, &self.routes);
    }
}

fn revoke(slot: &Mutex<Slot>, routes: &Routes) {
    let mut slot = slot.lock().unwrap();
    if !slot.stop.is_cancelled() {
        routes.cancel(&slot.stop);
    }
    slot.pipe = None;
    if matches!(slot.pending, Some(State::Listening(_))) {
        slot.pending = None;
    }
}

impl Drop for Running {
    fn drop(&mut self) {
        self.stop();
    }
}

pub(super) fn start(plan: Plan, wake: Wake) -> Result<Running> {
    let helper = env::current_exe()?.with_file_name("shellport-network");
    launch(plan, wake, &helper)
}

fn launch(plan: Plan, wake: Wake, helper: &Path) -> Result<Running> {
    plan.remaining().context("Service approval expired")?;
    let slot = Arc::new(Mutex::new(Slot::default()));
    let control = Running {
        slot: slot.clone(),
        routes: plan.routes.clone(),
    };
    // The child has its own service deadline. Independently withdraw
    // its start/liveness pipe at the chooser's original deadline, even
    // if the UI or the supervisor is blocked. Never retain a process ID.
    let (done, complete) = mpsc::channel::<()>();
    let watch = slot.clone();
    let routes = plan.routes.clone();
    let deadline =
        std::time::Instant::now() + plan.remaining().context("Service approval expired")?;
    thread::Builder::new()
        .name("network-lease".into())
        .spawn(move || {
            if let Err(mpsc::RecvTimeoutError::Timeout) =
                complete.recv_timeout(deadline.saturating_duration_since(std::time::Instant::now()))
            {
                revoke(&watch, &routes);
            }
        })?;
    let command = command(&plan.summary, helper);
    thread::Builder::new()
        .name("network".into())
        .spawn(move || {
            let result = supervise(plan, command, &slot, &wake);
            drop(done);
            let mut state = slot.lock().unwrap();
            state.pipe = None;
            state.pending = Some(result);
            drop(state);
            wake();
        })?;
    Ok(control)
}

// Only the four closed variants can form an operation. Never pass a
// command string, a host path chosen by the peer, or the shell's argv.
fn command(info: &Summary, helper: &Path) -> Command {
    let mut cmd = Command::new(helper);
    cmd.env_clear()
        .stdin(Stdio::piped())
        .stdout(Stdio::null())
        .stderr(Stdio::piped())
        .arg("--config-dir")
        .arg(&info.pairing)
        .arg("--connect")
        .arg(info.endpoint.to_string())
        .arg("-i")
        .arg(&info.identity)
        .arg("--certificate")
        .arg(&info.certificate)
        .arg(format!("--user={}", info.user))
        .arg(format!("--name={}", info.name))
        .arg("--lease-seconds")
        .arg(info.lease_seconds.to_string());
    if info.hybrid {
        cmd.arg("--ml-kem");
    }
    match &info.operation {
        Operation::Local { listen, target } | Operation::Remote { listen, target } => {
            let flag = if matches!(info.operation, Operation::Local { .. }) {
                "-L"
            } else {
                "-R"
            };
            cmd.arg(flag)
                .arg(format!("127.0.0.1:{listen}:127.0.0.1:{target}"));
        }
        Operation::Upload { path, bytes } | Operation::Download { path, bytes } => {
            let flag = if matches!(info.operation, Operation::Upload { .. }) {
                "--upload"
            } else {
                "--download"
            };
            cmd.arg(flag)
                .arg(path)
                .arg("--bytes")
                .arg(bytes.to_string());
        }
    }
    cmd
}

fn supervise(plan: Plan, mut command: Command, slot: &Mutex<Slot>, wake: &Wake) -> State {
    let stop = slot.lock().unwrap().stop.clone();
    // Share the Jobs reservation discipline. Terminal address resolution
    // gets priority and the reservation outlives even a detached panel.
    let Ok(_reservation) = session::drive(plan.routes.jobs(plan.summary.endpoint, &stop)) else {
        return if stop.is_cancelled() {
            State::Stopped
        } else {
            State::Failed("Choose a separate UDP listener for Network.")
        };
    };
    // Stop may have won just as the last DNS lookup finished. Avoid
    // spawning in that case, then check again before starting any work.
    if stop.is_cancelled() || plan.remaining().is_none() {
        return State::Stopped;
    }
    let Ok(mut child) = command.spawn() else {
        return State::Failed("Install shellport-network beside Shellport.");
    };
    // Serialize the only byte that can initiate work with Stop. A closed
    // panel never leaves a pending start for the next window.
    let started = {
        let mut state = slot.lock().unwrap();
        let mut pipe = child.stdin.take().unwrap();
        if !stop.is_cancelled() && plan.remaining().is_some() && pipe.write_all(b"1").is_ok() {
            state.pipe = Some(pipe);
            true
        } else {
            false
        }
    };
    if !started {
        let _ = child.wait();
        return if stop.is_cancelled() {
            State::Stopped
        } else {
            State::Failed("Could not start the service.")
        };
    }

    let op = &plan.summary.operation;
    drain(child.stderr.take().unwrap(), op, |port| {
        let mut state = slot.lock().unwrap();
        if !stop.is_cancelled() {
            state.pending = Some(State::Listening(port));
            drop(state);
            wake();
        }
    });
    let success = child.wait().is_ok_and(|exit| exit.success());
    outcome(op, success, stop.is_cancelled())
}

fn outcome(op: &Operation, success: bool, stopped: bool) -> State {
    match op {
        // The adapter checks the publication receipt and orderly close.
        // Stopping or losing the reply can race atomic publication.
        Operation::Upload { .. } | Operation::Download { .. } => {
            if success {
                State::Confirmed
            } else {
                State::Unknown
            }
        }
        _ if stopped => State::Stopped,
        _ => State::Failed("Forward ended. Check the lease, pairing, and peer policy."),
    }
}

// #42 exposes the ephemeral listener address as one diagnostic. Accept
// only a matching numeric loopback port for display. Never print arbitrary
// diagnostics or treat them as a receipt. Cap parsing, then drain to EOF
// so a long-running worker cannot block on a full pipe.
fn drain(mut stderr: impl Read, op: &Operation, ready: impl FnOnce(u16)) {
    if let Operation::Local { listen, .. } = op {
        let mut reader = BufReader::new(stderr.by_ref().take(8192));
        let mut line = String::new();
        // The parse budget may end in the middle of a port number.
        while reader.read_line(&mut line).is_ok() && line.ends_with('\n') {
            if let Some(port) = line
                .strip_suffix('\n')
                .and_then(|s| s.strip_prefix("Listening on 127.0.0.1:"))
                .and_then(|s| s.parse::<u16>().ok())
                && port != 0
                && (*listen == 0 || *listen == port)
            {
                ready(port);
                break;
            }
            line.clear();
        }
    }
    let _ = io::copy(&mut stderr, &mut io::sink());
}

#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn a_receipt_string_or_an_interrupted_copy_never_means_success() {
        let upload = Operation::Upload {
            path: "/file".into(),
            bytes: 1,
        };
        drain(&b"Publication confirmed\n"[..], &upload, |_| unreachable!());
        assert_eq!(outcome(&upload, false, false), State::Unknown);
        assert_eq!(outcome(&upload, false, true), State::Unknown);
        assert_eq!(outcome(&upload, true, true), State::Confirmed);
    }

    #[test]
    fn display_only_a_complete_matching_local_address() {
        let local = Operation::Local {
            listen: 4500,
            target: 80,
        };
        let lines = b"Listening on 127.0.0.1:80\nListening on 127.0.0.1:4500\n";
        let mut seen = None;
        drain(&lines[..], &local, |port| seen = Some(port));
        assert_eq!(seen, Some(4500));
        drain(&lines[..lines.len() - 1], &local, |_| unreachable!());
        drain(
            &lines[..],
            &Operation::Remote {
                listen: 0,
                target: 80,
            },
            |_| unreachable!(),
        );
    }

    #[test]
    fn stop_during_terminal_lookup_retires_the_pending_launch() -> Result<()> {
        pending_launch(true)
    }

    #[test]
    fn lease_expiry_wakes_a_blocked_launch_before_the_lookup_returns() -> Result<()> {
        pending_launch(false)
    }

    fn pending_launch(explicit_stop: bool) -> Result<()> {
        use clap::Parser;
        use std::{sync::mpsc, time::Duration};

        let mut args = crate::Args::parse_from([
            "shellport",
            "--network",
            "alice@127.0.0.1:51822",
            "--network-dir",
            "/private/service",
            "--network-identity",
            "/private/service/key",
            "--name",
            "demo",
            "--lease-seconds",
            if explicit_stop { "30" } else { "1" },
            "-L",
            "127.0.0.1:0:127.0.0.1:3000",
        ]);
        let _lookup = args.routes.terminal();
        let plan = args
            .take_network()
            .unwrap()
            .grant(crate::network::Lease::Short);
        let (tx, rx) = mpsc::channel();
        let wake: Wake = Arc::new(move || {
            let _ = tx.send(());
        });
        let mut running = launch(plan, wake, Path::new(""))?;
        if explicit_stop {
            running.stop();
        }
        // Keep the resolution outstanding throughout the wait. The
        // lookup's own ten-second timeout must never be what wakes us.
        rx.recv_timeout(Duration::from_secs(5))?;
        assert!(running.slot.lock().unwrap().stop.is_cancelled());
        assert_eq!(running.poll(), Some(State::Stopped));
        Ok(())
    }

    #[test]
    fn stop_retires_pending_listener_but_keeps_a_final_receipt() {
        let mut control = Running {
            slot: Arc::default(),
            routes: Routes::default(),
        };
        control.slot.lock().unwrap().pending = Some(State::Listening(5810));
        control.stop();
        assert!(control.slot.lock().unwrap().stop.is_cancelled());
        assert!(control.poll().is_none());
        control.slot.lock().unwrap().pending = Some(State::Confirmed);
        control.stop();
        assert_eq!(control.poll(), Some(State::Confirmed));
    }
}
