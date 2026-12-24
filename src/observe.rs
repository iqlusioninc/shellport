//! Follow one command without inheriting the owner's job operations.
//!
//! A [`JobObserver`] comes from [`crate::Args::take_observer`]. It fixes
//! the pairing, observer key, destination, and job. The worker signs one
//! Observe request and receives only the observer attachment. No terminal,
//! command input, owner recovery, or output collection API crosses this
//! boundary. Leaving an observation does not stop the command.

use crate::{
    Wake,
    args::{self, Launch},
    authority::{Answer, Permit},
    routes::Routes,
    session::{self, Options},
};
use anyhow::{Context, Result, bail, ensure};
use shellguard::tokio::{
    Cancellation, Decision,
    pipe::{End, OutputHost},
};
use shellguard_protocol::{LoginReply, jobs::JobRef, pipe::Output};
use std::{
    cell::Cell,
    collections::VecDeque,
    sync::{Arc, Mutex},
    thread,
    time::{Duration, Instant},
};

// One rolling output window per stream. Drop old bytes locally, never
// ask the server to advance over missing ones. A UI refresh reads the
// newest complete view even if an entire burst arrived between paints.
const TAIL: usize = 16 * 1024;
const PAINT_INTERVAL: Duration = Duration::from_millis(33);

/// Only the observer's own output state. Neither EOF nor a server-side
/// interruption reveals a command exit status.
#[derive(Clone, Debug, Eq, PartialEq)]
pub enum State {
    Connecting,
    Live,
    /// Next readable stdout and stderr cursors. Continuing needs consent.
    Gap([u64; 2]),
    /// Both observed streams reached EOF. The job may have failed.
    Complete,
    /// The server reported a truncated result.
    Incomplete,
    /// Locally stopped. Does not assert remote receipt of Leave.
    Stopped,
    Failed(String),
}

/// Plain text for a passive log view. Never parse it as terminal or UI
/// commands. Offsets count original wire bytes, independent of rendering.
#[derive(Clone, Debug)]
pub struct Snapshot {
    pub state: State,
    pub offsets: [u64; 2],
    pub stdout: String,
    pub stderr: String,
    /// True when earlier bytes are outside the displayed window.
    pub truncated: [bool; 2],
}

struct Target {
    launch: Launch,
    routes: Routes,
    options: Option<Options>,
    host: String,
    port: u16,
    job: JobRef,
}

/// Start a read-only observation of one preselected job.
///
/// ```compile_fail
/// fn change_job(reader: shellport::observe::JobObserver) {
///     reader.observe("a different job");
/// }
/// ```
pub struct JobObserver(Arc<Target>);

impl JobObserver {
    pub(crate) fn new(
        launch: Launch,
        routes: Routes,
        options: Option<Options>,
        host: String,
        port: u16,
        job: JobRef,
    ) -> Self {
        Self(Arc::new(Target {
            launch,
            routes,
            options,
            host,
            port,
            job,
        }))
    }

    /// The label is a selector and never authenticates a peer.
    pub fn endpoint(&self) -> &str {
        let host = self.0.host.as_str();
        if !host.is_empty() && host.len() <= 512 && host.bytes().all(|b| b.is_ascii_graphic()) {
            host
        } else {
            ""
        }
    }

    pub fn job(&self) -> JobRef {
        self.0.job
    }

    /// Begin at the server's first permitted offsets, respecting live-only
    /// grants. A new observation never borrows an owner's key or cursors.
    pub fn start(&self, wake: Wake) -> Result<Observation> {
        ensure!(!self.endpoint().is_empty(), "Invalid observation endpoint");
        ensure!(
            self.0
                .options
                .as_ref()
                .is_some_and(|o| o.identity.is_some() && o.binding.observer == Some(self.0.job)),
            "Specify one distinct observer credential"
        );
        Observation::start(self.0.clone(), wake, [None; 2])
    }
}

/// One observation. The only control effects are leaving this attachment
/// and resubscribing after a reported gap on this exact job.
///
/// ```compile_fail
/// fn type_into_job(reader: shellport::observe::Observation) {
///     reader.input_writer();
/// }
/// ```
pub struct Observation {
    target: Arc<Target>,
    mail: Arc<Mailbox>,
    gap: Cell<Option<[u64; 2]>>,
}

struct Mailbox {
    stop: Cancellation,
    wake: Wake,
    pending: Mutex<Option<Snapshot>>,
}

impl Mailbox {
    fn publish(&self, data: Snapshot) {
        let mut slot = self.pending.lock().unwrap();
        // Stop invalidates publication under the same lock as the swap.
        if self.stop.is_cancelled() {
            return;
        }
        let notify = slot.replace(data).is_none();
        drop(slot);
        if notify {
            (self.wake)();
        }
    }
}

impl Observation {
    fn start(target: Arc<Target>, wake: Wake, offsets: [Option<u64>; 2]) -> Result<Self> {
        let permit = target
            .launch
            .observe(target.job, offsets)
            .context("Observation unavailable for this launch")?;
        let mail = Arc::new(Mailbox {
            stop: Cancellation::default(),
            wake,
            pending: Mutex::new(None),
        });
        let worker = mail.clone();
        let selected = target.clone();
        thread::Builder::new()
            .name("job-observe".into())
            .spawn(move || {
                let mut log = Log {
                    offsets: offsets.map(Option::unwrap_or_default),
                    ..Log::default()
                };
                worker.publish(log.snapshot(State::Connecting));
                let outcome = session::drive(selected.run(&worker, permit, offsets, &mut log));
                // Release the route before offering the user another login.
                let state =
                    outcome.unwrap_or_else(|e| State::Failed(plain(e.to_string().as_bytes())));
                worker.publish(log.snapshot(state));
            })?;
        Ok(Self {
            target,
            mail,
            gap: Cell::new(None),
        })
    }

    /// Take the latest snapshot. A gap can be accepted only after it has
    /// reached the caller, and the caller supplies neither job nor offset.
    pub fn poll(&self) -> Option<Snapshot> {
        let next = self.mail.pending.lock().unwrap().take()?;
        self.gap.set(match next.state {
            State::Gap(offsets) => Some(offsets),
            _ => None,
        });
        Some(next)
    }

    /// Sign a fresh request for the same job from its reported safe cursors.
    /// The new window starts empty so the view cannot concatenate a gap.
    pub fn resume(&mut self) -> Result<()> {
        let at = self.gap.get().context("No observed retention gap")?;
        *self = Self::start(self.target.clone(), self.mail.wake.clone(), at.map(Some))?;
        Ok(())
    }

    /// Cancel locally. A late output callback cannot replace Stopped.
    pub fn stop(&mut self) {
        self.gap.set(None);
        if !self.mail.stop.is_cancelled() {
            self.target.routes.cancel(&self.mail.stop);
            *self.mail.pending.lock().unwrap() = Some(Log::default().snapshot(State::Stopped));
            (self.mail.wake)();
        }
    }
}

impl Drop for Observation {
    fn drop(&mut self) {
        self.target.routes.cancel(&self.mail.stop);
    }
}

#[derive(Default)]
struct Log {
    offsets: [u64; 2],
    tails: [VecDeque<u8>; 2],
}

impl Log {
    fn snapshot(&mut self, state: State) -> Snapshot {
        let [stdout, stderr] = self
            .tails
            .each_mut()
            .map(|buf| plain(buf.make_contiguous()));
        Snapshot {
            state,
            offsets: self.offsets,
            stdout,
            stderr,
            truncated: std::array::from_fn(|i| self.offsets[i] > self.tails[i].len() as u64),
        }
    }

    fn append(&mut self, i: usize, bytes: &[u8]) -> Result<()> {
        self.offsets[i] = self.offsets[i]
            .checked_add(bytes.len() as u64)
            .context("Observer offset overflow")?;
        let tail = &mut self.tails[i];
        let keep = &bytes[bytes.len().saturating_sub(TAIL)..];
        let discard = (tail.len() + keep.len()).saturating_sub(TAIL);
        tail.drain(..discard);
        tail.extend(keep);
        Ok(())
    }
}

// This sink owns no input, signer, or command handle. Copy into the
// rolling tails synchronously, then report the original byte counts.
// ShellGuard bounds each turn by its receive window on each stream.
struct LogHost<'a> {
    mail: &'a Mailbox,
    log: &'a mut Log,
    requested: [Option<u64>; 2],
    written: [usize; 2],
    dirty: bool,
    next_paint: Instant,
}

impl<'a> LogHost<'a> {
    fn new(mail: &'a Mailbox, log: &'a mut Log, requested: [Option<u64>; 2]) -> Self {
        Self {
            mail,
            log,
            requested,
            written: [0; 2],
            dirty: false,
            next_paint: Instant::now(),
        }
    }
}

impl OutputHost for LogHost<'_> {
    fn start(&mut self, base: [u64; 2]) -> Result<()> {
        self.log.offsets = initial_offsets(self.requested, base);
        self.dirty = true;
        Ok(())
    }

    fn enqueue(&mut self, stream: Output, bytes: &[u8]) -> Result<bool> {
        let i = usize::from(stream == Output::Stderr);
        self.log.append(i, bytes)?;
        self.written[i] += bytes.len();
        self.dirty = true;
        Ok(true)
    }

    fn completed(&mut self, stream: Output) -> Result<usize> {
        // Report completed writes on every turn, even while we coalesce
        // text decoding and window notifications for the next paint.
        if self.dirty && Instant::now() >= self.next_paint {
            self.mail.publish(self.log.snapshot(State::Live));
            self.dirty = false;
            self.next_paint = Instant::now() + PAINT_INTERVAL;
        }
        Ok(std::mem::take(
            &mut self.written[usize::from(stream == Output::Stderr)],
        ))
    }

    fn close(&mut self, _: Output) -> Result<()> {
        // Both tails stay visible when one stream ends.
        Ok(())
    }

    async fn ready(&mut self, stdin: bool) -> Result<()> {
        ensure!(!stdin, "Observer cannot supply stdin");
        // Wake for the last update of a burst even if the peer falls
        // silent. Only completed() publishes, after the next live check.
        if self.dirty {
            tokio::time::sleep_until(self.next_paint.into()).await;
            Ok(())
        } else {
            std::future::pending().await
        }
    }
}

// Decode the complete window, never individual datagrams. A split UTF-8
// sequence resolves on the next update. Keep line breaks, but neutralize
// terminal controls and Unicode direction overrides in this passive view.
fn plain(bytes: &[u8]) -> String {
    String::from_utf8_lossy(bytes)
        .chars()
        .map(|c| match c {
            '\n' => c,
            '\t' => ' ',
            '\u{061c}'
            | '\u{200e}'
            | '\u{200f}'
            | '\u{2028}'..='\u{202e}'
            | '\u{2066}'..='\u{2069}' => '\u{fffd}',
            c if c.is_control() => '\u{fffd}',
            _ => c,
        })
        .collect()
}

impl Target {
    async fn run(
        &self,
        mail: &Mailbox,
        permit: Permit,
        offsets: [Option<u64>; 2],
        log: &mut Log,
    ) -> Result<State> {
        let mut options = self
            .options
            .clone()
            .context("Missing observer credential")?;
        let addr = args::resolve(&self.host, self.port, &mut options)?;
        let _route = self.routes.jobs(addr, &mail.stop).await?;
        let (link, signer) = session::connect(options, addr, &mail.stop).await?;
        let admission = link
            .observe(
                self.job,
                offsets,
                mail.stop.clone(),
                |binding, nonce, request| {
                    signer.sign(&permit, binding, nonce, request, mail.stop.is_cancelled())
                },
            )
            .await?;
        drop(signer);

        // An ObserveGap receipt has no attachment. Check its job before
        // releasing either offset. A later resubscription cannot rewind
        // the other stream if only one side has fallen behind.
        let observer = match admission {
            Decision::Attached(observer) => observer,
            Decision::Reply(LoginReply::Jobs(reply)) => {
                let Some(Answer::Gap(first)) = permit.answer(reply, mail.stop.is_cancelled())
                else {
                    bail!("Unexpected observer reply")
                };
                return Ok(State::Gap(next_offsets(log.offsets, first.map(Some))));
            }
            Decision::Reply(LoginReply::Busy) => bail!("Observer already attached"),
            Decision::Reply(LoginReply::Unavailable) => bail!("Observation unavailable"),
            _ => bail!("Observer login refused"),
        };

        // A gap freezes both prefixes. ShellGuard waits for both sinks
        // and returns the offsets actually committed to this view.
        let (end, committed) = observer
            .run_with_offsets(&mut LogHost::new(mail, log, offsets))
            .await?;
        ensure!(
            committed == log.offsets,
            "Observer offsets disagree with local output"
        );
        Ok(match end {
            End::Gap(gap) => State::Gap(next_offsets(committed, gap)),
            End::Incomplete => State::Incomplete,
            End::Complete => State::Complete,
        })
    }
}

// A status reporting an immediate gap may carry a different base for
// that stream. Only the first subscription can adopt a server-selected
// starting position. Preserve both requested cursors until user consent.
fn initial_offsets(requested: [Option<u64>; 2], base: [u64; 2]) -> [u64; 2] {
    std::array::from_fn(|i| requested[i].unwrap_or(base[i]))
}

fn next_offsets(committed: [u64; 2], gap: [Option<u64>; 2]) -> [u64; 2] {
    std::array::from_fn(|i| committed[i].max(gap[i].unwrap_or_default()))
}

#[cfg(kani)]
#[kani::proof]
#[kani::unwind(4)]
fn gap_is_monotone() {
    let prior: [Option<u64>; 2] = kani::any();
    let base = kani::any();
    let missing = kani::any();
    let first = initial_offsets(prior, base);
    let next = next_offsets(first, missing);
    for i in 0..2 {
        let start = prior[i].unwrap_or(base[i]);
        assert_eq!(first[i], start);
        assert_eq!(next[i], start.max(missing[i].unwrap_or(0)));
    }
    kani::cover!(prior == [None; 2], "initial history");
    kani::cover!(
        prior[0].is_some_and(|x| x > base[0] && Some(x) > missing[0]) && missing[0].is_some(),
        "no rewind on immediate gap"
    );
    kani::cover!(
        missing[0].is_none() && next[1] > first[1],
        "only stderr advances"
    );
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::Args;
    use clap::Parser;
    use shellguard::client::jobs::Observer;
    use shellguard_protocol::jobs::{ObserveMessage, ObserveStatus};
    use std::{
        path::Path,
        sync::atomic::{AtomicUsize, Ordering},
    };

    const REF: &str = "01010101010101010101010101010101";

    #[test]
    fn standalone_launch_cannot_sign_another_kind_of_request() {
        let mut args = Args::parse_from(["shellport", "-i", "viewer", "--observe", REF, "host"]);
        assert!(!args.permits_terminal());
        let viewer = args.take_observer().unwrap();
        assert_eq!(viewer.endpoint(), "host");
        assert_eq!(viewer.job(), JobRef([1; 16]));
        assert!(args.target().is_none() && args.take_observer().is_none());
        assert!(args.terminal_permit().is_err());
        assert!(!args.new_tab().permits_terminal());
        let endpoint = || args.jobs_at(None, "host".into()).unwrap();
        assert!(endpoint().status(viewer.job()).is_err());
        assert!(endpoint().inspect(viewer.job()).is_err());
        assert!(endpoint().lookup("01".repeat(32).parse().unwrap()).is_err());
    }

    #[test]
    fn standalone_credentials_are_unambiguous() {
        let standalone = [
            "shellport",
            "--observe",
            REF,
            "jobs",
            "--observer-identity",
            "viewer",
        ];
        for flag in ["--certificate", "--observer-certificate"] {
            let mut args = Args::parse_from(standalone.into_iter().chain([flag, "picked"]));
            let viewer = args.take_observer().unwrap();
            assert_eq!(
                viewer.0.options.as_ref().unwrap().certificate.as_deref(),
                Some(Path::new("picked"))
            );
            assert!(!args.permits_terminal());
        }
        for extra in [
            &["-i", "other"][..],
            &["--certificate", "one", "--observer-certificate", "two"],
        ] {
            let mut args = Args::parse_from(standalone.into_iter().chain(extra.iter().copied()));
            let viewer = args.take_observer().unwrap();
            assert!(viewer.start(Arc::new(|| {})).is_err());
            assert!(!args.permits_terminal() && args.take_observer().is_none());
        }
    }

    #[test]
    fn paired_observation_does_not_inherit_the_terminal_credential() {
        let paired = [
            "shellport",
            "-i",
            "owner",
            "--certificate",
            "owner-cert",
            "terminal",
            "--jobs-endpoint",
            "jobs",
            "--observe",
            REF,
        ];
        // The CLI also diagnoses this in Args::read. The library must
        // enforce the restriction even when called directly.
        let mut invalid = Args::parse_from(paired);
        let rejected = invalid.take_observer().unwrap();
        assert!(rejected.start(Arc::new(|| {})).is_err());
        assert!(!invalid.permits_terminal() && invalid.take_observer().is_none());
        let repeated = Args::parse_from(paired.into_iter().chain(["--observer-identity", "owner"]))
            .take_observer()
            .unwrap();
        assert!(repeated.start(Arc::new(|| {})).is_err());
        let mut args =
            Args::parse_from(paired.into_iter().chain(["--observer-identity", "viewer"]));
        let viewer = args.take_observer().unwrap();
        assert_eq!(viewer.endpoint(), "jobs");
        assert_eq!(
            viewer.0.options.as_ref().unwrap().identity.as_deref(),
            Some(Path::new("viewer"))
        );
        assert!(viewer.0.options.as_ref().unwrap().certificate.is_none());
        assert_eq!(args.target(), Some("terminal"));
        assert_eq!(args.options().identity.as_deref(), Some(Path::new("owner")));
        assert_eq!(
            args.options().certificate.as_deref(),
            Some(Path::new("owner-cert"))
        );
        assert!(args.terminal_permit().is_ok());
        assert!(args.take_observer().is_none());
        for other in ["--status", "--inspect"] {
            assert!(Args::try_parse_from(paired.into_iter().chain([other, REF])).is_err());
        }
        assert!(Args::try_parse_from(["shellport", "--observe", REF, "jobs"]).is_err());
    }

    fn mailbox() -> Mailbox {
        Mailbox {
            stop: Cancellation::default(),
            wake: Arc::new(|| {}),
            pending: Mutex::default(),
        }
    }

    fn drain(cursor: &mut Observer, host: &mut LogHost<'_>) -> Result<()> {
        for stream in [Output::Stdout, Output::Stderr] {
            cursor.queue_output(stream, |bytes| host.enqueue(stream, bytes))?;
            cursor.written(stream, host.completed(stream)?)?;
        }
        assert_eq!(cursor.committed(), Some(host.log.offsets));
        Ok(())
    }

    #[test]
    fn split_utf8_duplicates_and_controls_preserve_wire_positions() -> Result<()> {
        let mail = mailbox();
        let mut log = Log::default();
        let mut host = LogHost::new(&mail, &mut log, [None; 2]);
        let mut cursor = Observer::new([None; 2]);
        cursor.receive(ObserveMessage::Status(ObserveStatus {
            base: [0, 0],
            eof: [None; 2],
            gap: [None; 2],
            truncated: false,
        }))?;
        host.start(cursor.committed().unwrap())?;
        cursor.receive(ObserveMessage::Output(Output::Stdout, 0, b"\xc3"))?;
        drain(&mut cursor, &mut host)?;
        assert_eq!(host.log.snapshot(State::Live).stdout, "\u{fffd}");
        cursor.receive(ObserveMessage::Output(Output::Stdout, 0, b"\xc3"))?;
        cursor.receive(ObserveMessage::Output(Output::Stdout, 1, b"\xa9\n"))?;
        let hostile = "\x1b]52;\t\u{202e}\x07";
        cursor.receive(ObserveMessage::Output(
            Output::Stderr,
            0,
            hostile.as_bytes(),
        ))?;
        drain(&mut cursor, &mut host)?;
        let s = log.snapshot(State::Live);
        assert_eq!(s.stdout, "\u{e9}\n");
        assert_eq!(s.stderr, "\u{fffd}]52; \u{fffd}\u{fffd}");
        assert_eq!(s.offsets, [3, hostile.len() as u64]);
        assert_eq!(s.truncated, [false, false]);
        assert_eq!(plain("a\u{2028}b\u{2029}c".as_bytes()), "a�b�c");

        log.append(1, &vec![b'a'; TAIL + 30])?;
        let trimmed = log.snapshot(State::Live);
        assert_eq!(trimmed.stdout, s.stdout);
        assert_eq!(trimmed.stderr, "a".repeat(TAIL));
        assert_eq!(trimmed.truncated, [false, true]);
        Ok(())
    }

    #[test]
    fn completed_writes_advance_while_the_last_paint_waits() -> Result<()> {
        session::drive(async {
            let mail = mailbox();
            let mut log = Log::default();
            let mut host = LogHost::new(&mail, &mut log, [None; 2]);
            host.start([100, 41])?;
            host.next_paint = Instant::now() + Duration::from_secs(3600);
            assert!(host.enqueue(Output::Stdout, b"abc")?);
            assert!(host.enqueue(Output::Stderr, b"\x07")?);
            assert_eq!(host.completed(Output::Stdout)?, 3);
            assert_eq!(host.completed(Output::Stderr)?, 1);
            assert!(mail.pending.lock().unwrap().is_none());

            // No further packet is needed to publish a coalesced update.
            host.next_paint = Instant::now();
            host.ready(false).await?;
            assert_eq!(host.completed(Output::Stdout)?, 0);
            assert_eq!(host.completed(Output::Stderr)?, 0);
            let snapshot = mail.pending.lock().unwrap().take().unwrap();
            assert_eq!(snapshot.offsets, [103, 42]);
            assert_eq!(snapshot.stdout, "abc");
            assert_eq!(snapshot.stderr, "\u{fffd}");
            assert!(host.ready(true).await.is_err());
            Ok(())
        })
    }

    #[test]
    fn an_immediate_gap_cannot_replace_a_requested_cursor() -> Result<()> {
        let requested = [Some(100), Some(41)];
        let mut cursor = Observer::new(requested);
        let status = ObserveStatus {
            base: [1, 41],
            eof: [None; 2],
            gap: [Some(4), None],
            truncated: false,
        };
        // The transport allows a different base for a gapped stream.
        cursor.receive(ObserveMessage::Status(status))?;
        let start = initial_offsets(requested, status.base);
        assert_eq!(cursor.committed(), Some(start));
        assert_eq!(next_offsets(start, cursor.gap().unwrap()), [100, 41]);
        assert_eq!(initial_offsets([None; 2], status.base), [1, 41]);
        Ok(())
    }

    #[test]
    fn only_a_delivered_gap_can_enable_resubscription_and_stop_retires_it() {
        let observer = Args::parse_from(["shellport", "-i", "viewer", "--observe", REF, "host"])
            .take_observer()
            .unwrap();
        let wakes = Arc::new(AtomicUsize::new(0));
        let count = wakes.clone();
        let mail = Arc::new(Mailbox {
            stop: Cancellation::default(),
            wake: Arc::new(move || {
                count.fetch_add(1, Ordering::Relaxed);
            }),
            pending: Mutex::default(),
        });
        let mut stream = Observation {
            target: observer.0,
            mail: mail.clone(),
            gap: Cell::default(),
        };
        let mut log = Log::default();
        let offsets = next_offsets([11, 23], [Some(15), None]);
        assert_eq!(offsets, [15, 23]);
        assert_eq!(next_offsets(offsets, [Some(5), Some(11)]), offsets);
        mail.publish(log.snapshot(State::Live));
        mail.publish(log.snapshot(State::Gap(offsets)));
        assert_eq!(wakes.load(Ordering::Relaxed), 1);
        assert!(stream.resume().is_err());
        assert_eq!(stream.poll().unwrap().state, State::Gap(offsets));
        assert_eq!(stream.gap.get(), Some(offsets));
        stream.stop();
        mail.publish(log.snapshot(State::Live));
        assert_eq!(stream.poll().unwrap().state, State::Stopped);
        assert!(stream.poll().is_none());
        assert!(stream.resume().is_err());
    }
}
