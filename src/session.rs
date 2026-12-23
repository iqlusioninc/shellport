//! One worker owns one ShellGuard attachment. Login, delivery, and rekey
//! decisions stay in shellguard-client. The UI supplies ordered input and
//! consumes complete repaints without touching the socket or signing key.

use std::{
    env,
    net::{SocketAddr, UdpSocket},
    path::PathBuf,
    sync::mpsc::{Receiver, RecvTimeoutError},
    thread,
    time::{Duration, Instant},
};

use crate::authority::{Permit, Signer};
use anyhow::{Context, Result, bail, ensure};
use shellguard_client::{
    activity::Activity,
    continuity::Handover,
    login::{Admission, Login},
    terminal::{Action, Detach, Event as TerminalEvent, Record, Terminal},
};
use shellguard_protocol::{
    Delivery, HandshakeProtocol, Link, LoginReply, MAX_INPUT, Msg, SessionRequest, account,
    config_dir, keys, parse, parse_jobs,
};
use zeroize::Zeroizing;

// Link has a nonblocking socket. Check it frequently during exchanges.
// Once the server confirms an idle screen, sleep until input or the next
// pull. These are scheduling hints. Terminal owns all actual deadlines.
const TURN: Duration = Duration::from_millis(3);
const AFTER_SCREEN: Duration = Duration::from_millis(32);
const IDLE: Duration = Duration::from_millis(50);

/// Transport settings carry no authority to choose a signed operation.
#[derive(Clone, Default)]
pub struct Options {
    pub config_dir: Option<PathBuf>,
    pub identity: Option<PathBuf>,
    pub certificate: Option<PathBuf>,
    pub user: Option<String>,
    pub ml_kem: bool,
}

impl Options {
    fn protocol(&self) -> Result<HandshakeProtocol> {
        if self.ml_kem {
            #[cfg(feature = "ml-kem")]
            return Ok(HandshakeProtocol::TailscaleHybrid);
            #[cfg(not(feature = "ml-kem"))]
            bail!("rebuild Shellport with --features ml-kem");
        }
        Ok(HandshakeProtocol::WireGuard)
    }
}

/// Send these on a bounded channel unique to this connection. Keys and
/// resizes share the same sequence space. Detach waits for preceding ACKs.
pub enum Input {
    Keys(Zeroizing<Vec<u8>>),
    Resize(u16, u16),
    Detach,
}

/// A screen is borrowed for the callback only. Validate the whole repaint
/// before publishing it. Never forward partial frame chunks as terminal I/O.
pub enum Event<'a> {
    Screen(&'a [u8]),
    /// A display hint without PTY text, profile IDs, or input authority.
    Activity(Activity),
    /// The PTY accepted a resize. Reflow even if subsequent pulls return
    /// Current because the serialized repaint did not change.
    Resized((u16, u16)),
    Closed,
    /// Confirmed detach of the numbered shell slot from the welcome.
    Detached(u8),
}

/// Connect directly over UDP. The address selects a route. Only the
/// configured peer key authenticates the device at the far end.
pub(crate) fn connect(
    options: Options,
    addr: SocketAddr,
    cancelled: &impl Fn() -> bool,
) -> Result<Option<(Link, Signer)>> {
    let protocol = options.protocol()?;
    let dir = config_dir(
        options
            .config_dir
            .or_else(|| env::var_os("SHELLGUARD_DIR").map(PathBuf::from)),
    )?;
    let user = match options.user {
        Some(user) => user,
        None => account()?,
    };
    ensure!(!user.is_empty(), "missing login name");
    let private = options.identity.unwrap_or_else(|| dir.join("id_ed25519"));
    let certificate = options.certificate.unwrap_or_else(|| {
        let mut path = private.as_os_str().to_owned();
        path.push("-cert.pub");
        path.into()
    });
    let signer = Signer::load(&private, &certificate, user)?;

    let socket = UdpSocket::bind(if addr.is_ipv4() {
        "0.0.0.0:0"
    } else {
        "[::]:0"
    })?;
    let secret = keys::secret(&dir)?;
    let peer = keys::peer(&dir)?;
    // Link construction sends the first handshake. Loading the identity
    // and pairing can have blocked on disk while the user cancelled.
    if cancelled() {
        return Ok(None);
    }
    let link = Link::new_with_protocol(socket, Some(addr), secret, peer, protocol)?;
    Ok(Some((link, signer)))
}

/// One attempt survives lost packets, including a lost welcome. Only a
/// read-only job query may restart once across a rekey, within its budget.
#[expect(
    clippy::disallowed_methods,
    reason = "each login starts from a frozen permit"
)]
pub(crate) fn authenticate(
    link: &mut Link,
    signer: &Signer,
    size: (u16, u16),
    permit: &Permit,
    cancelled: &impl Fn() -> bool,
) -> Result<Option<Admission>> {
    let request = permit.request();
    let jobs = matches!(request, SessionRequest::Jobs(_));
    let decode = if jobs { parse_jobs } else { parse };
    let mut login = Login::new(keys::random()?, size, request, Duration::ZERO)?;
    let mut proof_sent = false;
    let mut exchange = || -> Result<Option<Admission>> {
        let start = Instant::now();
        while !cancelled() {
            link.tick()?;
            let packet = link.recv()?;
            login.refresh_query(|| link.sending_binding(), keys::random)?;
            if let Some((received, packet)) = packet
                && let Some(message) = decode(&packet)
                && let Some(admission) = login.accept(
                    start.elapsed(),
                    received,
                    message,
                    || link.sending_binding(),
                    |binding, nonce, request| {
                        signer.sign(permit, binding, nonce, request, cancelled())
                    },
                )?
            {
                return Ok(Some(admission));
            }
            // Signing can outlive an Escape in the window. Check again
            // before submitting the proof, including between fragments.
            login.transmit(start.elapsed(), |binding, message| {
                if cancelled() {
                    return Ok(Delivery::Retry);
                }
                if let Some(binding) = binding {
                    let delivery = message.send_on(link, binding)?;
                    proof_sent |= matches!(delivery, Delivery::Sent(_));
                    Ok(delivery)
                } else {
                    Ok(message.send(link)?.map_or(Delivery::Retry, Delivery::Sent))
                }
            })?;
            thread::sleep(TURN);
        }
        Ok(None)
    };
    // A failed exchange after proof submission may have started or
    // resumed a shell. An explicit denial still returns an Admission here.
    let result = exchange();
    if proof_sent && !jobs {
        result.context("login unconfirmed, check sg sessions before retrying")
    } else {
        result
    }
}

/// Run on a worker thread. Dimensions are columns then rows. Enable the
/// keyboard only after the first screen. Set cancelled on window
/// close to abandon the link, even during a rekey or an outstanding write.
/// Only an explicit Detach with a matching receipt reports Detached.
pub fn run(
    options: Options,
    permit: Permit,
    addr: SocketAddr,
    size: (u16, u16),
    input: Receiver<Input>,
    cancelled: impl Fn() -> bool,
    mut emit: impl FnMut(Event<'_>) -> Result<()>,
) -> Result<()> {
    if cancelled() {
        return Ok(());
    }
    let Some((mut link, signer)) = connect(options, addr, &cancelled)? else {
        return Ok(());
    };
    let Some(admission) = authenticate(&mut link, &signer, size, &permit, &cancelled)? else {
        return Ok(());
    };
    drop(signer);
    let (session, binding, key, number) = match admission {
        Admission::Attached {
            session,
            binding,
            key,
            number,
        } => (session, binding, key, number),
        Admission::Reply(reply) => bail!(
            "{}",
            match reply {
                LoginReply::Denied => "login refused",
                LoginReply::Full => "session limit reached, use -r to resume",
                LoginReply::Unavailable => "session unavailable, check sg sessions",
                LoginReply::Exists => "session already exists, use -r -S NAME to resume",
                LoginReply::Busy => "listener busy, check sg sessions before retrying",
                LoginReply::Sessions(_) => "multiple detached sessions, use -r -S NAME or NUMBER",
                LoginReply::Jobs(_) => "unexpected job reply",
            }
        ),
        Admission::Jobs { .. } => bail!("unexpected job admission"),
    };

    let start = Instant::now();
    let mut shell = Terminal::new(session, binding, Duration::ZERO);
    // An authenticated attachment can be idle before its first repaint.
    // Publish that fact separately. Only a real image enables pane input.
    emit(Event::Activity(Activity::interactive()))?;
    let mut inbox = Inbox::default();
    let mut live = false;
    let mut moving: Option<Handover<'_>> = None;
    while !cancelled() {
        link.tick()?;
        if let Some(transfer) = moving.as_mut() {
            // Leave pending input inside Terminal until the move is confirmed.
            // The next pull after moved() requests a complete image.
            let packet = link.recv()?;
            let incoming = packet
                .as_ref()
                .and_then(|(binding, bytes)| parse(bytes).map(|msg| (*binding, msg)));
            let result = transfer.step(
                start.elapsed(),
                link.sending_binding(),
                incoming,
                keys::random,
                |binding, msg| msg.send_on(&mut link, binding),
            );
            let confirmed = if shell.pending() {
                result.context("rekey failed with unconfirmed input")?
            } else {
                result?
            };
            if let Some(point) = confirmed {
                shell.moved(point, start.elapsed());
                moving = None;
            } else {
                thread::sleep(TURN);
            }
            continue;
        }

        // Bound work per turn so a burst of screen chunks cannot starve
        // input and timers. Recheck the sending binding after each receive.
        let mut sleep_until = None;
        for _ in 0..32 {
            let Some((received, packet)) = link.recv()? else {
                break;
            };
            let Some(message) = parse(&packet) else {
                continue;
            };
            let local = link.sending_binding();
            // Match Terminal's pull intervals when the last packet
            // completed a request. Waiting on the input channel lets a
            // key interrupt this sleep. Any subsequent packet cancels it.
            let now = start.elapsed();
            sleep_until = match message {
                Msg::Current(scope) if scope.id == session && local == Some(received) => {
                    Some(now + IDLE)
                }
                _ => None,
            };
            match shell.accept(now, received, local, message)? {
                TerminalEvent::Screen(frame) => {
                    sleep_until = Some(now + AFTER_SCREEN);
                    emit(Event::Screen(frame))?;
                    live = true;
                }
                TerminalEvent::Signals(snapshot) => {
                    // Terminal has checked the binding, scope, and revision.
                    // Project the whole snapshot so a clear replaces a hint.
                    emit(Event::Activity(Activity::terminal(&snapshot)))?;
                }
                TerminalEvent::Closed => return emit(Event::Closed),
                TerminalEvent::None => {
                    if let Some(size) = inbox.confirmed_resize(&shell) {
                        emit(Event::Resized(size))?;
                    }
                }
            }
        }

        // Processing a burst can overlap window close or input overload.
        // Do not dequeue another record after observing cancellation.
        if cancelled() {
            return Ok(());
        }
        match shell.poll(start.elapsed(), link.sending_binding())? {
            Action::Handover { from, target } => {
                moving = Some(Handover::new(
                    session,
                    from,
                    target,
                    keys::random()?,
                    &key,
                    start.elapsed(),
                )?);
                continue;
            }
            Action::Wait => {}
            Action::Probe(binding) => {
                Msg::Ping(keys::random()?).send_on(&mut link, binding)?;
            }
            Action::Ready => {
                if live
                    && !shell.pending()
                    && let Some(input) = inbox.next(&input)?
                {
                    match input {
                        Input::Keys(bytes) => shell.queue(Record::Keys(bytes))?,
                        Input::Resize(cols, rows) => inbox.resize(&mut shell, cols, rows)?,
                        Input::Detach => {
                            let request = shell.detach(Duration::ZERO)?;
                            if detach(&mut link, request, &cancelled)? {
                                emit(Event::Detached(number))?;
                            }
                            return Ok(());
                        }
                    }
                }
                shell.transmit(start.elapsed(), |binding, msg| {
                    sleep_until = None;
                    msg.send_on(&mut link, binding)
                })?;
                if live && !shell.pending() {
                    let delay = sleep_until.map_or(TURN, |t| t.saturating_sub(start.elapsed()));
                    inbox.wait(&input, delay)?;
                    continue;
                }
            }
        }
        thread::sleep(TURN);
    }
    Ok(())
}

fn detach(link: &mut Link, mut request: Detach, cancelled: &impl Fn() -> bool) -> Result<bool> {
    let start = Instant::now();
    while !cancelled() {
        link.tick()?;
        request.transmit(start.elapsed(), |binding, msg| msg.send_on(link, binding))?;
        if let Some((binding, packet)) = link.recv()?
            && let Some(msg) = parse(&packet)
            && request.accept(binding, msg)?
        {
            return Ok(true);
        }
        thread::sleep(TURN);
    }
    Ok(false)
}

/// Hold at most one event outside the bounded channel. A paste can span
/// many packets. Advance an offset instead of shifting the unsent suffix.
#[derive(Default)]
struct Inbox {
    buffered: Option<Input>,
    offset: usize,
    pending_size: Option<(u16, u16)>,
}

impl Inbox {
    // Terminal owns the single unacknowledged record, including during
    // handover. Keep only its dimensions here. A stale or reordered ACK
    // cannot release that slot, and a later queued resize cannot replace it.
    fn resize(&mut self, shell: &mut Terminal, cols: u16, rows: u16) -> Result<()> {
        shell.queue(Record::Resize(cols, rows))?;
        self.pending_size = Some((cols, rows));
        Ok(())
    }

    fn confirmed_resize(&mut self, shell: &Terminal) -> Option<(u16, u16)> {
        if shell.pending() {
            return None;
        }
        self.pending_size.take()
    }

    fn wait(&mut self, rx: &Receiver<Input>, timeout: Duration) -> Result<()> {
        if self.buffered.is_none() {
            match rx.recv_timeout(timeout) {
                Ok(input) => self.buffered = Some(input),
                Err(RecvTimeoutError::Timeout) => {}
                Err(RecvTimeoutError::Disconnected) => bail!("input channel closed"),
            }
        }
        Ok(())
    }

    fn next(&mut self, rx: &Receiver<Input>) -> Result<Option<Input>> {
        self.wait(rx, Duration::ZERO)?;
        let Some(mut event) = self.buffered.take() else {
            return Ok(None);
        };
        if let Input::Keys(bytes) = &event {
            ensure!(
                (1..=128 * 1024).contains(&bytes.len()),
                "invalid key event length"
            );
            if bytes.len() > MAX_INPUT {
                let end = (self.offset + MAX_INPUT).min(bytes.len());
                let part = Zeroizing::new(bytes[self.offset..end].to_vec());
                if end < bytes.len() {
                    self.buffered = Some(event);
                    self.offset = end;
                } else {
                    self.offset = 0;
                }
                return Ok(Some(Input::Keys(part)));
            }
        }

        // A slow link can collect dozens of keystrokes per ACK. Batch only
        // adjacent events that are ready now. A resize is an ordering barrier
        // for keys, though intermediate sizes can be skipped during a drag.
        for _ in 0..32 {
            let Ok(next) = rx.try_recv() else { break };
            match (&mut event, &next) {
                (Input::Resize(..), Input::Resize(..)) => event = next,
                (Input::Keys(a), Input::Keys(b))
                    if !b.is_empty() && b.len() <= MAX_INPUT - a.len() =>
                {
                    if a.capacity() < a.len() + b.len() {
                        let mut room = Zeroizing::new(Vec::with_capacity(MAX_INPUT));
                        room.extend_from_slice(a);
                        *a = room;
                    }
                    a.extend_from_slice(b);
                }
                _ => {
                    self.buffered = Some(next);
                    break;
                }
            }
        }
        Ok(Some(event))
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::sync::mpsc::sync_channel;

    #[test]
    fn resize_tracks_the_confirmed_input_slot_across_handover() -> Result<()> {
        use shellguard_protocol::{Scope, handover::Point};

        let old = Scope {
            id: [1; 16],
            epoch: 0,
        };
        let new = Scope { epoch: 1, ..old };
        let a = [2; 32];
        let b = [3; 32];
        let now = Duration::ZERO;
        let mut shell = Terminal::new(old.id, a, now);
        let mut inbox = Inbox::default();
        inbox.resize(&mut shell, 90, 30)?;
        let mut sent = None;
        shell.transmit(now, |binding, msg| {
            if let Msg::Resize(_, seq, cols, rows) = msg {
                sent = Some((binding, seq, cols, rows));
            }
            Ok(Delivery::Sent(binding))
        })?;
        assert_eq!(sent, Some((a, 1, 90, 30)));
        // Current and an ACK crossing the rekey cannot confirm the size.
        shell.accept(now, a, Some(a), Msg::Current(old))?;
        assert_eq!(inbox.confirmed_resize(&shell), None);
        shell.accept(now, a, Some(b), Msg::Ack(old, 1))?;
        assert_eq!(inbox.confirmed_resize(&shell), None);
        shell.moved(
            Point {
                binding: b,
                epoch: 1,
            },
            now,
        );
        assert_eq!(inbox.confirmed_resize(&shell), None);
        shell.accept(now, b, Some(b), Msg::Ack(old, 1))?;
        assert_eq!(inbox.confirmed_resize(&shell), None);
        shell.accept(now, b, Some(b), Msg::Ack(new, 1))?;
        assert_eq!(inbox.confirmed_resize(&shell), Some((90, 30)));
        assert_eq!(inbox.confirmed_resize(&shell), None);

        inbox.resize(&mut shell, 100, 40)?;
        shell.accept(now, b, Some(b), Msg::Ack(new, 1))?;
        assert_eq!(inbox.confirmed_resize(&shell), None);
        shell.accept(now, b, Some(b), Msg::Ack(new, 2))?;
        assert_eq!(inbox.confirmed_resize(&shell), Some((100, 40)));
        Ok(())
    }

    #[test]
    fn batch_keys_without_crossing_resize_or_detach() -> Result<()> {
        let (tx, rx) = sync_channel(8);
        let mut inbox = Inbox::default();
        for input in [
            Input::Keys(Zeroizing::new(b"a".to_vec())),
            Input::Keys(Zeroizing::new(b"b".to_vec())),
            Input::Resize(100, 25),
            Input::Resize(100, 30),
            Input::Keys(Zeroizing::new(vec![b'x'; MAX_INPUT + 1])),
            Input::Detach,
        ] {
            tx.send(input).unwrap();
        }
        assert!(matches!(inbox.next(&rx)?, Some(Input::Keys(b)) if b.as_slice() == b"ab"));
        assert!(matches!(inbox.next(&rx)?, Some(Input::Resize(100, 30))));
        assert!(matches!(inbox.next(&rx)?, Some(Input::Keys(b)) if b.len() == MAX_INPUT));
        assert!(matches!(inbox.next(&rx)?, Some(Input::Keys(b)) if b.as_slice() == b"x"));
        assert!(matches!(inbox.next(&rx)?, Some(Input::Detach)));
        assert!(inbox.next(&rx)?.is_none());
        Ok(())
    }
}
