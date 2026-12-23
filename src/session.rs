//! Run one ShellGuard attachment on its own worker. ShellGuard drives
//! login, delivery, repaint validation, and rekey. The UI supplies ordered
//! input and consumes complete images without owning the link or signer.

use std::{
    env,
    net::SocketAddr,
    path::{Path, PathBuf},
    sync::Arc,
};

use crate::authority::{ObserverBinding, Permit, Signer};
use anyhow::{Context, Result, bail, ensure};
use shellguard::tokio::{Cancellation, Decision, Link, terminal};
use shellguard_client::{activity::Activity, terminal::Record};
use shellguard_protocol::{
    HandshakeProtocol, LoginReply, MAX_INPUT, SessionRequest, account, config_dir, keys,
};
use tokio::{
    net::UdpSocket,
    sync::mpsc::{Receiver, error::TryRecvError},
};
use zeroize::Zeroizing;

/// Transport settings carry no authority to choose a signed operation.
#[derive(Clone, Default)]
pub struct Options {
    pub config_dir: Option<PathBuf>,
    pub identity: Option<PathBuf>,
    pub certificate: Option<PathBuf>,
    pub user: Option<String>,
    pub ml_kem: bool,
    pub(crate) observer: Option<Arc<ObserverBinding>>,
}

impl Options {
    pub(crate) fn directory(&self) -> Result<PathBuf> {
        config_dir(
            self.config_dir
                .clone()
                .or_else(|| env::var_os("SHELLGUARD_DIR").map(PathBuf::from)),
        )
    }

    // Argument validation and the actual worker must agree on implicit paths.
    pub(crate) fn paths(&self, directory: &Path) -> (PathBuf, PathBuf) {
        let private = self
            .identity
            .clone()
            .unwrap_or_else(|| directory.join("id_ed25519"));
        let certificate = self.certificate.clone().unwrap_or_else(|| {
            let mut path = private.as_os_str().to_owned();
            path.push("-cert.pub");
            path.into()
        });
        (private, certificate)
    }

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

/// The driver has already validated the entire repaint. Move the resulting
/// text directly into the latest-image slot without reparsing the grammar.
pub enum Event {
    Screen(String),
    /// A display hint without PTY text, profile IDs, or input authority.
    Activity(Activity),
    /// The PTY accepted a resize. Reflow even if subsequent pulls return
    /// Current because the serialized repaint did not change.
    Resized((u16, u16)),
    Closed,
    /// Confirmed detach of the numbered shell slot from the welcome.
    Detached(u8),
}

/// Each worker drives its own link. Keep blocking setup and thread teardown
/// off the window thread, and drop the runtime when this attachment ends.
pub(crate) fn drive<T>(future: impl Future<Output = Result<T>>) -> Result<T> {
    tokio::runtime::Builder::new_current_thread()
        .enable_io()
        .enable_time()
        .build()?
        .block_on(future)
}

/// The address selects a route. Only the configured peer key authenticates
/// the device at the far end.
pub(crate) async fn connect(
    options: Options,
    addr: SocketAddr,
    stop: &Cancellation,
) -> Result<(Link, Signer)> {
    ensure!(!stop.is_cancelled(), "Cancelled");
    let protocol = options.protocol()?;
    let dir = options.directory()?;
    let (private, certificate) = options.paths(&dir);
    let user = match options.user {
        Some(user) => user,
        None => account()?,
    };
    ensure!(!user.is_empty(), "missing login name");
    let peer = keys::peer(&dir)?;
    let signer = Signer::load(
        &private,
        &certificate,
        user,
        options.observer.as_deref(),
        addr,
        peer,
    )?;

    let socket = UdpSocket::bind(if addr.is_ipv4() {
        "0.0.0.0:0"
    } else {
        "[::]:0"
    })
    .await?;
    let mut link = Link::initiator(socket, addr, keys::secret(&dir)?, peer, protocol).await?;
    // Key loading can block. Check again before the first datagram.
    ensure!(!stop.is_cancelled(), "Cancelled");
    link.connect()?;
    Ok((link, signer))
}

/// Run one approved shell. Only a matching receipt confirms detach.
/// Closing the window cancels the worker and discards its pending input.
pub fn run(
    options: Options,
    permit: Permit,
    addr: SocketAddr,
    size: (u16, u16),
    input: Receiver<Input>,
    stop: Cancellation,
    mut emit: impl FnMut(Event) -> Result<()> + Send,
) -> Result<()> {
    ensure!(
        matches!(
            permit.request(),
            SessionRequest::New(_) | SessionRequest::Resume(_)
        ),
        "expected an interactive shell permit"
    );
    drive(async {
        let (link, signer) = connect(options, addr, &stop).await?;
        let admission = link
            .terminal(
                permit.request(),
                size,
                stop.clone(),
                |binding, nonce, op| signer.sign(&permit, binding, nonce, op, stop.is_cancelled()),
            )
            .await?;
        drop(signer);
        let shell = match admission {
            Decision::Attached(shell) => shell,
            Decision::Reply(reply) => bail!(
                "{}",
                match reply {
                    LoginReply::Denied => "login refused",
                    LoginReply::Full => "session limit reached, use -r to resume",
                    LoginReply::Unavailable => "session unavailable, check sg sessions",
                    LoginReply::Exists => "session already exists, use -r -S NAME to resume",
                    LoginReply::Busy => "listener busy, check sg sessions before retrying",
                    LoginReply::Sessions(_) =>
                        "multiple detached sessions, use -r -S NAME or NUMBER",
                    LoginReply::Jobs(_) => "unexpected job reply",
                }
            ),
        };

        let number = shell.number();
        let mut pane = Pane {
            rx: input,
            inbox: Inbox::default(),
            live: false,
            emit: &mut emit,
        };
        let end = shell.run(&mut pane).await?;
        emit(match end {
            terminal::End::Closed => Event::Closed,
            terminal::End::Detached => Event::Detached(number),
        })
    })
}

struct Pane<F> {
    rx: Receiver<Input>,
    inbox: Inbox,
    live: bool,
    emit: F,
}

impl<F: FnMut(Event) -> Result<()> + Send> terminal::Host for Pane<F> {
    fn event(&mut self, event: terminal::Event) -> Result<()> {
        match event {
            terminal::Event::Screen(image) => {
                (self.emit)(Event::Screen(image))?;
                self.live = true;
                Ok(())
            }
            terminal::Event::Activity(activity) => (self.emit)(Event::Activity(activity)),
            terminal::Event::Resized(size) => (self.emit)(Event::Resized(size)),
        }
    }

    fn input(&mut self) -> Result<Option<terminal::Input>> {
        if !self.live {
            return Ok(None);
        }
        Ok(self.inbox.next(&mut self.rx)?.map(|input| match input {
            Input::Keys(keys) => terminal::Input::Record(Record::Keys(keys)),
            Input::Resize(cols, rows) => terminal::Input::Record(Record::Resize(cols, rows)),
            Input::Detach => terminal::Input::Detach,
        }))
    }

    async fn ready(&mut self) -> Result<()> {
        // Before the first image, only the network can make progress.
        if !self.live {
            return std::future::pending().await;
        }
        // A cancelled recv consumes nothing. If it wins the race, save the
        // event until the driver checks the binding again and calls input.
        if self.inbox.buffered.is_none() {
            self.inbox.buffered = Some(self.rx.recv().await.context("input channel closed")?);
        }
        Ok(())
    }
}

/// A paste can span many packets. Hold at most one event outside the
/// bounded channel and move an offset over the unsent suffix.
#[derive(Default)]
struct Inbox {
    buffered: Option<Input>,
    offset: usize,
}

impl Inbox {
    fn next(&mut self, rx: &mut Receiver<Input>) -> Result<Option<Input>> {
        let mut event = match self.buffered.take() {
            Some(event) => event,
            None => match rx.try_recv() {
                Ok(event) => event,
                Err(TryRecvError::Empty) => return Ok(None),
                Err(TryRecvError::Disconnected) => bail!("input channel closed"),
            },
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
    use terminal::Host;
    use tokio::sync::mpsc::channel;

    #[tokio::test]
    async fn readiness_preserves_input_until_the_driver_accepts_it() -> Result<()> {
        let (tx, rx) = channel(2);
        let mut pane = Pane {
            rx,
            inbox: Inbox::default(),
            live: false,
            emit: |_| Ok(()),
        };
        tx.try_send(Input::Resize(90, 30)).unwrap();
        pane.event(terminal::Event::Activity(Activity::interactive()))?;
        assert!(pane.input()?.is_none());
        tokio::select! {
            biased;
            _ = pane.ready() => panic!("input woke a pane before its first image"),
            () = std::future::ready(()) => {}
        }
        pane.event(terminal::Event::Screen(String::new()))?;
        pane.ready().await?;
        pane.ready().await?;
        assert!(matches!(
            pane.input()?,
            Some(terminal::Input::Record(Record::Resize(90, 30)))
        ));
        tokio::select! {
            biased;
            _ = pane.ready() => panic!("empty queue was ready"),
            () = std::future::ready(()) => {}
        }
        tx.try_send(Input::Detach).unwrap();
        pane.ready().await?;
        assert!(matches!(pane.input()?, Some(terminal::Input::Detach)));
        assert!(pane.input()?.is_none());
        Ok(())
    }

    #[test]
    fn batch_keys_without_crossing_resize_or_detach() -> Result<()> {
        let (tx, mut rx) = channel(8);
        let mut inbox = Inbox::default();
        for input in [
            Input::Keys(Zeroizing::new(b"a".to_vec())),
            Input::Keys(Zeroizing::new(b"b".to_vec())),
            Input::Resize(100, 25),
            Input::Resize(100, 30),
            Input::Keys(Zeroizing::new(vec![b'x'; MAX_INPUT + 1])),
            Input::Detach,
        ] {
            tx.try_send(input).unwrap();
        }
        assert!(matches!(inbox.next(&mut rx)?, Some(Input::Keys(b)) if b.as_slice() == b"ab"));
        assert!(matches!(inbox.next(&mut rx)?, Some(Input::Resize(100, 30))));
        assert!(matches!(inbox.next(&mut rx)?, Some(Input::Keys(b)) if b.len() == MAX_INPUT));
        assert!(matches!(inbox.next(&mut rx)?, Some(Input::Keys(b)) if b.as_slice() == b"x"));
        assert!(matches!(inbox.next(&mut rx)?, Some(Input::Detach)));
        assert!(inbox.next(&mut rx)?.is_none());
        Ok(())
    }
}
