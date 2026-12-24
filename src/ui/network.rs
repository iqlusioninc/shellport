//! Local powerbox for one network service. Only the focused chooser can
//! delegate. Retained callbacks hold a revision and a choice, never a plan.

use super::{Tab, Window, button, code, gray, label, rule};
use rune::{El, Key, KeyEvent, ScrollSpec, Tx, Waker, col, el, row};
use shellport::network::{Lease, Operation, Powerbox, Running, State, Summary};
use shellport::{Review, Revision};

const SCROLL: &str = "network-details";

pub(crate) struct Panel {
    info: Summary,
    host: String,
    offer: Option<Powerbox>,
    lease: Lease,
    worker: Option<Running>,
    state: Option<State>,
    focused: bool,
    review: Review,
}

impl Panel {
    pub(crate) fn new(offer: Powerbox) -> Self {
        let info = offer.summary().clone();
        Self {
            host: info.endpoint.to_string(),
            info,
            offer: Some(offer),
            lease: Lease::Full,
            worker: None,
            state: None,
            focused: false,
            review: Review::default(),
        }
    }

    pub(crate) fn host(&self) -> &str {
        &self.host
    }

    pub(crate) fn name(&self) -> &str {
        &self.info.name
    }

    pub(crate) fn description(&self) -> &'static str {
        match self.state {
            None if self.offer.is_some() => "Review",
            None => "Declined",
            Some(State::Running) => "In progress",
            Some(State::Listening(_)) => "Listening",
            Some(State::Stopping) => "Stopping",
            Some(State::Stopped) => "Stopped",
            Some(State::Confirmed) => "Published",
            Some(State::Unknown) => "Outcome unknown",
            Some(State::Failed(_)) => "Service ended",
        }
    }

    pub(crate) fn attention(&self) -> bool {
        matches!(self.state, Some(State::Failed(_) | State::Unknown))
    }

    // Retire retained presses on blur, modal entry and pane switches.
    // Returning to the same request requires a new click.
    pub(crate) fn focus(&mut self, focused: bool) {
        if self.focused != focused {
            self.focused = focused;
            self.review.renew();
        }
    }

    fn set(&mut self, state: State) {
        if !matches!(
            state,
            State::Running | State::Listening(_) | State::Stopping
        ) {
            self.worker = None;
        }
        self.state = Some(state);
        self.review.renew();
    }

    pub(crate) fn poll(&mut self) -> bool {
        let Some(next) = self.worker.as_ref().and_then(Running::poll) else {
            return false;
        };
        self.set(next);
        true
    }

    fn grant(&mut self, wake: Waker) {
        if let Some(offer) = self.offer.take() {
            let plan = offer.grant(self.lease);
            self.info = plan.summary().clone();
            match plan.start(wake) {
                Ok(worker) => {
                    self.worker = Some(worker);
                    self.set(State::Running);
                }
                Err(_) => self.set(State::Failed("Could not start the network worker.")),
            }
        }
    }

    fn lifetime(&self) -> El {
        let seconds = self.info.lease_seconds;
        if self.offer.is_none() || Lease::Short.seconds(&self.info) == seconds {
            return field("Local lease", format!("{seconds} seconds"));
        }

        // Changing duration is a local edit. Retire the previous button
        // path so a held click cannot approve a different duration.
        let revision = self.review.revision();
        let choice = |lease: Lease| {
            button(
                format!("{} s", lease.seconds(&self.info)),
                self.lease == lease,
                move |w, _| {
                    if let Some(panel) = current(w, revision)
                        && panel.offer.is_some()
                        && panel.lease != lease
                    {
                        panel.lease = lease;
                        panel.review.renew();
                    }
                },
            )
        };
        row()
            .key(format!("network-lease-{revision}"))
            .items_center()
            .gap(8.)
            .child(label("Local lease", 13., 450., 175).w(112.))
            .child(choice(Lease::Short))
            .child(choice(Lease::Full))
    }

    fn control(&self) -> El {
        let revision = self.review.revision();
        if self.offer.is_some() {
            let action = match self.info.operation {
                Operation::Local { .. } => "Listen here",
                Operation::Remote { .. } => "Listen on peer",
                Operation::Upload { .. } => "Send file",
                Operation::Download { .. } => "Save file",
            };
            let decline = button("Decline", false, move |w, _| {
                if let Some(panel) = current(w, revision)
                    && panel.offer.take().is_some()
                {
                    panel.review.renew();
                    super::activity::refresh(w);
                }
            });
            let grant = button(action, true, move |w, _| {
                let Some(wake) = w.wake.clone() else { return };
                if let Some(panel) = current(w, revision) {
                    panel.grant(wake);
                    super::activity::refresh(w);
                }
            });
            row().gap(8.).child(decline).child(grant)
        } else if matches!(self.state, Some(State::Running | State::Listening(_))) {
            button("Stop", false, move |w, _| {
                if let Some(panel) = current(w, revision)
                    && let Some(worker) = &mut panel.worker
                {
                    worker.stop();
                    panel.set(State::Stopping);
                }
            })
        } else {
            el()
        }
    }

    fn body(&self) -> El {
        let info = &self.info;
        let (title, first, second, caution) = match &info.operation {
            Operation::Local { listen, target } => (
                "Local forward",
                field(
                    "Local listener",
                    listener(match self.state {
                        Some(State::Listening(port)) => port,
                        _ => *listen,
                    }),
                ),
                field("Peer target", format!("127.0.0.1:{target}")),
                "Other local processes can use this listener to reach the peer's service.",
            ),
            Operation::Remote { listen, target } => (
                "Reverse forward",
                field("Peer listener", listener(*listen)),
                field("Local target", format!("127.0.0.1:{target}")),
                "Processes on the peer can reach this local service. Check the listening port on the peer.",
            ),
            Operation::Upload { path, bytes } => (
                "Upload",
                field("Local source", path),
                field("Bytes", bytes.to_string()),
                "This file will be sent to the peer. Keep the source unchanged until publication.",
            ),
            Operation::Download { path, bytes } => (
                "Download",
                field("Local destination", path),
                field("Bytes", bytes.to_string()),
                "The peer supplies the file. An existing destination will never be replaced.",
            ),
        };
        let mut body = col()
            .w_full()
            .max_w(640.)
            .gap(12.)
            .child(label(title, 22., 550., 247))
            .child(field("Service", &info.name))
            .child(field("Peer", format!("{}@{}", info.user, self.host)))
            .child(first)
            .child(second)
            .child(rule())
            .child(field(
                "Handshake",
                if info.hybrid { "Hybrid" } else { "WireGuard" },
            ))
            .child(field("Pairing", &info.pairing))
            .child(field("Identity", &info.identity))
            .child(field("Certificate", &info.certificate))
            .child(rule())
            .child(self.lifetime());
        let note = match &self.state {
            None if self.offer.is_none() => "No service was started.",
            Some(State::Unknown) => "Check the destination before starting another transfer.",
            Some(State::Failed(message)) => *message,
            Some(State::Confirmed) => "File publication confirmed.",
            Some(State::Stopped) => "The local worker stopped.",
            _ => caution,
        };
        body = body
            .child(label(note, 14., 450., 212).w_full().wrap_anywhere())
            .child(
                // Rune resolves a release by the held element's path.
                // Retire the path itself along with the callback.
                row()
                    .key(format!("network-control-{}", self.review.revision()))
                    .w_full()
                    .items_center()
                    .gap(8.)
                    .child(label(self.description(), 14., 600., 242))
                    .child(el().grow(1.))
                    .child(self.control()),
            );
        col()
            .key(SCROLL)
            .w_full()
            .h(0.)
            .min_h(0.)
            .grow(1.)
            .shrink()
            .items_center()
            .padding(20.)
            .fill(gray(0))
            .scroll(ScrollSpec::default())
            .child(body)
    }
}

fn listener(port: u16) -> String {
    if port == 0 {
        "127.0.0.1 (automatic port)".into()
    } else {
        format!("127.0.0.1:{port}")
    }
}

// Keep complete paths visible, including the filename at the very end.
fn field(name: &'static str, value: impl Into<String>) -> El {
    row()
        .w_full()
        .gap(12.)
        .child(label(name, 13., 450., 175).w(108.))
        .child(code(value).w(0.).min_w(0.).grow(1.).wrap_anywhere())
}

fn current(window: &mut Window, revision: Revision) -> Option<&mut Panel> {
    let panel = window.network.as_mut()?;
    let focused =
        window.tab == Tab::Network && window.active && !window.tools.modal() && panel.focused;
    let live = panel.offer.is_some()
        || (panel.worker.is_some()
            && matches!(panel.state, Some(State::Running | State::Listening(_))));
    panel
        .review
        .accepts(revision, focused, live)
        .then_some(panel)
}

pub(crate) fn view(window: &Window) -> El {
    let Some(panel) = &window.network else {
        return el();
    };
    rune::memo(SCROLL, panel.review.revision(), || panel.body())
}

pub(crate) fn key(event: &KeyEvent, tx: &mut Tx) {
    match event.key {
        Key::PageUp => tx.scroll_page(SCROLL, -1),
        Key::PageDown => tx.scroll_page(SCROLL, 1),
        Key::Home => tx.scroll_to_y(SCROLL, 0.),
        Key::End => tx.scroll_to_bottom(SCROLL),
        _ => {}
    }
}
