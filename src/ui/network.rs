//! Local powerbox for one network service. Only the focused chooser can
//! delegate. Retained callbacks hold a revision and a choice, never a plan.

use super::{Tab, Window, button, exact, fact, gray, label, rule};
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

    pub(super) fn relayout(&mut self) {
        self.review.renew();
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
            return fact("Local lease", format!("{seconds} seconds"));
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
            .test_id("Local lease")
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
                fact(
                    "Local listener",
                    listener(match self.state {
                        Some(State::Listening(port)) => port,
                        _ => *listen,
                    }),
                ),
                fact("Peer target", format!("127.0.0.1:{target}")),
                "Other local processes can use this listener to reach the peer's service.",
            ),
            Operation::Remote { listen, target } => (
                "Reverse forward",
                fact("Peer listener", listener(*listen)),
                fact("Local target", format!("127.0.0.1:{target}")),
                "Processes on the peer can reach this local service. Check the listening port on the peer.",
            ),
            Operation::Upload { path, bytes } => (
                "Upload",
                fact("Local source", exact(path)),
                fact("Bytes", bytes.to_string()),
                "This file will be sent to the peer. Keep the source unchanged until publication.",
            ),
            Operation::Download { path, bytes } => (
                "Download",
                fact("Local destination", exact(path)),
                fact("Bytes", bytes.to_string()),
                "The peer supplies the file. An existing destination will never be replaced.",
            ),
        };
        let mut body = col()
            .w_full()
            .max_w(640.)
            .gap(12.)
            .child(label(title, 22., 550., 247))
            .child(fact("Service", exact(&info.name)))
            .child(fact("Peer", format!("{}@{}", exact(&info.user), self.host)))
            .child(first)
            .child(second)
            .child(rule())
            .child(fact(
                "Handshake",
                if info.hybrid { "Hybrid" } else { "WireGuard" },
            ))
            .child(fact("Pairing", exact(&info.pairing)))
            .child(fact("Identity", exact(&info.identity)))
            .child(fact("Certificate", exact(&info.certificate)))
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

fn current(window: &mut Window, revision: Revision) -> Option<&mut Panel> {
    let fits = window.can_review(Tab::Network);
    let panel = window.network.as_mut()?;
    let focused =
        window.tab == Tab::Network && window.active && !window.tools.modal() && panel.focused;
    let live = (fits && panel.offer.is_some())
        || (panel.worker.is_some()
            && matches!(panel.state, Some(State::Running | State::Listening(_))));
    panel
        .review
        .accepts(revision, focused, live)
        .then_some(panel)
}

pub(super) fn view(window: &Window, fits: bool) -> El {
    let Some(panel) = &window.network else {
        return el();
    };
    if !fits && panel.offer.is_some() {
        return super::enlarge();
    }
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

#[cfg(test)]
mod tests {
    use super::*;
    use crate::ui::pixels::Viewport;
    use clap::Parser;
    use shellport::Args;

    fn offer(extra: &[&str]) -> Window {
        let mut w = Window::new(Args::parse_from(
            [
                "shellport",
                "--network",
                "alice@127.0.0.1:51822",
                "--network-dir",
                "/net",
                "--network-identity",
                "/key",
                "--name",
                "preview",
            ]
            .into_iter()
            .chain(extra.iter().copied()),
        ));
        w.active = true;
        w.sync_focus();
        w
    }

    #[test]
    fn a_held_network_choice_cannot_cross_a_hidden_review() {
        let mut w = offer(&["--upload", "/tmp/report", "--bytes", "42"]);
        w.wake = Some(std::sync::Arc::new(|| {}));
        let display = Viewport(560, 820, 1);
        let mut rt = display.runtime(w);
        display.held_resize(&mut rt, "Send file", |rt| {
            assert!(rt.find("Send file").is_none())
        });
        assert!(rt.state.network.as_ref().unwrap().offer.is_some());
        assert!(rt.state.network.as_ref().unwrap().worker.is_none());
        rt.click("Decline");
        assert!(rt.state.network.as_ref().unwrap().offer.is_none());
    }

    #[test]
    fn pixels_distinguish_file_choices() {
        let display = Viewport(480, 820, 1);
        let field = |path| {
            display.field(
                offer(&["--upload", path, "--bytes", "42"]),
                "Send file",
                "Local source",
            )
        };
        assert!(field("/tmp/local") == field("/tmp/local"));
        assert!(
            field("/tmp/local") != field("/tmp/local\u{fe0f}"),
            "variation selector"
        );
        assert!(field("/tmp/é") != field("/tmp/e\u{301}"), "normalization");
        let dest = |suffix| {
            display.field(
                offer(&[
                    "--download",
                    &format!("/tmp/{}{suffix}", "r".repeat(180)),
                    "--bytes",
                    "42",
                ]),
                "Save file",
                "Local destination",
            )
        };
        assert!(dest("a") != dest("b"));
        let bytes = |n| {
            display.field(
                offer(&["--download", "/tmp/new", "--bytes", n]),
                "Save file",
                "Bytes",
            )
        };
        assert!(bytes("4294967296") != bytes("4294967297"));
    }

    #[test]
    fn pixels_distinguish_service_credentials_and_escaped_paths() {
        let display = Viewport(420, 940, 1);
        let credential = |path| {
            display.field(
                offer(&[
                    "--network-certificate",
                    path,
                    "--upload",
                    "/tmp/test",
                    "--bytes",
                    "42",
                ]),
                "Send file",
                "Certificate",
            )
        };
        assert!(credential("/tmp/sign key") != credential(r"/tmp/sign\x20key"));
        let prefix = format!("/tmp/{}", "x".repeat(120));
        assert!(credential(&format!("{prefix}1")) != credential(&format!("{prefix}2")));
    }

    #[test]
    fn pixels_bind_both_loopback_ports_and_the_local_lease() {
        let display = Viewport(420, 720, 2);
        for (flag, action, listener, target) in [
            ("-L", "Listen here", "Local listener", "Peer target"),
            ("-R", "Listen on peer", "Peer listener", "Local target"),
        ] {
            let field = |from, to, name| {
                display.field(
                    offer(&[flag, &format!("127.0.0.1:{from}:127.0.0.1:{to}")]),
                    action,
                    name,
                )
            };
            assert!(field(3001, 3002, listener) != field(3003, 3002, listener));
            assert!(field(3001, 3002, target) != field(3001, 3003, target));
            // A change elsewhere in the same panel must not satisfy a
            // field-specific assertion.
            assert!(field(3001, 3002, target) == field(3003, 3002, target));
        }
        let lease = |short| {
            let mut w = offer(&["-L", "127.0.0.1:0:127.0.0.1:3000"]);
            if short {
                w.network.as_mut().unwrap().lease = Lease::Short;
            }
            display.field(w, "Listen here", "Local lease")
        };
        assert!(lease(true) != lease(false));
    }
}
