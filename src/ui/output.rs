//! Passive command output. The launch fixes the job and destination.
//! Only the observer authenticates and supplies continuation offsets.

use super::{Tab, Window, button, code, fact, gray, label, rule};
use rune::{Color, Cursor, El, Key, KeyEvent, ScrollSpec, Tx, Waker, col, el, row};
use shellport::observe::{JobObserver, Observation, Snapshot, State};
use shellport::{Review, Revision};

const STREAMS: [&str; 2] = ["Stdout", "Stderr"];
const SCROLL: &str = "output-scroll";

pub(crate) struct Panel {
    endpoint: String,
    reference: String,
    pending: Option<JobObserver>,
    reader: Option<Observation>,
    snapshot: Snapshot,
    review: Review,
    stop_review: Review,
    focused: bool,
    stream: usize,
}

fn blank(state: State) -> Snapshot {
    Snapshot {
        state,
        offsets: [0; 2],
        stdout: String::new(),
        stderr: String::new(),
        truncated: [false; 2],
    }
}

impl Panel {
    pub(crate) fn new(observer: JobObserver) -> Self {
        Self {
            endpoint: observer.endpoint().to_owned(),
            reference: observer.job().to_string(),
            pending: Some(observer),
            reader: None,
            snapshot: blank(State::Connecting),
            review: Review::default(),
            stop_review: Review::default(),
            focused: false,
            stream: 0,
        }
    }

    pub(crate) fn host(&self) -> &str {
        self.endpoint.rsplit('@').next().unwrap_or_default()
    }

    pub(crate) fn reference(&self) -> &str {
        &self.reference
    }

    pub(crate) fn description(&self) -> &'static str {
        match self.snapshot.state {
            State::Connecting => "Connecting",
            State::Live => "Receiving",
            State::Gap(_) => "Output gap",
            State::Complete => "End of output",
            State::Incomplete => "Incomplete output",
            State::Stopped => "Stopped watching",
            State::Failed(_) => "Observation failed",
        }
    }

    pub(crate) fn ready(&self) -> bool {
        !matches!(self.snapshot.state, State::Connecting)
    }

    pub(crate) fn attention(&self) -> bool {
        matches!(
            self.snapshot.state,
            State::Gap(_) | State::Incomplete | State::Failed(_)
        )
    }

    pub(crate) fn focus(&mut self, focused: bool) {
        if self.focused != focused {
            self.focused = focused;
            self.stop_review.renew();
            self.review.renew();
        }
    }

    pub(crate) fn start(&mut self, wake: Waker) {
        if let Some(observer) = self.pending.take() {
            match observer.start(wake) {
                Ok(reader) => self.reader = Some(reader),
                Err(error) => self.replace(blank(State::Failed(error.to_string()))),
            }
        }
    }

    pub(super) fn relayout(&mut self) {
        self.review.renew();
        self.stop_review.renew();
    }

    fn replace(&mut self, snapshot: Snapshot) {
        if !matches!(
            snapshot.state,
            State::Connecting | State::Live | State::Gap(_)
        ) {
            self.reader = None;
        }
        self.snapshot = snapshot;
        self.review.renew();
    }

    pub(crate) fn poll(&mut self) -> bool {
        let Some(next) = self.reader.as_ref().and_then(Observation::poll) else {
            return false;
        };
        self.replace(next);
        true
    }

    fn stop(&mut self) {
        self.pending = None;
        if let Some(mut reader) = self.reader.take() {
            reader.stop();
        }
        self.replace(blank(State::Stopped));
    }

    fn current_gap(&self, revision: Revision) -> bool {
        // A second gap could report the same offsets. Authorize only the
        // snapshot whose button was pressed, even across retained callbacks.
        self.review.accepts(
            revision,
            self.focused,
            matches!(self.snapshot.state, State::Gap(_)),
        )
    }

    fn resume(&mut self, revision: Revision, tx: &mut Tx) {
        if self.current_gap(revision)
            && let Some(reader) = &mut self.reader
        {
            tx.clear_text_selection();
            tx.scroll_to_bottom_instant(SCROLL);
            self.stop_review.renew();
            let next = match reader.resume() {
                Ok(()) => State::Connecting,
                Err(error) => State::Failed(error.to_string()),
            };
            self.replace(blank(next));
        }
    }

    fn select(&mut self, index: usize, tx: &mut Tx) {
        tx.instant();
        tx.clear_text_selection();
        self.stream = index;
        tx.scroll_to_bottom_instant(SCROLL);
    }

    fn stream_button(&self, index: usize) -> El {
        let selected = index == self.stream;
        let title = STREAMS[index];
        let offset = self.snapshot.offsets[index];
        let tail = if self.snapshot.truncated[index] {
            "  (tail only)"
        } else {
            ""
        };
        let detail = format!("Byte {offset}{tail}");
        col()
            .key(title)
            .role("tab")
            .checked(selected)
            .label(format!("{title}, {detail}"))
            .w(0.)
            .grow(1.)
            .min_w(0.)
            .px(10.)
            .py(6.)
            .gap(2.)
            .radius(5.)
            .cursor(Cursor::Pointer)
            .fill(gray(if selected { 51 } else { 17 }))
            .hover(gray(64))
            .on_press(move |w: &mut Window, tx: &mut Tx| {
                if let Some(panel) = focused(w) {
                    panel.select(index, tx);
                }
            })
            .child(label(title, 13., 600., if selected { 250 } else { 187 }))
            .child(label(detail, 12., 440., 174).truncate_middle())
    }

    fn body(&self, args: &shellport::Args, fits: bool) -> El {
        let mut header = row()
            .w_full()
            .gap(10.)
            .items_center()
            .child(label("Read only", 12., 600., 174))
            .child(
                label(self.host(), 14., 600., 240)
                    .min_w(0.)
                    .shrink()
                    .truncate_middle(),
            )
            .child(el().grow(1.));
        if self.reader.is_some() || self.pending.is_some() {
            // The stop control belongs to the observation, independently
            // of the snapshots streaming through it.
            let stop = self.stop_review.revision();
            header = header.key(format!("stop-observing-{stop}")).child(button(
                "Stop watching",
                false,
                move |w, tx| {
                    if let Some(panel) = focused(w)
                        && panel.stop_review.accepts(
                            stop,
                            panel.focused,
                            panel.pending.is_some() || panel.reader.is_some(),
                        )
                    {
                        tx.clear_text_selection();
                        panel.stop();
                        super::activity::refresh(w);
                    }
                },
            ));
        }

        let mut status = label(self.description(), 13., 550., 188);
        if self.attention() {
            status = status.color(Color::srgb_u8(255, 198, 70));
        }
        let mut chrome = col()
            .w_full()
            .px(14.)
            .py(12.)
            .gap(10.)
            .child(header)
            .child(
                row()
                    .w_full()
                    .items_center()
                    .gap(10.)
                    .child(code(self.reference()).min_w(0.).shrink().truncate_middle())
                    .child(el().grow(1.))
                    .child(status),
            )
            .child(
                row()
                    .w_full()
                    .gap(6.)
                    .child(self.stream_button(0))
                    .child(self.stream_button(1)),
            );
        match &self.snapshot.state {
            State::Failed(message) => {
                chrome = chrome.child(label(message, 13., 450., 212).w_full().wrap_anywhere());
            }
            State::Gap(_) if !fits => chrome = chrome.child(super::enlarge()),
            State::Gap([stdout, stderr]) => {
                let revision = self.review.revision();
                let notice = "Earlier output is unavailable. Clear this view and resume at these byte offsets?";
                let resume = button("Skip gap and resume", false, move |w, tx| {
                    if w.can_review(Tab::Output)
                        && let Some(panel) = focused(w)
                    {
                        panel.resume(revision, tx);
                        // Retire this alert before a fast reply can deliver
                        // a second gap with the very same description.
                        super::activity::refresh(w);
                    }
                });
                chrome = chrome
                    // Keep a long selector reachable without scrolling the
                    // retained log or inheriting another gap's position.
                    .key(format!("gap-review-{revision}"))
                    .min_h(0.)
                    .shrink()
                    .scroll(ScrollSpec::default())
                    .child(label(notice, 13., 450., 221).w_full().wrap_anywhere())
                    // The abbreviated header is only navigation. Include
                    // any explicit account and both independent cursors.
                    .child(super::endpoint_fact(args, &self.endpoint))
                    .child(fact(
                        "Transport",
                        if args.embedded_tailscale() {
                            "Embedded Tailscale"
                        } else {
                            "System network"
                        },
                    ))
                    .child(fact("Job", self.reference()))
                    .child(fact("Stdout", stdout.to_string()))
                    .child(fact("Stderr", stderr.to_string()))
                    .child(resume.key(format!("resume-gap-{revision}")));
            }
            _ => {}
        }

        let content = [&self.snapshot.stdout, &self.snapshot.stderr][self.stream];
        let text = if content.is_empty() {
            label("No output", 14., 440., 140)
        } else {
            code(content).w_full().wrap_anywhere().selectable(true)
        };
        col()
            .w_full()
            .h(0.)
            .min_h(0.)
            .grow(1.)
            .shrink()
            .fill(gray(0))
            .instant_changes()
            .child(chrome)
            .child(rule())
            .child(
                col()
                    .key(SCROLL)
                    .w_full()
                    .h(0.)
                    .min_h(if matches!(self.snapshot.state, State::Gap(_)) && fits {
                        44.
                    } else {
                        0.
                    })
                    .grow(1.)
                    .shrink()
                    .scroll(ScrollSpec::stick_bottom())
                    .px(14.)
                    .py(12.)
                    .child(text.key(["output-stdout", "output-stderr"][self.stream])),
            )
    }
}

fn focused(window: &mut Window) -> Option<&mut Panel> {
    if window.tab == Tab::Output && window.active && !window.tools.modal() {
        window.output.as_mut()
    } else {
        None
    }
}

pub(super) fn view(window: &Window, fits: bool) -> El {
    let Some(panel) = &window.output else {
        return el();
    };
    // The neighboring terminal can update at frame rate. Retain the log
    // and its text layout until its own snapshot or selected stream changes.
    rune::memo(
        "output-panel",
        (panel.review.revision(), panel.stream, fits),
        || panel.body(&window.args, fits),
    )
}

pub(crate) fn key(window: &mut Window, event: &KeyEvent, tx: &mut Tx) {
    let Some(panel) = focused(window) else {
        return;
    };
    match event.key {
        Key::Left => panel.select(0, tx),
        Key::Right => panel.select(1, tx),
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
    use clap::Parser;
    use rune::{Env, Runtime};
    use shellport::Args;

    const JOB: &str = "01010101010101010101010101010101";

    fn split() -> Window {
        // No setup hook. Neither the terminal nor the observer starts.
        Window::new(Args::parse_from([
            "shellport",
            "terminal",
            "--jobs-endpoint",
            "viewer@host:7000",
            "--observe",
            JOB,
            "--observer-identity",
            "reader",
        ]))
    }

    #[test]
    fn pixels_bind_gap_consent_to_the_endpoint_job_and_both_cursors() {
        use crate::ui::pixels::Viewport;
        let display = Viewport(944, 690, 1);
        let gap = |account, job, offsets, name| {
            let mut w = Window::new(Args::parse_from([
                "shellport",
                "terminal",
                "--jobs-endpoint",
                &format!("{account}@host:7000"),
                "--observe",
                job,
                "--observer-identity",
                "reader",
            ]));
            w.tab = Tab::Output;
            w.active = true;
            w.sync_focus();
            w.output
                .as_mut()
                .unwrap()
                .replace(blank(State::Gap(offsets)));
            display.field(w, "Skip gap and resume", name)
        };
        let offsets = [u64::MAX - 1, u64::MAX - 1];
        let base = |name| gap("alice", JOB, offsets, name);
        assert!(base("Endpoint") != gap("carol", JOB, offsets, "Endpoint"));
        assert!(base("Job") != gap("alice", "01010101010101020101010101010101", offsets, "Job"));
        for (i, name) in STREAMS.into_iter().enumerate() {
            let mut changed = offsets;
            changed[i] += 1;
            assert!(base(name) != gap("alice", JOB, changed, name));
        }
    }

    #[test]
    fn long_gap_review_can_scroll_to_the_action_in_a_short_pane() {
        let mut w = Window::new(Args::parse_from([
            "shellport",
            "--observe",
            JOB,
            "-i",
            "reader",
            &format!("{}@host", "a".repeat(500)),
        ]));
        w.active = true;
        let panel = w.output.as_mut().unwrap();
        panel.replace(blank(State::Gap([12, 34])));
        let mut rt = crate::ui::pixels::Viewport(448, 300, 1).runtime(w);
        let revision = rt.state.output.as_ref().unwrap().review.revision();
        let key = format!("resume-gap-{revision}");
        let review = format!("gap-review-{revision}");
        let [_, top, _, height] = rt.presented(&review).unwrap().0;
        assert!(rt.presented(&key).unwrap().0[1] >= top + height);
        rt.update(|_, tx| tx.scroll_to_bottom_instant(review));
        rt.frame(0.);
        rt.settle_all();
        rt.frame(0.);
        let [_, y, _, h] = rt.presented(&key).unwrap().0;
        assert!(
            top <= y && y + h <= top + height && top + height <= 300.,
            "button {y}+{h} outside review {top}+{height}"
        );
    }

    #[test]
    fn approvals_expire_even_when_the_next_gap_has_identical_offsets() {
        let mut panel = split().output.unwrap();
        assert_eq!(panel.host(), "host:7000");
        assert_eq!(panel.reference(), JOB);
        assert!(!panel.ready());
        panel.focus(true);
        let gap = blank(State::Gap([25, 63]));
        panel.replace(gap.clone());
        let approval = panel.review.revision();
        assert!(panel.current_gap(approval) && panel.attention());
        panel.focus(false);
        panel.focus(true);
        assert!(!panel.current_gap(approval));
        let approval = panel.review.revision();
        panel.replace(blank(State::Connecting));
        panel.replace(gap);
        assert!(!panel.current_gap(approval));
        assert!(panel.current_gap(panel.review.revision()));
        panel.stop();
        assert!(!panel.current_gap(panel.review.revision()));
        assert!(panel.ready() && !panel.attention());
    }

    #[test]
    fn output_takes_focus_on_mouse_down_before_copy_or_navigation() {
        let mut window = split();
        window.output.as_mut().unwrap().replace(Snapshot {
            stdout: "message".into(),
            stderr: "detail".into(),
            offsets: [30, 6],
            truncated: [true, false],
            state: State::Live,
        });
        let env = Env {
            system_dark: true,
            scale: 1.,
        };
        let mut rt = Runtime::new(window, crate::view, (1024., 600.), env);
        rt.on_key = Some(crate::on_key);
        rt.hooks.on_focus = Some(crate::on_focus);
        rt.window_focus(true);
        rt.frame(0.);
        assert_eq!(rt.state.tab, Tab::Terminal(0));
        let (x, y) = rt.find("output-stdout").unwrap();
        rt.pointer_down(x, y);
        // Rune dispatches queued mouse-down handlers on the press frame.
        rt.frame(1. / 60.);
        assert_eq!(rt.state.tab, Tab::Output);
        rt.pointer_up(x, y);
        rt.frame(1. / 60.);
        rt.key(KeyEvent {
            key: Key::Command('a'),
            mods: rune::Mods::CMD,
        });
        rt.frame(1. / 60.);
        assert_eq!(rt.selected_text().as_deref(), Some("message"));
        for name in ["Stderr", "Stop watching"] {
            let (x, y) = rt.find(name).unwrap();
            rt.pointer_down(x, y);
            rt.pointer_up(x, y);
            rt.frame(1. / 60.);
            if name == "Stderr" {
                assert!(rt.find("output-stderr").is_some());
                assert!(rt.find("output-stdout").is_none());
                assert!(rt.selected_text().is_none());
            }
        }
        let panel = rt.state.output.as_ref().unwrap();
        assert_eq!(panel.snapshot.state, State::Stopped);
        assert!(panel.snapshot.stdout.is_empty() && panel.snapshot.stderr.is_empty());
        assert!(rt.find("Stop watching").is_none());
    }
}
