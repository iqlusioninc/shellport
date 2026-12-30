//! Local navigation and the read-only inspector. A displayed result and
//! its selector are one unit. Editing or refreshing drops the old answer.

use super::{Tab, Window};
pub(super) mod activity;
#[cfg(feature = "network")]
pub(super) mod network;
pub(super) mod output;
pub(super) mod tools;
mod workflows;
use rune::{
    Color, Cursor, El, Path, ScrollSpec, Shape, TextEdit, TextStyle, Tx, col, el, row, text,
    text_input,
};
use shellport::{
    Args, Review, Revision, Shellport,
    jobs::{Inspection, JobInspection, JobStatus, OperationInspection, Snapshot},
};
use std::time::{SystemTime, UNIX_EPOCH};

pub(super) const BAR: f32 = 36.;
const RAIL: u8 = 32;

pub(super) fn gray(v: u8) -> Color {
    Color::srgb_u8(v, v, v)
}

pub(super) fn label(s: impl Into<String>, size: f32, weight: f32, light: u8) -> El {
    let content: String = s.into();
    text(content)
        .font(TextStyle::new(size, weight))
        .color(gray(light))
}

fn code(s: impl Into<String>) -> El {
    let content: String = s.into();
    text(content)
        .font(TextStyle::new(14., 450.).mono())
        .color(gray(235))
}

// Draw just the rail above the tab, over its normal or hovered fill.
// The bottom stays open to the pane. Each side curves out at the foot,
// slopes in, then rounds into the top edge four points below the window.
fn shoulders([w, h]: [f32; 2], _: f32) -> Shape {
    let k = (w / 44.).min(1.);
    let path = Path::new()
        .move_to([0., 0.])
        .line_to([0., h])
        .cubic_to([5. * k, h], [6. * k, h - 3.], [7. * k, h - 8.])
        .line_to([10. * k, 12.])
        .quad_to([11.5 * k, 4.], [20. * k, 4.])
        .line_to([w - 20. * k, 4.])
        .quad_to([w - 11.5 * k, 4.], [w - 10. * k, 12.])
        .line_to([w - 7. * k, h - 8.])
        .cubic_to([w - 6. * k, h - 3.], [w - 5. * k, h], [w, h])
        .line_to([w, 0.])
        .close();
    Shape::new().fill_path(&path, gray(RAIL))
}

fn tab(state: &Window, id: Tab, width: f32) -> El {
    let active = state.tab == id;
    // Rune keys identify slots. Hostnames may change or coincide with
    // another tab's name, including the pinned Jobs inspector.
    let key = match id {
        Tab::Terminal(0) => "Terminal".to_owned(),
        Tab::Terminal(n) => format!("Terminal {}", n + 1),
        Tab::Jobs => "Jobs".to_owned(),
        Tab::Activity => "Activity".to_owned(),
        Tab::Output => "Output".to_owned(),
        #[cfg(feature = "network")]
        Tab::Network => "Network".to_owned(),
    };
    let host = match id {
        Tab::Terminal(n) => state.ports[n].as_ref().and_then(|port| {
            let name = port.tab_host()?;
            // Short names can coincide across tailnets or UDP ports.
            // In that case show each original route without its account.
            if state.ports.iter().enumerate().any(|(i, other)| {
                i != n
                    && other
                        .as_ref()
                        .and_then(Shellport::tab_host)
                        .is_some_and(|s| s.eq_ignore_ascii_case(name))
            }) {
                port.tab_destination().or(Some(name))
            } else {
                Some(name)
            }
        }),
        _ => None,
    };
    let name = host.unwrap_or(&key);
    // Narrow tabs lose their shortcut hint first, then collapse to the
    // shortcut number. Neither the close button nor the title may wrap.
    let title = if width < 84. || (host.is_none() && width < 144.) {
        match id {
            Tab::Output => "O".into(),
            #[cfg(feature = "network")]
            Tab::Network => "N".into(),
            _ => id.shortcut().to_string(),
        }
    } else if id == Tab::Activity && activity::count(state) > 0 {
        format!("Activity  {}", activity::count(state))
    } else {
        name.to_owned()
    };
    let mut item = row()
        .key(key.clone())
        .role("tab")
        .label(name)
        .checked(active)
        .w(0.)
        .grow(1.)
        .shrink()
        .h(BAR)
        .pt(4.)
        .items_center()
        .shape_with(shoulders)
        .fill(gray(if active { 0 } else { 53 }));
    if !active {
        item = item
            .hover(gray(65))
            .cursor(Cursor::Pointer)
            .on_press(move |s: &mut Window, tx: &mut Tx| s.select(id, tx));
    }
    let close = match id {
        Tab::Terminal(n) if n > 0 && state.ports[n].as_ref().is_some_and(Shellport::can_close) => {
            Some(n)
        }
        _ => None,
    };
    let side = if width >= 204. {
        58.
    } else if host.is_some() && width >= 84. {
        14.
    } else if width >= 84. {
        32.
    } else {
        0.
    };
    let mut left = el().key("leading").size(side, 24.).pl(8.).center();
    if let Some(n) = close {
        left = left.child(
            el().key(format!("close-{}", n + 1))
                .role("button")
                .label("Close terminal tab")
                .size(20., 20.)
                .radius(5.)
                .center()
                .cursor(Cursor::Pointer)
                .hover(gray(70))
                .on_press(move |s: &mut Window, tx: &mut Tx| s.close_tab(n, tx))
                .child(label("\u{d7}", 17., 400., 195)),
        );
    }
    let mut right = el().key("trailing").size(side, 24.).pr(8.).center();
    let browsing = match id {
        Tab::Terminal(n) => state.ports[n]
            .as_ref()
            .filter(|p| p.scrollback_target() > 0),
        _ => None,
    };
    if let Some(port) = browsing
        && width >= 204.
    {
        let depth = port.scrollback_target();
        let hint = if depth == port.scrollback_offset() {
            format!("+{depth}")
        } else {
            "Loading".into()
        };
        right = right.child(label(hint, 11., 500., 202));
    } else if width >= 204. && id.shortcut() < 10 {
        let modifier = if cfg!(target_os = "macos") {
            "Cmd"
        } else {
            "Ctrl"
        };
        right = right.child(label(
            format!("{modifier} {}", id.shortcut()),
            11.,
            450.,
            158,
        ));
    }
    if side > 0. {
        item = item.child(left);
    } else if active && close.is_some() {
        // Preserve a close target on the focused tab even when only
        // numeric labels fit across the rest of the strip.
        item = item.w(46.).child(left.w(32.)).pr(12.);
    }
    if activity::flagged(state, id) {
        item = item.child(
            el().size(6., 6.)
                .radius(3.)
                .label("Needs attention")
                .fill(Color::srgb_u8(246, 183, 89)),
        );
    }
    item = item.child(
        el().key("title")
            .w(0.)
            .grow(1.)
            .shrink()
            .center()
            .child(label(title, 13., 550., if active { 255 } else { 196 }).truncate_middle()),
    );
    if side > 0. {
        item = item.child(right);
    }
    item
}

pub(super) fn tabs(state: &Window, cx: &mut rune::Cx<Window>) -> El {
    // Rune measures the actual window buttons in logical points. Reserve
    // both the visible space and its hit targets, including when AppKit
    // moves the buttons to the right or removes them in full screen.
    let controls = cx.chrome_insets();
    let clear = |points: f32| if points > 0. { points + 14. } else { 0. };
    let left = clear(controls.leading);
    let right = clear(controls.trailing);
    let mut bar = row()
        // Never slide controls through the traffic lights as AppKit
        // restores the buttons on the first frame out of full screen.
        .instant_changes()
        .w_full()
        .h(BAR)
        .pl(left)
        .pr(right)
        .window_drag()
        .items_center()
        .fill(gray(RAIL));
    let available = cx.window_size().0 - left - right;
    if !state.args.permits_terminal() {
        let (name, detail) = match state.tab {
            Tab::Output => ("Output", "Read only"),
            #[cfg(feature = "network")]
            Tab::Network => ("Network", "Single service"),
            _ => ("Jobs", "Status reader"),
        };
        bar = bar
            .fill(gray(0))
            .pl(left.max(16.))
            .pr(right.max(16.))
            .child(label(name, 13., 550., 255).key(name));
        if available > 176. {
            bar = bar
                .child(el().grow(1.))
                .child(label(detail, 12., 450., 175));
        }
        return bar;
    }

    const ADD: f32 = 44.;
    let count = 3 + state.ports[1..].iter().flatten().count() + usize::from(state.output.is_some());
    #[cfg(feature = "network")]
    let count = count + usize::from(state.network.is_some());
    let actions = if available >= 704. { 68. } else { 0. };
    let room = (available - ADD - actions) / count as f32;
    let mut strip = row()
        .w(0.)
        .grow(1.)
        .shrink()
        .h(BAR)
        .child(tab(state, Tab::Terminal(0), room))
        .child(tab(state, Tab::Jobs, room))
        .child(tab(state, Tab::Activity, room));
    if state.output.is_some() {
        strip = strip.child(tab(state, Tab::Output, room));
    }
    #[cfg(feature = "network")]
    if state.network.is_some() {
        strip = strip.child(tab(state, Tab::Network, room));
    }
    for (i, port) in state.ports.iter().enumerate().skip(1) {
        if port.is_some() {
            strip = strip.child(tab(state, Tab::Terminal(i), room));
        }
    }
    let mut add = el()
        .key("new-tab")
        .role("button")
        .label("New terminal tab")
        .size(ADD, BAR)
        .center();
    if state.ports[1..].iter().any(Option::is_none) {
        add = add
            .cursor(Cursor::Pointer)
            .hover(gray(58))
            .on_press(|s: &mut Window, tx: &mut Tx| s.add_tab(tx))
            .child(label("+", 21., 400., 224));
    } else {
        add = add.disabled(true).child(label("+", 21., 400., 107));
    }
    bar = bar.child(strip);
    if actions > 0. {
        bar = bar.child(
            el().key("actions")
                .role("button")
                .label("Actions and tabs")
                .size(actions, BAR)
                .center()
                .hover(gray(58))
                .cursor(Cursor::Pointer)
                .on_press(tools::open)
                .child(label("Actions", 12., 500., 207)),
        );
    }
    bar.child(add)
}

enum View {
    Edit,
    Waiting(Inspection),
    Error(String),
    Result(Snapshot, String),
}

// Keep the attenuated object across Refresh. Only Edit can return to
// name selection. A failed request never promotes a reader to an owner.
enum Selected {
    Reader(JobStatus),
    Owner(JobInspection),
    Operation(OperationInspection),
}

pub(super) struct Jobs {
    desk: workflows::Desk,
    review: Review,
    selected: Option<Selected>,
    endpoint: TextEdit,
    reference: TextEdit,
    pub reader: bool,
    initial: bool,
    view: View,
}

impl Jobs {
    pub fn new(request: Option<(String, String, bool)>) -> Self {
        let initial = request.is_some();
        let (host, id, reader) = request.unwrap_or_default();
        Self {
            review: Review::default(),
            selected: None,
            endpoint: TextEdit::new(host),
            desk: workflows::Desk::default(),
            reference: TextEdit::new(id),
            reader,
            initial,
            view: View::Edit,
        }
    }

    pub fn leave_review(&mut self) {
        self.dismiss_preview();
    }

    fn refresh(&mut self, args: &Args, wake: rune::Waker) -> anyhow::Result<Inspection> {
        if self.selected.is_none() {
            let endpoint = args.jobs_at(None, self.endpoint.text.trim().to_owned())?;
            let id = self.reference.text.trim();
            self.selected = Some(if self.reader {
                Selected::Reader(endpoint.status(id.parse().map_err(anyhow::Error::msg)?)?)
            } else if id.len() == 64 {
                Selected::Operation(endpoint.lookup(id.parse().map_err(anyhow::Error::msg)?)?)
            } else {
                Selected::Owner(endpoint.inspect(id.parse().map_err(anyhow::Error::msg)?)?)
            });
        }
        match self.selected.as_ref().unwrap() {
            Selected::Reader(status) => status.refresh(wake),
            Selected::Owner(job) => job.refresh(wake),
            Selected::Operation(op) => op.refresh(wake),
        }
    }

    fn edit(&mut self) {
        self.review.renew();
        self.selected = None;
        self.view = View::Edit;
    }

    pub fn editing(&self) -> bool {
        matches!(self.view, View::Edit)
    }

    pub fn ready(&self) -> bool {
        !matches!(self.view, View::Waiting(_))
    }

    pub fn cancel(&mut self) {
        if !self.ready() {
            self.edit();
        }
    }

    pub fn poll(&mut self) -> bool {
        let View::Waiting(pending) = &self.view else {
            return false;
        };
        let Some(result) = pending.poll() else {
            return false;
        };
        self.review.renew();
        self.view = match result {
            Ok(snapshot) => {
                // Show receipt time explicitly. An exact retry can recover
                // an earlier observation, and this tab does not poll a grant.
                let s = SystemTime::now()
                    .duration_since(UNIX_EPOCH)
                    .unwrap_or_default()
                    .as_secs();
                let clock = format!(
                    "Received {:02}:{:02}:{:02} UTC",
                    s / 3600 % 24,
                    s / 60 % 60,
                    s % 60
                );
                View::Result(snapshot, clock)
            }
            Err(error) => View::Error(error.to_string()),
        };
        true
    }
}

impl Window {
    pub(super) fn open_jobs(&mut self) {
        if self.jobs.initial {
            self.jobs.initial = false;
            self.inspect();
        } else if self.jobs.endpoint.text.is_empty()
            && let Some(host) = self.port().and_then(Shellport::selected_peer)
        {
            self.jobs.endpoint = TextEdit::new(host);
        }
    }

    fn current_inspection(&self, ticket: Revision) -> bool {
        self.jobs.review.accepts(
            ticket,
            self.active && self.tab == Tab::Jobs && !self.tools.modal(),
            self.jobs.ready(),
        )
    }

    pub(super) fn inspect(&mut self) {
        if self.tab != Tab::Jobs || !self.jobs.ready() || !self.jobs.inspecting() {
            return;
        }
        let Some(wake) = &self.wake else {
            return;
        };
        if self.jobs.editing() {
            self.jobs.selected = None;
        }
        self.jobs.review.renew();
        let request = self.jobs.refresh(&self.args, wake.clone());
        self.jobs.view = match request {
            Ok(pending) => View::Waiting(pending),
            Err(error) => View::Error(error.to_string()),
        };
    }
}

fn button_face(title: String, primary: bool) -> El {
    el().key(title.clone())
        .role("button")
        .label(title.clone())
        .h(32.)
        .px(15.)
        .center()
        .radius(6.)
        .fill(gray(if primary { 230 } else { 49 }))
        .child(label(title, 13., 600., if primary { 16 } else { 237 }))
}

fn button(
    title: impl Into<String>,
    primary: bool,
    press: impl Fn(&mut Window, &mut Tx) + 'static,
) -> El {
    button_face(title.into(), primary)
        .cursor(Cursor::Pointer)
        .hover(gray(if primary { 255 } else { 67 }))
        .on_press(move |s: &mut Window, tx: &mut Tx| {
            tx.instant();
            press(s, tx);
        })
}

fn rule() -> El {
    el().w_full().h(1.).fill(gray(54))
}

fn form(jobs: &Jobs) -> El {
    let ticket = jobs.review.revision();
    // Rune may borrow an editor to synchronize focus or selection without
    // changing its text. Bind submission to actual edits and this visit.
    let host = jobs.endpoint.content_revision();
    let id = jobs.reference.content_revision();
    let editing = move |s: &Window| s.current_inspection(ticket) && s.jobs.editing();
    let same = move |s: &Window| {
        editing(s)
            && host == s.jobs.endpoint.content_revision()
            && id == s.jobs.reference.content_revision()
    };
    let field = |value: &TextEdit, title: &'static str, hint: &'static str| {
        text_input(value, TextStyle::new(14., 400.).mono())
            .key(title)
            .label(title)
            .placeholder(hint, gray(135))
            .color(gray(245))
            .w_full()
            .h(38.)
            .px(11.)
            .py(8.)
            .radius(5.)
            .border(1., gray(67))
            .fill(gray(19))
    };
    col()
        .w_full()
        .gap(10.)
        .child(label("Jobs endpoint", 13., 550., 206))
        .child(
            field(&jobs.endpoint, "endpoint", "user@host:port")
                .on_edit_opt(move |s: &mut Window| editing(s).then_some(&mut s.jobs.endpoint))
                .on_submit(move |s: &mut Window, tx| {
                    if same(s) {
                        tx.focus("reference", true);
                    }
                }),
        )
        .child(el().h(6.))
        .child(label(
            if jobs.reader {
                "Job reference"
            } else {
                "Job reference or operation ID"
            },
            13.,
            550.,
            206,
        ))
        .child(
            field(
                &jobs.reference,
                "reference",
                if jobs.reader {
                    "32 lowercase hex digits"
                } else {
                    "32 or 64 lowercase hex digits"
                },
            )
            .on_edit_opt(move |s: &mut Window| editing(s).then_some(&mut s.jobs.reference))
            .on_submit(move |s: &mut Window, tx| {
                if !same(s) {
                    return;
                }
                tx.instant();
                tx.blur();
                s.inspect();
            }),
        )
        .child(el().h(8.))
        .child(
            row()
                .w_full()
                .items_center()
                .gap(12.)
                .key(format!("inspect-{ticket}-{host}-{id}"))
                .child(button(
                    if jobs.reader {
                        "Check status"
                    } else {
                        "Inspect job"
                    },
                    true,
                    move |s, tx| {
                        if same(s) {
                            tx.blur();
                            s.inspect();
                        }
                    },
                ))
                .child(label("Use a dedicated sgd --jobs listener.", 13., 400., 160).shrink()),
        )
}

fn line(name: &'static str, value: &str) -> El {
    row()
        .w_full()
        .items_center()
        .gap(12.)
        .child(label(name, 13., 450., 169).w(92.))
        .child(code(value).shrink())
}

fn report(data: &Snapshot, clock: &str) -> El {
    let mut body = col()
        .w_full()
        .gap(14.)
        .child(
            row()
                .w_full()
                .items_center()
                .gap(10.)
                .child(label(data.state, 22., 550., 248))
                .child(el().grow(1.))
                .child(label(clock, 12., 400., 163).shrink()),
        )
        .child(label(&data.detail, 14., 400., 196));
    if let Some(streams) = &data.streams {
        let columns = |title: &str, cells: [String; 4], heading| {
            let mut table = row().w_full().items_center().child(
                if heading {
                    label(title, 12., 500., 167)
                } else {
                    code(title)
                }
                .w(90.),
            );
            for value in cells {
                let cell = if heading {
                    label(value, 12., 500., 167)
                } else {
                    code(value)
                };
                table = table.child(cell.grow(1.).shrink().w(0.));
            }
            table
        };
        body = body
            .child(el().h(5.))
            .child(columns(
                "Bytes",
                ["First kept", "Sent to", "Buffered to", "Final size"].map(String::from),
                true,
            ))
            .child(rule());
        for (name, stream) in ["stdout", "stderr"].into_iter().zip(streams) {
            body = body.child(columns(
                name,
                [
                    stream.first.to_string(),
                    stream.sent.to_string(),
                    stream.end.to_string(),
                    stream
                        .eof
                        .map_or_else(|| "Open".to_owned(), |n| n.to_string()),
                ],
                false,
            ));
        }
    }
    body
}

fn snapshot_body(jobs: &Jobs) -> El {
    let mut title = row()
        .w_full()
        .items_center()
        .child(label("Job inspector", 24., 600., 245));
    if !jobs.reader {
        title = title
            .child(el().grow(1.))
            .child(label("Owner", 13., 500., 172));
    }
    let mut body = col()
        .w_full()
        .max_w(670.)
        .gap(22.)
        .child(title)
        .child(rule());
    if jobs.editing() {
        body = body.child(form(jobs).key("selector"));
    } else {
        let reference = jobs.reference.text.trim();
        let mut facts = col()
            .w_full()
            .gap(12.)
            .child(line("Endpoint", jobs.endpoint.text.trim()))
            .child(line(
                if reference.len() == 64 {
                    "Operation"
                } else {
                    "Job"
                },
                reference,
            ));
        if reference.len() == 64
            && let View::Result(snapshot, _) = &jobs.view
        {
            facts = facts.child(line("Job", &snapshot.job.to_string()).key("resolved-job"));
        }
        let result = match &jobs.view {
            View::Result(snapshot, clock) => report(snapshot, clock).key("snapshot"),
            View::Error(message) => label(message, 15., 500., 230).key("error"),
            _ => label("Requesting a snapshot...", 14., 450., 198).key("waiting"),
        };
        let mut actions = row().w_full().items_center().gap(10.);
        let ticket = jobs.review.revision();
        actions = actions.key(format!("job-actions-{ticket}"));
        if jobs.ready() {
            actions = actions
                .child(button("Refresh", true, move |s, _| {
                    if s.current_inspection(ticket) {
                        s.inspect();
                    }
                }))
                .child(button("Edit", false, move |s, tx| {
                    if s.current_inspection(ticket) {
                        s.jobs.edit();
                        tx.focus("reference", true);
                    }
                }));
        } else {
            actions = actions.child(button("Cancel", false, move |s, _| {
                if s.jobs.review.accepts(
                    ticket,
                    s.active && s.tab == Tab::Jobs && !s.tools.modal(),
                    !s.jobs.ready(),
                ) {
                    s.jobs.cancel();
                }
            }));
        }
        body = body
            .child(facts.key("target"))
            .child(rule().key("before-result"))
            .child(result)
            .child(rule().key("before-actions"))
            .child(actions);
    }
    body
}

fn inspector_column() -> El {
    col().w_full().max_w(670.).gap(20.)
}

pub(super) fn inspector(window: &Window) -> El {
    let mut body = inspector_column();
    if workflows::enabled(window) {
        body = body.child(workflows::navigation(window));
    }
    if window.args.embedded_tailscale() {
        body = body.child(
            label(
                "Embedded Tailscale (experimental)   /   New ephemeral node per connection",
                13.,
                500.,
                193,
            )
            .w_full()
            .wrap(),
        );
    }
    body = body.child(if window.jobs.inspecting() {
        snapshot_body(&window.jobs)
    } else {
        workflows::body(&window.jobs)
    });
    inspector_scroll(body)
}

fn inspector_scroll(body: El) -> El {
    col()
        .key("inspector")
        .w_full()
        .h(0.)
        .grow(1.)
        .shrink()
        .items_center()
        .px(26.)
        .py(36.)
        .fill(gray(0))
        .scroll(ScrollSpec {
            stick_bottom: false,
        })
        .child(body)
}
