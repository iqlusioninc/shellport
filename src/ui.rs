//! Local navigation and the read-only inspector. A displayed result and
//! its selector are one unit. Editing or refreshing drops the old answer.

use super::{Tab, Window};
pub(super) mod activity;
#[cfg(feature = "network")]
pub(super) mod network;
pub(super) mod output;
#[cfg(test)]
pub(crate) mod pixels;
pub(super) mod tools;
mod workflows;
use rune::{
    Color, Cursor, El, Path, ScrollSpec, Shape, TextEdit, TextStyle, Tx, col, el, row, text,
    text_input,
};
use shellport::{
    Args, Review, Revision, Shellport,
    jobs::{Inspection, JobInspection, JobStatus, OperationInspection, Recovery, Snapshot},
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
    Journal(Box<Recovery>),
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
            Selected::Journal(recovery) => recovery.refresh(wake),
        }
    }

    fn edit(&mut self) {
        self.review.renew();
        if matches!(self.selected, Some(Selected::Journal(_))) {
            // A rejected recovery must never turn into a free-form retry
            // of the same public identifiers without their identity pins.
            self.endpoint = TextEdit::new("");
            self.reference = TextEdit::new("");
        }
        self.selected = None;
        self.view = View::Edit;
    }

    fn request(&mut self, args: &Args, wake: rune::Waker) {
        self.view = match self.refresh(args, wake) {
            Ok(pending) => View::Waiting(pending),
            Err(error) => View::Error(error.to_string()),
        };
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
            self.active
                && self.tab == Tab::Jobs
                && !self.tools.modal()
                && self.can_review(Tab::Jobs),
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
        self.jobs.request(&self.args, wake.clone());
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

fn form(jobs: &Jobs, args: &Args) -> El {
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
            if jobs.endpoint.text.trim().is_empty() && jobs.reference.text.trim().is_empty() {
                el()
            } else {
                selector(jobs, args)
            },
        )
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

// Leave ordinary paths and explicit selectors as written. Reserve quotes
// and backslashes for escapes, so no raw value can impersonate a literal.
fn exact(value: &str) -> String {
    if !value.is_empty()
        && value
            .bytes()
            .all(|b| b.is_ascii_graphic() && !matches!(b, b'"' | b'\\'))
    {
        value.to_owned()
    } else {
        literal(value)
    }
}

// Make boundaries, whitespace, non-ASCII scalars, and empty arguments
// unambiguous even in fonts that render two different strings alike.
fn literal(value: &str) -> String {
    // Escape backslashes first so a literal `\x20` stays distinct.
    format!("\"{}\"", value.escape_default()).replace(' ', "\\x20")
}

fn fact(name: &str, value: impl Into<String>) -> El {
    row()
        .w_full()
        .gap(8.)
        .child(label(name, 13., 450., 169).w(104.).wrap())
        .child(
            code(value)
                .test_id(name)
                .w(0.)
                .min_w(0.)
                .grow(1.)
                .shrink()
                .wrap_anywhere(),
        )
}

fn endpoint_fact(args: &Args, target: &str) -> El {
    let value = args
        .review_endpoint(target)
        .map_or_else(|| "Invalid endpoint".to_owned(), |target| exact(&target));
    fact("Endpoint", value)
}

// Editors can pan horizontally. Show the same complete selector beside
// both the initial request and subsequent refreshes. Only the trimmed
// values are input to Jobs::refresh.
fn selector(jobs: &Jobs, args: &Args) -> El {
    if let Some(Selected::Journal(recovery)) = &jobs.selected {
        return workflows::recorded(recovery.entry());
    }
    let id = jobs.reference.text.trim();
    let kind = if !jobs.reader && id.len() == 64 {
        "Operation"
    } else {
        "Job"
    };
    col()
        .w_full()
        .gap(12.)
        .child(endpoint_fact(args, jobs.endpoint.text.trim()))
        .child(fact(
            kind,
            if id.len() > 64 {
                "Invalid reference".into()
            } else {
                exact(id)
            },
        ))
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
                table = table.child(cell.grow(1.).shrink().w(0.).min_w(0.).wrap_anywhere());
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

fn snapshot_body(jobs: &Jobs, args: &Args) -> El {
    let role = if jobs.reader { "Status only" } else { "Owner" };
    let title = row()
        .w_full()
        .items_center()
        .child(label("Job inspector", 24., 600., 245))
        .child(el().grow(1.))
        .child(label(role, 13., 500., 172).test_id("Role"));
    let mut body = col()
        .w_full()
        .max_w(670.)
        .gap(22.)
        .child(title)
        .child(rule());
    if jobs.editing() {
        body = body.child(form(jobs, args).key("selector"));
    } else {
        let reference = jobs.reference.text.trim();
        let mut facts = selector(jobs, args);
        if reference.len() == 64
            && let View::Result(snapshot, _) = &jobs.view
        {
            facts = facts.child(fact("Job", snapshot.job.to_string()).key("resolved-job"));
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
                .child(button(
                    if matches!(jobs.selected, Some(Selected::Journal(_))) {
                        "New selection"
                    } else {
                        "Edit"
                    },
                    false,
                    move |s, tx| {
                        if s.current_inspection(ticket) {
                            s.jobs.edit();
                            tx.focus("reference", true);
                        }
                    },
                ));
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

// Leave room for the field labels and controls even in a split pane.
// The scroll view can reveal more rows, never more columns.
fn review_fits(width: f32, height: f32) -> bool {
    width >= 360. && height >= 128.
}

// At most one chooser can share a split with a terminal. The first
// layout establishes its geometry without retiring the just-drawn keys.
#[derive(PartialEq)]
pub(super) struct ReviewLayout {
    id: Tab,
    rect: [f32; 4],
    scale: f32,
}

impl Window {
    pub(super) fn can_review(&self, tab: Tab) -> bool {
        self.review_layout
            .as_ref()
            .is_some_and(|v| v.id == tab && review_fits(v.rect[2], v.rect[3]))
    }
}

fn enlarge() -> El {
    label("Enlarge the pane to review this choice.", 14., 500., 235)
        .w_full()
        .wrap_anywhere()
}

// Watch the outside of the viewport, independent of the keyed actions
// inside. Rune reports a move, resize or change of backing scale here.
// Retire the press even if a later layout restores identical coordinates.
pub(super) fn review_panel(window: &Window, id: Tab, width: f32, height: f32) -> El {
    let fits = review_fits(width, height);
    let body = match id {
        Tab::Activity => activity::view(window, width, fits),
        Tab::Jobs if !fits => enlarge(),
        Tab::Jobs => inspector(window),
        Tab::Output => output::view(window, fits),
        #[cfg(feature = "network")]
        Tab::Network => network::view(window, fits),
        _ => unreachable!(),
    };
    col()
        .key(format!("review-pane-{}-{fits}", id.shortcut()))
        .w_full()
        .h(0.)
        .min_h(0.)
        .grow(1.)
        .shrink()
        .on_layout_tx(move |w: &mut Window, rect, tx| {
            let layout = ReviewLayout {
                id,
                rect,
                scale: tx.scale(),
            };
            let changed = w
                .review_layout
                .as_ref()
                .is_some_and(|old| old.id == id && *old != layout);
            w.review_layout = Some(layout);
            if !changed {
                tx.live_only();
                return;
            }
            match id {
                Tab::Activity => w.activity.retire_selection(),
                Tab::Jobs => w.jobs.relayout(),
                Tab::Output => {
                    if let Some(panel) = &mut w.output {
                        panel.relayout();
                    }
                }
                #[cfg(feature = "network")]
                Tab::Network => {
                    if let Some(panel) = &mut w.network {
                        panel.relayout();
                    }
                }
                _ => (),
            }
        })
        .child(body)
}

fn inspector(window: &Window) -> El {
    let mut body = col().w_full().max_w(670.).gap(20.);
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
        snapshot_body(&window.jobs, &window.args)
    } else {
        workflows::body(&window.jobs)
    });
    let review = window
        .jobs
        .previewing()
        .then(|| window.jobs.review.revision());
    col()
        // Never inherit a scrolled draft's position for a fresh decision.
        .key(if let Some(rev) = review {
            format!("review-{rev}")
        } else {
            "inspector".into()
        })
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

#[cfg(test)]
mod tests {
    use super::*;
    use clap::Parser;
    use pixels::Viewport;

    #[test]
    fn pixels_distinguish_inspection_targets() {
        let display = Viewport(448, 800, 1);
        for (flag, action, name, len) in [
            ("--inspect", "Inspect job", "Operation", 64),
            ("--status", "Check status", "Job", 32),
        ] {
            for refresh in [false, true] {
                let field = |suffix| {
                    let mut w = Window::new(Args::parse_from([
                        "shellport",
                        "host",
                        flag,
                        &format!("{}{suffix}", "1".repeat(len - 1)),
                    ]));
                    w.active = true;
                    if refresh {
                        w.jobs.view = View::Error("Retry".into());
                    }
                    display.field(w, if refresh { "Refresh" } else { action }, name)
                };
                assert!(field("2") != field("3"));
            }
        }
    }

    #[test]
    fn pixels_distinguish_the_role_when_refreshing_the_same_job() {
        let role = |flag| {
            let mut w = Window::new(Args::parse_from([
                "shellport",
                "host",
                flag,
                &"01".repeat(16),
            ]));
            w.active = true;
            w.jobs.view = View::Error("Retry".into());
            Viewport(448, 800, 1).field(w, "Refresh", "Role")
        };
        assert!(role("--status") != role("--inspect"));
    }

    #[test]
    fn pixels_distinguish_account_and_effective_port_without_resolving_names() {
        let paint = |user, port, target| {
            let mut w = Window::new(Args::parse_from([
                "shellport",
                "-l",
                user,
                "-p",
                port,
                "--inspect",
                &"1".repeat(32),
                target,
            ]));
            w.active = true;
            Viewport(448, 800, 1).field(w, "Inspect job", "Endpoint")
        };
        let before = paint("alice", "51822", "build.invalid");
        assert!(before != paint("carol", "51822", "build.invalid"));
        assert!(before != paint("alice", "51823", "build.invalid"));
        assert!(before == paint("alice", "51823", "build.invalid:51822"));
    }

    #[test]
    fn a_hidden_inspector_allows_neither_refresh_shortcuts_nor_old_clicks() {
        let display = Viewport(448, 800, 1);
        let mut w = Window::new(Args::parse_from(["shellport"]));
        w.tab = Tab::Jobs;
        w.active = true;
        w.wake = Some(std::sync::Arc::new(|| {}));
        let mut rt = display.runtime(w);
        rt.on_key = Some(crate::on_key);
        display.held_resize(&mut rt, "Inspect job", |rt| {
            assert!(rt.find("Inspect job").is_none());
            rt.key(rune::KeyEvent {
                key: rune::Key::Function(5),
                mods: rune::Mods::default(),
            });
            rt.frame(0.);
        });
        assert!(rt.state.jobs.editing());
        rt.set_viewport((448., 80.), 1.);
        rt.frame(0.);
        assert!(rt.find("Inspect job").is_none());
        rt.key(rune::KeyEvent {
            key: rune::Key::Function(5),
            mods: rune::Mods::default(),
        });
        rt.frame(0.);
        assert!(rt.state.jobs.editing());
        rt.set_viewport((448., 800.), 1.);
        rt.frame(0.);
        // A fresh click on the empty form can only reach a local error.
        rt.click("Inspect job");
        assert!(!rt.state.jobs.editing());
    }
}
