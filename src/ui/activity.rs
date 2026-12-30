//! A local overview of panes and explicitly inspected jobs. Only a local
//! tab index can navigate to a shell. A workflow row opens its own history.
//! The sample board has no network access or terminal handles.

mod inbox;

use super::{Tab, View, Window, code, gray, label, rule};
pub(crate) use inbox::{count, flagged, refresh};
use rune::{Color, Cursor, El, Key, KeyEvent, ScrollSpec, TextStyle, Tx, col, el, row, text};
use shellguard_client::{
    activity::Activity,
    protocol::{
        jobs::{Summary, Termination},
        pipe::{Exit, Output},
        signals::{BlockedKind, ProgramState},
    },
    workflow::{Completion, Phase, Run},
};
use shellport::Review;

#[derive(Clone, Copy, Eq, PartialEq)]
enum Tone {
    Quiet,
    Blue,
    Amber,
    Red,
    Green,
}

impl Tone {
    // Both marks use the same hue. Text gives the state even when a
    // display cannot reproduce the distinction between red and green.
    fn colors(self) -> (Color, Color) {
        let rgb = Color::srgb_u8;
        match self {
            Self::Quiet => (gray(189), gray(36)),
            Self::Blue => (rgb(104, 181, 255), rgb(14, 42, 73)),
            Self::Amber => (rgb(255, 198, 70), rgb(56, 39, 12)),
            Self::Red => (rgb(255, 111, 114), rgb(66, 22, 29)),
            Self::Green => (rgb(80, 222, 146), rgb(11, 53, 37)),
        }
    }
}

fn status(activity: Activity) -> (&'static str, Tone) {
    use Activity::*;
    use ProgramState::*;
    use Tone::*;
    match activity {
        Connecting => ("Connecting", Quiet),
        Detaching => ("Detaching", Quiet),
        Interactive(Blocked, reason, _) => (
            match reason {
                Some(BlockedKind::Question) => "Question",
                Some(BlockedKind::Permission) => "Permission",
                Some(BlockedKind::Auth) => "Authentication",
                None => "Blocked",
            },
            Amber,
        ),
        Interactive(Working, ..) => ("Working", Blue),
        Interactive(Idle, ..) => ("Connected", Quiet),
        Interactive(Done, ..) => ("Reported done", Quiet),
        Interactive(Error, ..) => ("Reported error", Red),
        Shell(true) => ("Attached", Blue),
        Shell(false) => ("Detached", Quiet),
        InputBlocked => ("Input blocked", Amber),
        Pending | Reader(Summary::Pending) => ("Pending", Quiet),
        Ready => ("Ready", Quiet),
        Uncertain | Reader(Summary::DispatchPossible) => ("Unconfirmed", Amber),
        Reader(Summary::Complete) => ("Complete", Quiet),
        Cancelled | Reader(Summary::Cancelled) => ("Cancelled", Quiet),
        Retired | Reader(Summary::Retired) => ("Retired", Quiet),
        InProgress => ("In progress", Blue),
        Draining(Exit::Code(0)) => ("Draining", Blue),
        Draining(_) => ("Draining", Amber),
        Finished(Exit::Code(0)) => ("Succeeded", Green),
        Finished(Exit::LaunchFailed) => ("Launch failed", Red),
        Finished(_) => ("Failed", Red),
        Interrupted(Termination::TimedOut) => ("Timed out", Red),
        Interrupted(Termination::Stopped) => ("Stopped", Amber),
        Interrupted(Termination::IoError) => ("I/O error", Red),
    }
}

fn phase(state: Phase) -> (&'static str, Tone) {
    match state {
        Phase::Finished(exit) => status(Activity::Finished(exit)),
        Phase::Interrupted(_, reason) => status(Activity::Interrupted(reason)),
        Phase::Running => ("Running", Tone::Blue),
        Phase::Pending => ("Pending", Tone::Quiet),
        Phase::Skipped => ("Skipped", Tone::Quiet),
    }
}

const FILTERS: [&str; 5] = ["All", "Interactive", "Jobs", "Workflows", "Needs attention"];
const ATTENTION: usize = 4;

/// Live tabs contribute display facts and local dismissals. Each sample
/// run has its own bounded log store, independent of the selection.
pub(crate) struct Board {
    demo: Vec<Run>,
    notices: Vec<inbox::Notice>,
    fresh: bool,
    filter: usize,
    selection: Option<Open>,
    // A tab slot can be reused after leaving Activity. An old pointer
    // callback cannot select its replacement, even on the same route.
    visit: Review,
    detail: Option<(usize, usize)>,
}

impl Board {
    pub(crate) fn new(demo: bool) -> Self {
        Self {
            demo: if demo { examples() } else { Vec::new() },
            notices: Vec::new(),
            fresh: false,
            filter: 0,
            selection: None,
            visit: Review::default(),
            detail: None,
        }
    }

    pub(crate) fn close_detail(&mut self) {
        self.detail = None;
    }

    pub(crate) fn retire_selection(&mut self) {
        self.selection = None;
        self.visit.renew();
    }

    fn set_filter(&mut self, filter: usize, tx: &mut Tx) {
        self.filter = filter;
        self.retire_selection();
        tx.scroll_to_y("activity-view", 0.);
        tx.instant();
    }
}

pub(crate) fn open_inbox(window: &mut Window, tx: &mut Tx) {
    if !window.active {
        return;
    }
    window.select(Tab::Activity, tx);
    if window.tab == Tab::Activity {
        refresh(window);
        window.activity.close_detail();
        window.activity.set_filter(ATTENTION, tx);
    }
}

#[derive(Clone, Copy, Eq, PartialEq)]
enum Open {
    Pane(Tab),
    History(usize, usize),
}

struct Item<'a> {
    host: &'a str,
    name: String,
    kind: &'static str,
    run: Option<&'a Run>,
    percent: Option<u8>,
    state: (&'static str, Tone),
    attention: bool,
    open: Option<Open>,
}

impl<'a> Item<'a> {
    fn live(host: &'a str, name: impl Into<String>, activity: Activity, tab: Tab) -> Self {
        Self {
            host,
            name: name.into(),
            kind: match tab {
                Tab::Terminal(_)
                    if matches!(activity, Activity::Interactive(..))
                        && activity != Activity::interactive() =>
                {
                    "PTY hint"
                }
                Tab::Terminal(_) => "Interactive",
                _ => "Job",
            },
            run: None,
            percent: match activity {
                Activity::Interactive(_, _, progress) => progress,
                _ => None,
            },
            state: status(activity),
            attention: activity.needs_attention(),
            open: Some(Open::Pane(tab)),
        }
    }

    // Live items move as preceding attachments end. Pointer identity
    // follows the actual tab, never the current ordinal in the list.
    fn key(&self, index: usize) -> String {
        match self.open {
            Some(Open::Pane(Tab::Output)) => "activity-output".into(),
            #[cfg(feature = "network")]
            Some(Open::Pane(Tab::Network)) => "activity-network".into(),
            Some(Open::Pane(tab)) => format!("activity-tab-{}", tab.shortcut()),
            _ => format!("item-{index}"),
        }
    }

    fn visible(&self, filter: usize) -> bool {
        match filter {
            1 => matches!(self.kind, "Interactive" | "PTY hint"),
            2 => matches!(self.kind, "Job" | "Read-only output"),
            3 => self.run.is_some(),
            ATTENTION => self.attention,
            _ => true,
        }
    }
}

fn rows(window: &Window) -> Vec<Item<'_>> {
    let runs = &window.activity.demo;
    if !runs.is_empty() {
        let workflow = |index: usize, host| {
            let run = &runs[index];
            let current = run.current();
            Item {
                host,
                name: run.name().into(),
                kind: "Workflow",
                run: Some(run),
                percent: None,
                state: phase(current.phase),
                attention: matches!(current.phase, Phase::Finished(exit) if exit != Exit::Code(0)),
                open: Some(Open::History(index, current.number)),
            }
        };
        let prompt = |host, name: &str, reason| Item {
            host,
            name: name.into(),
            kind: "Interactive",
            run: None,
            percent: None,
            state: status(Activity::Interactive(
                ProgramState::Blocked,
                Some(reason),
                None,
            )),
            attention: true,
            open: None,
        };
        return vec![
            prompt("den1", "ShellGuard rekey fix", BlockedKind::Question),
            workflow(0, "den1"),
            workflow(1, "sjc1"),
            Item {
                host: "local",
                name: "Shikaku proofs".into(),
                kind: "Job",
                run: None,
                percent: Some(68),
                state: ("Running", Tone::Blue),
                attention: false,
                open: None,
            },
            prompt("sjc1", "Shellport development", BlockedKind::Permission),
            workflow(2, "den1"),
        ];
    }
    let mut items = Vec::new();
    for (index, port) in window.ports.iter().enumerate() {
        if let Some(port) = port
            && let Some(activity) = port.activity()
        {
            items.push(Item::live(
                port.tab_host().unwrap_or("Remote"),
                port.tab_destination().unwrap_or("Terminal"),
                activity,
                Tab::Terminal(index),
            ));
        }
    }
    if let View::Result(snapshot, clock) = &window.jobs.view {
        let host = window
            .jobs
            .endpoint
            .text
            .trim()
            .rsplit('@')
            .next()
            .unwrap_or_default();
        let name = format!("{:.8}   {clock}", snapshot.job.to_string());
        items.push(Item::live(host, name, snapshot.activity(), Tab::Jobs));
    }
    if let Some(panel) = &window.output {
        items.push(Item {
            host: panel.host(),
            name: format!("{:.8}", panel.reference()),
            kind: "Read-only output",
            run: None,
            percent: None,
            state: (
                panel.description(),
                if panel.attention() {
                    Tone::Amber
                } else {
                    Tone::Quiet
                },
            ),
            attention: panel.attention(),
            open: Some(Open::Pane(Tab::Output)),
        });
    }
    #[cfg(feature = "network")]
    if let Some(panel) = &window.network {
        items.push(Item {
            host: panel.host(),
            name: panel.name().into(),
            kind: "Network",
            run: None,
            percent: None,
            state: (
                panel.description(),
                if panel.attention() {
                    Tone::Amber
                } else {
                    Tone::Quiet
                },
            ),
            attention: panel.attention(),
            open: Some(Open::Pane(Tab::Network)),
        });
    }
    for item in &mut items {
        if let Some(Open::Pane(tab)) = item.open {
            item.attention &= flagged(window, tab);
        }
    }
    items
}

fn dot(tone: Tone) -> El {
    el().size(10., 10.).radius(5.).fill(tone.colors().0)
}

fn badge(value: String, tone: Tone) -> El {
    let (ink, bg) = tone.colors();
    el().radius(14.).h(26.).px(11.).center().fill(bg).child(
        text(value)
            .font(TextStyle::new(13., 600.).mono())
            .color(ink),
    )
}

fn progress(item: &Item<'_>, width: f32) -> El {
    let mut cell = col().w(width).gap(7.);
    let tone = item.state.1;
    if let Some(run) = item.run {
        let current = run.current();
        let mut top = row().items_center().w_full().gap(10.).child(badge(
            format!("{:02} / {:02}", current.number, run.steps().len()),
            tone,
        ));
        if width > 135. {
            top = top.child(
                label(current.name, 14., 500., 222)
                    .shrink()
                    .truncate_middle(),
            );
        }
        // One mark per step, with equal widths regardless of elapsed time.
        let mut track = row().w_full().gap(3.);
        for step in run.steps() {
            let color = match step.phase {
                Phase::Pending | Phase::Skipped => gray(58),
                state => phase(state).1.colors().0,
            };
            track = track.child(el().w(0.).grow(1.).h(4.).radius(2.).fill(color));
        }
        cell = cell.child(top).child(track);
    } else if let Some(percent) = item.percent {
        let mut bar = row()
            .w_full()
            .gap(9.)
            .items_center()
            .child(code(format!("{percent}%")));
        if width > 130. {
            let w = width - 52.;
            bar = bar.child(
                row().w(w).h(4.).radius(2.).fill(gray(58)).child(
                    el().w(w * f32::from(percent) / 100.)
                        .h(4.)
                        .radius(2.)
                        .fill(tone.colors().0),
                ),
            );
        }
        cell = cell.child(bar);
    }
    cell
}

// A split can still show Activity while another surface owns the keyboard.
fn focused(window: &Window) -> bool {
    window.active && window.tab == Tab::Activity && !window.tools.modal()
}

fn action(window: &mut Window, open: Open, tx: &mut Tx) {
    if !focused(window) {
        return;
    }
    tx.instant();
    match open {
        Open::Pane(tab) => window.select(tab, tx),
        Open::History(index, step) => {
            window.activity.detail = Some((index, step));
            tx.scroll_to_y("activity-view", 0.);
        }
    }
}

// Keep the two hit targets separate. Dismissing a PTY hint must never
// type a response, select the source, or acknowledge a remote request.
fn inbox_row(tab: Tab, item: &Item<'_>, board: &Board, width: f32) -> El {
    let key = item.key(0);
    let button = |title: &'static str, perform: fn(&mut Window, Tab, &mut Tx)| {
        let visit = board.visit.revision();
        super::button(title, false, move |w, tx| {
            if !focused(w) || w.activity.detail.is_some() {
                return;
            }
            // The worker may have replaced a hint after the last frame.
            refresh(w);
            if w.activity.visit.accepts(visit, focused(w), flagged(w, tab)) {
                perform(w, tab, tx);
            }
        })
        .key(format!("{key}-{title}"))
    };
    let (state, tone) = item.state;
    let details = col()
        .gap(5.)
        .child(
            row()
                .items_center()
                .gap(8.)
                .child(dot(tone))
                .child(label(state, 15., 550., 245).truncate_middle()),
        )
        .child(
            label(
                format!("{}   {}   {}", item.kind, item.host, item.name),
                13.,
                450.,
                187,
            )
            .truncate_middle(),
        );
    let controls = row()
        .gap(8.)
        .child(button("Jump", |w, target, tx| {
            action(w, Open::Pane(target), tx)
        }))
        .child(button("Dismiss", |w, target, _| w.activity.dismiss(target)));
    let selected = board.selection == Some(Open::Pane(tab));
    let line = if width >= 456. {
        row()
            .items_center()
            .child(details.w(0.).grow(1.).pr(10.))
            .child(controls)
    } else {
        col().gap(10.).child(details.w_full()).child(controls)
    };
    line.key(key)
        .w_full()
        .px(12.)
        .py(14.)
        .fill(gray(if selected { 38 } else { 0 }))
}

fn item_row(index: usize, item: &Item<'_>, available: f32, board: &Board) -> El {
    if board.filter == ATTENTION
        && let Some(Open::Pane(tab)) = item.open
    {
        return inbox_row(tab, item, board, available);
    }
    let selection = board.selection;
    let (state, tone) = item.state;
    let position = if let Some(run) = item.run {
        format!(
            "step {} of {}, {}",
            run.current().number,
            run.steps().len(),
            run.current().name
        )
    } else {
        item.percent
            .map(|n| format!("{n} percent"))
            .unwrap_or_default()
    };
    let mut line = row()
        .w_full()
        .px(12.)
        .h(76.)
        .items_center()
        .key(item.key(index))
        .label(format!(
            "{}, {}, {}, {position}, {state}",
            item.host, item.name, item.kind
        ));
    if let Some(open) = item.open {
        let visit = board.visit.revision();
        line = line
            .role("button")
            .checked(selection == Some(open))
            .fill(gray(if selection == Some(open) { 40 } else { 0 }))
            .cursor(Cursor::Pointer)
            .hover(gray(21))
            .on_press(move |w: &mut Window, tx: &mut Tx| {
                if w.activity
                    .visit
                    .accepts(visit, focused(w), w.activity.detail.is_none())
                    && rows(w)
                        .iter()
                        .any(|row| row.open == Some(open) && row.visible(w.activity.filter))
                {
                    action(w, open, tx);
                }
            });
    }
    let status = row()
        .items_center()
        .gap(10.)
        .w(145.)
        .child(dot(tone))
        .child(label(state, 15., 550., 245));
    if available < 620. {
        return line
            .child(
                col()
                    .gap(6.)
                    .w(0.)
                    .grow(1.)
                    .child(label(&item.name, 15., 550., 248).truncate_middle())
                    .child(
                        label(
                            format!("{}   {}   {position}", item.host, item.kind),
                            12.,
                            450.,
                            185,
                        )
                        .truncate_middle(),
                    ),
            )
            .child(status);
    }
    let width = available * 0.245;
    line.child(code(item.host).w(available * 0.115).truncate_middle())
        .child(
            label(&item.name, 16., 550., 245)
                .w(0.)
                .grow(1.)
                .shrink()
                .pr(16.)
                .truncate_middle(),
        )
        .child(label(item.kind, 14., 450., 190).w(available * 0.15))
        .child(progress(item, width))
        .child(el().w(available * 0.055))
        .child(status)
}

fn overview(window: &Window, width: f32) -> El {
    let items = rows(window);
    let filter = window.activity.filter;
    let mut filters = col().w_full().gap(4.);
    let mut controls = row().w_full().gap(4.).items_center();
    for (i, name) in FILTERS.iter().enumerate() {
        if width < 450. && i == 3 {
            filters = filters.child(controls);
            controls = row().w_full().gap(4.).items_center();
        }
        let title = if i == ATTENTION {
            format!(
                "{name}  {}",
                items.iter().filter(|item| item.visible(i)).count()
            )
        } else {
            name.to_string()
        };
        let selected = i == filter;
        let mut chip = el()
            .key(format!("filter-{i}"))
            .label(&title)
            .role("button")
            .checked(selected)
            .h(32.)
            .px(if width < 670. { 6. } else { 14. })
            .radius(7.)
            .center()
            .fill(gray(if selected { 43 } else { 0 }))
            .hover(gray(36))
            .cursor(Cursor::Pointer)
            .on_press(move |w: &mut Window, tx: &mut Tx| {
                if focused(w) && w.activity.detail.is_none() {
                    w.activity.set_filter(i, tx);
                }
            });
        chip = chip.child(label(
            title,
            if width < 670. { 12. } else { 14. },
            550.,
            if selected { 250 } else { 180 },
        ));
        controls = controls.child(chip);
    }
    let mut body = col()
        .w_full()
        .child(filters.child(controls))
        .child(el().h(24.));
    if filter == ATTENTION && window.activity.demo.is_empty() && width >= 456. {
        body = body
            .child(label(
                "Enter to jump   /   Delete to dismiss locally",
                13.,
                450.,
                173,
            ))
            .child(el().h(12.));
    } else if width >= 620. {
        let title = |name: &str| label(name, 13., 550., 160);
        body = body.child(
            row()
                .w_full()
                .items_center()
                .h(32.)
                .px(12.)
                .child(title("Host").w(width * 0.115))
                .child(title("Name").w(0.).grow(1.))
                .child(title("Type").w(width * 0.15))
                .child(title("Progress").w(width * 0.30))
                .child(title("Status").w(145.)),
        );
    }
    body = body.child(rule());
    let mut count = 0;
    for (i, item) in items
        .iter()
        .enumerate()
        .filter(|(_, item)| item.visible(filter))
    {
        body = body
            .child(item_row(i, item, width, &window.activity))
            .child(rule());
        count += 1;
    }
    if count == 0 {
        body = body.child(el().h(36.)).child(label(
            if filter == ATTENTION {
                "Nothing needs attention."
            } else if items.is_empty() {
                "Connect a terminal or inspect a job to see it here."
            } else {
                "No matching activity."
            },
            16.,
            450.,
            186,
        ));
    }
    body
}

// A log is untrusted even when an executor authenticated the stream.
// Keep ordinary Unicode and LF, but neutralize terminal controls,
// paragraph separators and explicit bidirectional formatting.
fn log_text(bytes: &[u8]) -> String {
    String::from_utf8_lossy(bytes)
        .chars()
        .map(|c| {
            if (c.is_control() && c != '\n')
                || matches!(c, '\u{061c}' | '\u{200e}' | '\u{200f}' | '\u{2028}'..='\u{202e}' | '\u{2066}'..='\u{2069}')
            {
                '\u{fffd}'
            } else {
                c
            }
        })
        .collect()
}

fn detail(board: &Board, index: usize, number: usize, width: f32) -> El {
    let run = &board.demo[index];
    let selected = run.steps().nth(number - 1).unwrap();
    let (state, tone) = phase(selected.phase);
    let mut list = col().w_full().gap(3.);
    for step in run.steps() {
        let n = step.number;
        let (title, shade) = phase(step.phase);
        list = list.child(
            row()
                .key(format!("step-{n}"))
                .role("button")
                .label(format!("{n}. {}, {title}", step.name))
                .checked(n == number)
                .items_center()
                .w_full()
                .h(34.)
                .px(9.)
                .gap(10.)
                .radius(5.)
                .fill(gray(if n == number { 37 } else { 0 }))
                .hover(gray(32))
                .cursor(Cursor::Pointer)
                .on_press(move |w: &mut Window, tx: &mut Tx| action(w, Open::History(index, n), tx))
                .child(code(format!("{n:02}")))
                .child(dot(shade))
                .child(
                    label(step.name, 14., 500., 235)
                        .grow(1.)
                        .w(0.)
                        .truncate_middle(),
                )
                .child(label(title, 12., 450., 176)),
        );
    }
    let mut output = col()
        .gap(13.)
        .w_full()
        .child(
            row()
                .items_center()
                .gap(12.)
                .child(badge(
                    format!("{number:02} / {:02}", run.steps().len()),
                    tone,
                ))
                .child(
                    label(selected.name, 19., 600., 250)
                        .shrink()
                        .truncate_middle(),
                ),
        )
        .child(label(
            if let Phase::Finished(Exit::Code(code)) = selected.phase {
                format!("{state}   /   Exit {code}")
            } else {
                state.into()
            },
            14.,
            500.,
            190,
        ))
        .child(rule());
    for (stream, title) in [(Output::Stdout, "stdout"), (Output::Stderr, "stderr")] {
        let log = run.log(number, stream).unwrap();
        if log.start() > 0 {
            output = output.child(label(
                format!("{} earlier bytes omitted", log.start()),
                13.,
                450.,
                188,
            ));
        }
        // Paint log data as text. Never interpret ANSI, paste the bytes
        // into a pane, or fold an OSC from a log into its current hints.
        let content = if log.bytes().is_empty() {
            "No output".to_owned()
        } else {
            log_text(log.bytes())
        };
        output = output
            .child(label(title, 13., 550., 165))
            .child(code(content))
            .child(el().h(6.));
    }
    let columns = if width >= 750. {
        row()
            .gap(32.)
            .child(list.w(336.))
            .child(output.w(0.).grow(1.))
    } else {
        col().gap(24.).child(output).child(list)
    };
    col()
        .w_full()
        .gap(22.)
        .child(
            row()
                .w_full()
                .items_center()
                .gap(18.)
                .child(super::button("Back", false, |w, _| {
                    if focused(w) {
                        w.activity.close_detail()
                    }
                }))
                .child(label(run.name(), 21., 550., 245).shrink().truncate_middle()),
        )
        .child(rule())
        .child(columns.w_full())
}

pub(super) fn view(window: &Window, width: f32, fits: bool) -> El {
    let pad = if width >= 740. { 36. } else { 14. };
    let available = (width - 2. * pad).clamp(0., 1120.);
    let board = &window.activity;
    let mut title = row()
        .items_center()
        .w_full()
        .gap(12.)
        .child(label("Activity", 27., 600., 250));
    if !board.demo.is_empty() {
        title = title
            .child(el().grow(1.))
            .child(label("Demo data", 13., 500., 190));
    } else if let Some((action, problem)) = window.alerts.control() {
        let control = if window.alerts.saving() {
            row()
                .h(32.)
                .items_center()
                .child(label(action, 13., 500., 194))
        } else {
            let visit = board.visit.revision();
            super::button(action, false, move |w, _| {
                if w.activity.visit.accepts(
                    visit,
                    focused(w) && w.can_review(Tab::Activity),
                    w.alerts.control() == Some((action, problem)),
                ) {
                    w.activity.retire_selection();
                    w.alerts.toggle();
                }
            })
        };
        let mut alerts = col().gap(5.).child(control);
        if let Some(problem) = problem {
            alerts = alerts.child(label(problem, 12., 500., 194).truncate_middle());
        }
        if !fits {
            alerts = super::enlarge();
        }
        title = if available >= 320. {
            title.child(el().grow(1.)).child(alerts)
        } else {
            col().gap(10.).w_full().child(title).child(alerts)
        };
    }
    let content = match board.detail {
        Some((i, n)) => detail(board, i, n, available),
        None => overview(window, available),
    };
    col()
        .key("activity-view")
        .w_full()
        .h(0.)
        .grow(1.)
        .shrink()
        .items_center()
        .px(pad)
        .py(28.)
        .fill(gray(0))
        .scroll(ScrollSpec {
            stick_bottom: false,
        })
        .child(
            col()
                // The callback and the path must both name this visit.
                .key(format!("visit-{}", board.visit.revision()))
                .w_full()
                .max_w(1120.)
                .gap(21.)
                .child(title)
                .child(content),
        )
}

pub(crate) fn key(window: &mut Window, event: &KeyEvent, tx: &mut Tx) {
    if !focused(window) {
        return;
    }
    refresh(window);
    let board = &mut window.activity;
    if let Some((i, n)) = board.detail {
        match event.key {
            Key::Escape => board.close_detail(),
            Key::Up if n > 1 => board.detail = Some((i, n - 1)),
            Key::Down if n < board.demo[i].steps().len() => board.detail = Some((i, n + 1)),
            _ => return,
        }
    } else {
        match event.key {
            Key::Right => board.set_filter((board.filter + 1) % FILTERS.len(), tx),
            Key::Left => board.set_filter((board.filter + FILTERS.len() - 1) % FILTERS.len(), tx),
            Key::Delete | Key::Backspace if board.filter == ATTENTION => {
                if let Some(Open::Pane(tab)) = board.selection {
                    board.dismiss(tab);
                }
            }
            Key::Up | Key::Down | Key::Enter => {
                // Keep a tab or run identity across updates. If it disappears,
                // a stray Enter must not open the row that took its place.
                let choices: Vec<_> = rows(window)
                    .iter()
                    .enumerate()
                    .filter(|(_, item)| item.visible(window.activity.filter))
                    .filter_map(|(i, item)| item.open.map(|open| (item.key(i), open)))
                    .collect();
                if choices.is_empty() {
                    return;
                }
                let current = choices
                    .iter()
                    .position(|&(_, open)| Some(open) == window.activity.selection);
                let last = choices.len() - 1;
                let next = match event.key {
                    Key::Up => current.map_or(last, |i| i.saturating_sub(1)),
                    Key::Down => current.map_or(0, |i| (i + 1).min(last)),
                    _ => {
                        if let Some(i) = current {
                            action(window, choices[i].1, tx);
                        }
                        return;
                    }
                };
                let (key, open) = &choices[next];
                window.activity.selection = Some(*open);
                tx.scroll_into_view(key.clone());
            }
            _ => return,
        }
    }
    tx.instant();
}

// Populate real history objects with deterministic local examples. The
// demo never submits these as commands or claims an authenticated result.
fn examples() -> Vec<Run> {
    let build = |name, steps: &[&str], passed, failed| {
        let mut run = Run::start(name, steps, 512).unwrap();
        for n in 1..=passed {
            let message = format!("{} completed successfully.", steps[n - 1]);
            run.append(n, Output::Stdout, 0, message.as_bytes())
                .unwrap();
            run.finish(
                n,
                Completion::collected(Exit::Code(0), [message.len() as u64, 0]),
            )
            .unwrap();
        }
        if failed {
            let error = b"ld: firmware exceeds the flash region by 4096 bytes";
            run.append(passed + 1, Output::Stderr, 0, error).unwrap();
            run.finish(
                passed + 1,
                Completion::collected(Exit::Code(1), [0, error.len() as u64]),
            )
            .unwrap();
        } else if passed < steps.len() {
            run.append(
                passed + 1,
                Output::Stdout,
                0,
                b"Checking workspace crates...",
            )
            .unwrap();
        }
        run
    };
    vec![
        build(
            "RustCrypto CI",
            &[
                "Checkout",
                "Toolchain",
                "Format",
                "Clippy",
                "Unit tests",
                "Doctests",
                "MSRV",
                "Features",
                "Cross compile",
                "Examples",
                "Docs",
                "Package",
                "Publish results",
            ],
            3,
            false,
        ),
        build(
            "WaveGraph firmware",
            &[
                "Checkout",
                "Toolchain",
                "Assets",
                "DSP",
                "Drivers",
                "Compile",
                "Link",
                "Package",
                "Verify",
            ],
            6,
            true,
        ),
        build(
            "Debian image",
            &[
                "Checkout",
                "Base image",
                "Packages",
                "Users",
                "Network",
                "Services",
                "Configure",
                "Cleanup",
                "Seal",
                "Boot test",
                "Export",
                "Verify",
            ],
            12,
            false,
        ),
    ]
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn logs_preserve_text_without_accepting_display_controls() {
        let raw = "stdout\n界\x1b]7501;state=done\x07\r\u{202e}x\u{2069}";
        assert_eq!(
            log_text(raw.as_bytes()),
            "stdout\n界�]7501;state=done��\u{fffd}x�"
        );
        assert_eq!(log_text(&[0xfe, b'a']), "�a");
    }

    #[test]
    fn the_row_identity_is_independent_of_list_order_and_hint() {
        let one = Item::live("host", "pane", Activity::interactive(), Tab::Terminal(1));
        let two = Item::live("host", "pane", Activity::interactive(), Tab::Terminal(2));
        let prompt = Item::live(
            "host",
            "pane",
            Activity::Interactive(ProgramState::Blocked, Some(BlockedKind::Auth), None),
            Tab::Terminal(1),
        );
        assert_ne!(one.key(0), two.key(0));
        assert_eq!(one.key(1), prompt.key(0));
        assert_eq!(prompt.kind, "PTY hint");
        assert!(prompt.visible(1) && prompt.visible(4));
        assert!(!prompt.visible(2));
    }
}
