//! Pin only a visible screen while selecting or finding text. Each row is
//! shared with the retained renderer. The worker and the live frame keep
//! advancing, so leaving review jumps straight to the latest image.

use super::{Tab, Tools, Window, advance, close, edit, modified, transition};
use crate::ui::{BAR, gray, label};
use rune::{Cursor, Cx, Drag, El, Key, KeyEvent, Phase, Tx, el, row};
use shellport::Review as Visit;
use shellport::{Frame, Selection};

pub(crate) struct Review {
    visit: Visit,
    pub(super) index: usize,
    pub(super) frame: Frame,
    query: Option<String>,
    hits: Vec<Selection>,
    pos: usize,
}

impl Review {
    pub(super) fn selection(&self) -> Option<Selection> {
        self.hits.get(self.pos).copied()
    }
}

fn begin(state: &mut Window, index: usize, query: Option<String>, tx: &mut Tx) {
    if state.tab != Tab::Terminal(index) || !state.active || !state.args.permits_terminal() {
        return;
    }
    let Some(port) = &mut state.ports[index] else {
        return;
    };
    port.set_focused(false);
    let frame = port.screen().frame().clone();
    transition(
        state,
        Tools::Review(Review {
            visit: Visit::default(),
            index,
            frame,
            query,
            hits: Vec::new(),
            pos: 0,
        }),
        tx,
    );
}

pub(super) fn find(state: &mut Window, tx: &mut Tx) {
    if let Tab::Terminal(index) = state.tab {
        begin(state, index, Some(String::new()), tx);
    }
}

pub(crate) fn drag(state: &mut Window, index: usize, d: &mut Drag, tx: &mut Tx) {
    if !state.active || matches!(state.tools, Tools::Actions(_)) {
        return;
    }
    if d.phase == Phase::Down {
        state.select(Tab::Terminal(index), tx);
        begin(state, index, None, tx);
        // Double-click selects a word. Triple-click selects a physical
        // row. A plain click just focuses, and releases the pinned image.
    }
    let Tools::Review(review) = &mut state.tools else {
        return;
    };
    if review.index != index || review.query.is_some() {
        return;
    }
    if d.cancelled() || (d.phase == Phase::Up && d.clicks == 1 && d.dx.abs().max(d.dy.abs()) < 3.) {
        close(state, tx);
        return;
    }
    let frame = &review.frame;
    let last = frame.cols.saturating_sub(1);
    let bottom = frame.rows.len().saturating_sub(1) as u16;
    let point = |x, y| {
        let (x, y) = state.metrics.point(x, y);
        (x.min(last), y.min(bottom))
    };
    let (x, y) = point(d.start_x, d.start_y);
    let end = point(d.x, d.y);
    let selection = if d.clicks >= 3 {
        frame.selection((0, y), (last, y))
    } else if d.clicks == 2 && (x, y) == end {
        frame.word_at(x, y)
    } else {
        frame.selection((x, y), end)
    };
    review.visit.renew();
    review.hits.clear();
    review.hits.extend(selection);
    tx.instant();
}

fn copy(state: &mut Window, tx: &mut Tx) {
    if let Tools::Review(review) = &state.tools
        && let Some(hit) = review.selection()
    {
        tx.copy(review.frame.selected_text(hit));
        close(state, tx);
    }
}

pub(super) fn key(state: &mut Window, event: &KeyEvent, tx: &mut Tx) {
    if modified(event) && event.is_command('c') {
        if !tx.key_repeat() {
            copy(state, tx);
        }
        return;
    }
    let Tools::Review(view) = &mut state.tools else {
        return;
    };
    let Some(query) = &mut view.query else { return };
    if matches!(event.key, Key::Enter | Key::Down | Key::Up) {
        view.visit.renew();
        advance(
            &mut view.pos,
            view.hits.len(),
            event.mods.shift || event.key == Key::Up,
        );
    } else if edit(query, event) {
        view.visit.renew();
        view.hits = view.frame.find(query);
        view.pos = 0;
    }
    tx.instant();
}

pub(crate) fn review_bar(state: &Window, cx: &mut Cx<Window>) -> El {
    let Tools::Review(view) = &state.tools else {
        return el();
    };
    let insets = cx.chrome_insets();
    let action = |title: &'static str, handle: fn(&mut Window, &mut Tx)| {
        let visit = view.visit.revision();
        el().key(format!("review-{title}"))
            .role("button")
            .label(title)
            .px(9.)
            .h(25.)
            .radius(5.)
            .fill(gray(54))
            .hover(gray(72))
            .center()
            .cursor(Cursor::Pointer)
            .on_press(move |s: &mut Window, tx: &mut Tx| {
                if matches!(&s.tools, Tools::Review(v) if v.visit.accepts(visit, s.active, s.tab == Tab::Terminal(v.index))) {
                    handle(s, tx);
                }
            })
            .child(label(title, 12., 500., 230))
    };
    let mut bar = row()
        .key(format!("screen-review-{}", view.visit.revision()))
        .w_full()
        .h(BAR)
        .fill(gray(31))
        .items_center()
        .gap(8.)
        .pl(insets.leading + 14.)
        .pr(insets.trailing + 14.)
        .window_drag();
    if let Some(query) = &view.query {
        bar = bar
            .child(label("Find", 12., 600., 225))
            .child(
                label(
                    if query.is_empty() {
                        "Type to search"
                    } else {
                        query
                    },
                    13.,
                    450.,
                    if query.is_empty() { 150 } else { 255 },
                )
                .truncate_middle()
                .shrink(),
            )
            .child(label(
                format!(
                    "{} / {}",
                    (view.pos + 1).min(view.hits.len()),
                    view.hits.len()
                ),
                12.,
                450.,
                180,
            ));
        if cx.window_size().0 > 730. {
            bar = bar.child(label("Enter next    Shift Enter previous", 11., 450., 159));
        }
    }
    bar = bar.child(el().grow(1.));
    if cx.window_size().0 > 490. {
        bar = bar.child(label("Frozen screen", 12., 500., 192));
    }
    if view.selection().is_some() {
        bar = bar.child(action("Copy", copy));
    }
    bar.child(action("Done", close))
}
