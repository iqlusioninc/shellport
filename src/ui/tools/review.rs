//! Select on one frozen viewport or find across its retained history.
//! Keep document coordinates for copy and project only the visible
//! part of a match onto the retained grid.

use super::{Tab, Tools, Window, advance, close, edit, modified, transition};
use crate::ui::{BAR, gray, label};
use rune::{Cursor, Cx, Drag, El, Key, KeyEvent, Phase, Tx, el, row};
use shellport::Review as Visit;
use shellport::{Frame, Selection, Snapshot};

pub(crate) struct Review {
    visit: Visit,
    pub(super) index: usize,
    pub(super) frame: Frame,
    pub(super) snapshot: Option<Snapshot>,
    top: u16,
    query: Option<String>,
    hits: Vec<Selection>,
    pos: usize,
}

impl Review {
    fn selection(&self) -> Option<Selection> {
        self.hits.get(self.pos).copied()
    }

    pub(super) fn highlight(&self) -> Option<Selection> {
        self.selection()?
            .visible(self.top, self.frame.rows.len() as u16, self.frame.cols)
    }

    fn reveal(&mut self) {
        let Some(snapshot) = &self.snapshot else {
            return;
        };
        let document = snapshot.frame();
        let height = self.frame.rows.len();
        let last = document.rows.len().saturating_sub(height);
        let top = self.selection().map_or(last, |hit| {
            usize::from(hit.start().1)
                .saturating_sub(height / 3)
                .min(last)
        });
        self.top = top as u16;
        self.frame
            .rows
            .clone_from_slice(&document.rows[top..top + height]);
    }

    fn search(&mut self, anchor: Option<(Selection, usize)>) {
        let (Some(query), Some(snapshot)) = (&self.query, &self.snapshot) else {
            return;
        };
        (self.hits, self.pos) = matches_in(snapshot.frame(), query, anchor);
        self.visit.renew();
        self.reveal();
    }
}

// Start at the newest match. When older rows arrive, keep the match
// selected on the frozen screen, even if the user has already navigated.
// A soft wrap across the join can change the set of matches.
fn matches_in(
    frame: &Frame,
    query: &str,
    anchor: Option<(Selection, usize)>,
) -> (Vec<Selection>, usize) {
    let hits = frame.find(query);
    let pos = anchor
        .and_then(|(selected, added)| {
            let (x, y) = selected.start();
            let row = y.checked_add(u16::try_from(added).ok()?)?;
            hits.binary_search_by_key(&(row, x), |hit| {
                let (x, y) = hit.start();
                (y, x)
            })
            .ok()
        })
        .unwrap_or_else(|| hits.len().saturating_sub(1));
    (hits, pos)
}

impl Tools {
    pub(crate) fn refresh_review(&mut self) -> bool {
        let Self::Review(view) = self else {
            return false;
        };
        let Some(snapshot) = &mut view.snapshot else {
            return false;
        };
        let before = snapshot.frame().rows.len();
        let changed = snapshot.refresh();
        if !snapshot.current() {
            // Stay modal until dismissed. A clear or rekey must never
            // redirect the rest of a search query into the shell.
            view.snapshot = None;
            view.frame = Frame::default();
            view.hits.clear();
            view.query = None;
            view.visit.renew();
            return true;
        }
        let after = snapshot.frame().rows.len();
        if after < before {
            // Evict matches with their rows. Translate the others once
            // instead of rescanning thousands of lines on every append.
            let removed = (before - after) as u16;
            let cols = view.frame.cols;
            let first = view.hits.partition_point(|hit| hit.start().1 < removed);
            view.hits.drain(..first);
            for hit in &mut view.hits {
                if let Some(next) = hit.visible(removed, after as u16, cols) {
                    *hit = next;
                }
            }
            view.pos = view.pos.saturating_sub(first);
            view.visit.renew();
            view.reveal();
        } else if changed {
            view.search(view.selection().map(|hit| (hit, after - before)));
        }
        changed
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
    let snapshot = port.snapshot(query.is_some());
    let frame = snapshot.frame().clone();
    transition(
        state,
        Tools::Review(Box::new(Review {
            visit: Visit::default(),
            index,
            frame,
            snapshot: Some(snapshot),
            top: 0,
            query,
            hits: Vec::new(),
            pos: 0,
        })),
        tx,
    );
    state.tools.refresh_review();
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
    if review.index != index || review.query.is_some() || review.snapshot.is_none() {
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
        && let Some(snapshot) = &review.snapshot
        && snapshot.current()
    {
        tx.copy(snapshot.frame().selected_text(hit));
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
        view.reveal();
    } else if edit(query, event) {
        view.search(None);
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
    if cx.window_size().0 > 490. || view.snapshot.is_none() {
        let status = match &view.snapshot {
            None => "History changed",
            Some(snapshot) if snapshot.loading() => "Loading history",
            Some(snapshot) if snapshot.frame().rows.len() > view.frame.rows.len() => {
                "Screen + history"
            }
            _ => "Frozen screen",
        };
        bar = bar.child(label(status, 12., 500., 192));
    }
    if view.selection().is_some() {
        bar = bar.child(action("Copy", copy));
    }
    bar.child(action("Done", close))
}

#[test]
fn find_starts_at_the_newest_match_and_tracks_navigation_as_history_loads() {
    use shellport::Row;

    let row = |text: &str| {
        Row {
            text: text.into(),
            ..Row::default()
        }
        .into()
    };
    let mut frame = Frame {
        cols: 7,
        rows: vec![row("one one"), row("one two")],
        cursor: None,
    };
    let (hits, mut pos) = matches_in(&frame, "one", None);
    assert_eq!(hits[pos].start(), (0, 1));
    advance(&mut pos, hits.len(), true);
    let selected = hits[pos];
    assert_eq!(selected.start(), (4, 0));

    frame.rows.insert(0, row("one old"));
    frame.rows.insert(0, row("old old"));
    let (hits, pos) = matches_in(&frame, "one", Some((selected, 2)));
    assert_eq!(hits[pos].start(), (4, 2));
    let (hits, pos) = matches_in(&frame, "old", None);
    assert_eq!(hits[pos].start(), (4, 1));
    assert_eq!(matches_in(&frame, "", None), (Vec::new(), 0));
}
