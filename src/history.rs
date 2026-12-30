//! Local views of ShellGuard's authenticated, numbered history. Only
//! complete, immutable rows enter this cache. The live grid has its own
//! decoder and remains the sole source of the cursor and keyboard modes.

use crate::{Frame, Mailbox, Row, Shellport};
use shellguard_client::terminal::Scrollback;
use std::{
    collections::VecDeque,
    ops::Range,
    sync::{Arc, Mutex, Weak},
};
use tokio::sync::watch;

/// Keep only plain text in the mailbox. Shaping belongs to the window,
/// and the confirmed grid width can arrive after the new history bounds.
struct Line {
    text: Box<str>,
    wrapped: bool,
}

impl Line {
    fn render(&self, cols: u16) -> Arc<Row> {
        Arc::new(Row::history(&self.text, self.wrapped, cols))
    }
}

/// One worker and one window share the latest bounds. A position is an
/// absolute row number, so incoming output does not move the reading point.
#[derive(Default)]
pub(super) struct History {
    generation: u64,
    // The worker may revoke a view immediately, but only the pane can
    // issue the next epoch when it consumes the corresponding update.
    epoch: Option<Arc<()>>,
    range: Range<u64>,
    rows: VecDeque<Option<Arc<Line>>>,
    anchor: Option<u64>,
    oldest_requested: Option<u64>,
    find: Option<Weak<()>>,
    pub depth: watch::Sender<u16>,
    pub changed: bool,
}

impl History {
    pub(super) fn present(&mut self) {
        self.epoch.get_or_insert_with(Arc::default);
    }

    fn ticket(&self) -> Weak<()> {
        self.epoch.as_ref().map(Arc::downgrade).unwrap_or_default()
    }

    fn accepts(&self, ticket: &Weak<()>) -> bool {
        self.epoch.is_some() && ticket.ptr_eq(&self.ticket())
    }

    /// Retire the old identity even if the next binding advertises the
    /// same generation and row numbers before the window gets a turn.
    pub fn clear(&mut self) {
        self.retire_view();
        self.generation = 0;
        self.range = 0..0;
        self.rows.clear();
        self.oldest_requested = None;
    }

    /// A resize receipt and the new window can arrive in either order.
    /// Invalidate coordinates here. Only the peer replaces the bounds.
    pub fn retire_view(&mut self) {
        self.epoch = None;
        self.anchor = None;
        self.find = None;
        self.request(0);
    }

    fn request(&self, depth: u16) {
        self.depth
            .send_if_modified(|old| std::mem::replace(old, depth) != depth);
    }

    pub fn receive(&mut self, view: &Scrollback) -> bool {
        // A handover publishes the empty generation even if the old
        // binding never delivered its first history advertisement.
        if view.generation() == 0 || (self.generation != 0 && view.generation() != self.generation)
        {
            self.clear();
        }
        self.generation = view.generation();
        // Only overlapping positions in this generation can be reused.
        // ShellGuard has already bounded end - start by the viewer limit.
        let next = view.available();
        let expired = next
            .start
            .saturating_sub(self.range.start)
            .min(self.rows.len() as u64);
        self.rows.drain(..expired as usize);
        self.range = next;
        self.rows.resize(usize::from(self.len()), None);
        if let Some(top) = &mut self.anchor {
            *top = (*top).max(self.range.start);
            if *top == self.range.end {
                self.anchor = None;
            }
        }

        // A response can race a shallower request. Mirror those complete
        // rows too, since the upstream cache will never fetch them twice.
        // Until the first read we only track bounds and skip this scan.
        let start = self.oldest_requested.map_or(self.rows.len(), |id| {
            id.saturating_sub(self.range.start) as usize
        });
        for i in start..self.rows.len() {
            if self.rows[i].is_none()
                && let Some(line) = view.get(self.range.start + i as u64)
            {
                self.rows[i] = Some(Arc::new(Line {
                    text: line.text.as_str().into(),
                    wrapped: line.wrapped,
                }));
            }
        }
        !std::mem::replace(&mut self.changed, true)
    }

    fn len(&self) -> u16 {
        (self.range.end - self.range.start) as u16
    }

    fn wanted(&self) -> u16 {
        if self.find.is_some() {
            self.len()
        } else {
            self.anchor.map_or(0, |id| (self.range.end - id) as u16)
        }
    }

    fn seek(&mut self, depth: u16) {
        let depth = depth.min(self.len());
        self.anchor = (depth > 0).then(|| self.range.end - u64::from(depth));
        if let Some(id) = self.anchor {
            self.oldest_requested = Some(self.oldest_requested.map_or(id, |prev| prev.min(id)));
        }
    }

    fn slice(&self, range: Range<u64>) -> Option<Vec<Arc<Line>>> {
        let start = (range.start - self.range.start) as usize;
        let end = (range.end - self.range.start) as usize;
        self.rows.range(start..end).cloned().collect()
    }
}

/// Keep the last complete viewport while a page is in flight. A hole is
/// never a blank row. The renderer borrows exactly one grid at a time.
#[derive(Default)]
pub(super) struct Viewport {
    epoch: Weak<()>,
    top: Option<u64>,
    pub frame: Option<Frame>,
    pub offset: u16,
    pub target: u16,
    remainder: f32,
}

impl Viewport {
    pub fn retire_stale(&mut self, history: &History) {
        if !history.accepts(&self.epoch) || self.top.is_some_and(|top| top < history.range.start) {
            *self = Self::default();
            self.epoch = history.ticket();
        }
    }

    pub fn update(&mut self, history: &History, live: &Frame) -> bool {
        let old = (self.offset, self.target);
        self.retire_stale(history);
        let Some(top) = history.anchor else {
            self.frame = None;
            self.top = None;
            self.offset = 0;
            self.target = 0;
            history.request(history.wanted());
            return old != (0, 0);
        };

        // Rows [top,end) precede the live grid. When the viewport
        // straddles the boundary, append only the needed live prefix.
        let end = history.range.end;
        self.target = (end - top) as u16;
        let height = live.rows.len();
        // When the whole grid consists of immutable rows, newer output
        // only changes the distance in the tab. Keep the original grid.
        if self.top == Some(top) && usize::from(self.offset) >= height {
            self.offset = self.target;
            history.request(if history.find.is_some() {
                history.len()
            } else {
                0
            });
            return old != (self.offset, self.target);
        }
        let until = end.min(top.saturating_add(height as u64));
        let loaded = history.slice(top..until);
        history.request(if history.find.is_some() || loaded.is_none() {
            history.wanted()
        } else {
            0
        });
        if let Some(lines) = loaded {
            // Preserve identity only for previously displayed history.
            // A live row has no number, even if it looks identical.
            let mut rows = Vec::with_capacity(height);
            for (index, line) in lines.iter().enumerate() {
                let previous = self.top.and_then(|old| {
                    let y = (top + index as u64).checked_sub(old)?;
                    if y >= u64::from(self.offset) {
                        return None;
                    }
                    self.frame.as_ref()?.rows.get(y as usize)
                });
                rows.push(previous.cloned().unwrap_or_else(|| line.render(live.cols)));
            }
            rows.extend(live.rows.iter().take(height - rows.len()).cloned());
            self.top = Some(top);
            self.offset = self.target;
            self.frame = Some(Frame {
                cols: live.cols,
                rows,
                cursor: None,
            });
        }
        true
    }
}

impl Shellport {
    pub(super) fn refresh_viewport(&mut self) {
        if let Some(c) = &mut self.connection {
            let slot = self.latest.slot.lock().unwrap();
            c.viewport.update(&slot.history, &self.display.frame);
        }
    }

    /// Number of rows the current server makes available to this pane.
    pub fn scrollback_available(&self) -> u16 {
        self.latest.slot.lock().unwrap().history.len()
    }

    /// Distance of the displayed top row above the live grid.
    pub fn scrollback_offset(&self) -> u16 {
        self.connection.as_ref().map_or(0, |c| c.viewport.offset)
    }

    /// Desired distance, including rows still in flight.
    pub fn scrollback_target(&self) -> u16 {
        self.connection.as_ref().map_or(0, |c| c.viewport.target)
    }

    /// Move locally. Zero resumes live output without changing PTY state.
    pub fn scrollback_to(&mut self, depth: u16) -> bool {
        if !self.is_live() || self.paste_prompt_visible() {
            return false;
        }
        if depth > 0 && self.scrollback_available() != 0 {
            self.cancel_paste();
        }
        let Some(c) = &mut self.connection else {
            return false;
        };
        let mut slot = self.latest.slot.lock().unwrap();
        if slot.history.epoch.is_none() {
            return false;
        }
        slot.history.seek(depth);
        c.viewport.update(&slot.history, &self.display.frame)
    }

    /// Accumulate fractional trackpad motion independently per attachment.
    /// Positive deltas move the content down, exposing earlier rows.
    pub fn scroll_rows(&mut self, delta: f32) -> bool {
        if !delta.is_finite() || self.scrollback_available() == 0 || self.paste_prompt_visible() {
            return false;
        }
        let Some(c) = &mut self.connection else {
            return false;
        };
        let lines = c.viewport.remainder + delta;
        c.viewport.remainder = lines.fract();
        let target = c.viewport.target.saturating_add_signed(lines as i16);
        target != c.viewport.target && self.scrollback_to(target)
    }
}

/// One frozen selection or find operation. A weak reference to its
/// original mailbox lets the window check freshness at copy time without
/// retaining the attachment. The snapshot cannot submit PTY input.
pub struct Snapshot {
    source: Weak<Mutex<Mailbox>>,
    epoch: Weak<()>,
    range: Range<u64>,
    frame: Frame,
    search: Option<Arc<()>>,
    pending: bool,
}

impl Shellport {
    /// Freeze the visible grid for a drag, or request the retained prefix
    /// of the current live grid for Find. Neither operation moves the PTY.
    pub fn snapshot(&self, find: bool) -> Snapshot {
        let mut slot = self.latest.slot.lock().unwrap();
        let h = &mut slot.history;
        let mut range = h.range.clone();
        let mut search = None;
        let mut epoch = h.ticket();
        let frame = if h.epoch.is_none() {
            // An event can arrive between paint and pointer-down. Do not
            // grant a search over new rows using the old screen.
            Frame::default()
        } else if find && self.is_live() && !range.is_empty() {
            let id = Arc::new(());
            h.find = Some(Arc::downgrade(&id));
            h.oldest_requested = Some(h.range.start);
            h.request(h.len());
            search = Some(id);
            self.display.frame.clone()
        } else {
            // Bind a selection to the exact rows drawn, even if a clear
            // reached the mailbox between the last paint and pointer-down.
            range.start = range.end;
            if let Some(c) = &self.connection
                && let Some(top) = c.viewport.top
            {
                epoch = c.viewport.epoch.clone();
                range.start = top;
            }
            self.frame().clone()
        };
        Snapshot {
            source: Arc::downgrade(&self.latest.slot),
            epoch,
            range,
            frame,
            pending: search.is_some(),
            search,
        }
    }
}

impl Snapshot {
    /// Plain immutable rows, including the complete requested history once
    /// loaded. The final rows are the screen frozen when Find opened.
    pub fn frame(&self) -> &Frame {
        &self.frame
    }

    pub fn loading(&self) -> bool {
        self.pending
    }

    /// A review can outlive an eviction, clear, rekey, or shell. Check
    /// immediately before copying as well as on each worker notification.
    pub fn current(&self) -> bool {
        self.source.upgrade().is_some_and(|source| {
            let slot = source.lock().unwrap();
            let h = &slot.history;
            h.accepts(&self.epoch) && (self.range.is_empty() || self.range.start >= h.range.start)
        })
    }

    /// Reconcile the frozen prefix with the latest retention floor.
    /// Return true when the caller must recompute its search coordinates.
    pub fn refresh(&mut self) -> bool {
        if self.search.is_none() {
            return false;
        }
        let Some(source) = self.source.upgrade() else {
            return false;
        };
        let mut slot = source.lock().unwrap();
        let h = &mut slot.history;
        if !h.accepts(&self.epoch) {
            return false;
        }

        // Output can continue while pages arrive. Never append rows beyond
        // the original boundary or reintroduce the frozen grid as history.
        let first = h.range.start.min(self.range.end);
        let expired = first - self.range.start;
        self.range.start = first;
        if !self.pending {
            self.frame.rows.drain(..expired as usize);
            return expired > 0;
        }
        let lines = if !self.range.is_empty() {
            let Some(lines) = h.slice(self.range.clone()) else {
                h.request(h.len());
                return false;
            };
            lines
        } else {
            Vec::new()
        };
        self.pending = false;
        self.release(h);
        drop(slot);
        let mut rows: Vec<_> = lines
            .iter()
            .map(|line| line.render(self.frame.cols))
            .collect();
        rows.append(&mut self.frame.rows);
        self.frame.rows = rows;
        true
    }

    fn release(&self, history: &mut History) {
        if let Some(id) = &self.search
            && history
                .find
                .as_ref()
                .is_some_and(|w| w.ptr_eq(&Arc::downgrade(id)))
        {
            history.find = None;
            history.request(history.wanted());
        }
    }
}

impl Drop for Snapshot {
    fn drop(&mut self) {
        if self.pending
            && let Some(source) = self.source.upgrade()
        {
            self.release(&mut source.lock().unwrap().history);
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::{Input, Key, clipboard::tests::pane, session::Event};
    use shellguard_client::terminal::Terminal;
    use shellguard_protocol::{
        Msg, Scope,
        history::{Frame as Page, Window},
    };
    use std::time::Duration;

    const SCOPE: Scope = Scope {
        id: [1; 16],
        epoch: 0,
    };
    const BINDING: [u8; 32] = [2; 32];

    fn terminal() -> Terminal {
        Terminal::with_scrollback(SCOPE.id, BINDING, Duration::ZERO, 64)
    }

    fn receive<'a>(shell: &'a mut Terminal, window: Window, bytes: &[u8]) -> Event<'a> {
        let before = if bytes.is_empty() { 0 } else { window.end };
        let frame = Page {
            window,
            before,
            offset: 0,
            bytes,
        };
        shell
            .accept(
                Duration::ZERO,
                BINDING,
                Some(BINDING),
                Msg::HistoryFrame(SCOPE, frame),
            )
            .unwrap();
        assert!(shell.scrollback_changed());
        Event::History(shell.scrollback())
    }

    #[test]
    fn a_late_page_is_cached_without_reopening_the_view_or_typing() {
        let (mut app, mut keys) = pane();
        let latest = app.latest.clone();
        let mut emit = latest.session(app.size);
        let demand = latest.slot.lock().unwrap().history.depth.subscribe();
        let mut shell = terminal();
        let window = Window {
            generation: 1,
            first: 10,
            end: 12,
        };
        emit(receive(&mut shell, window, &[])).unwrap();
        app.poll();
        assert_eq!(*demand.borrow(), 0);
        let pending = app.begin_paste().unwrap();
        assert!(app.key(Key::PageUp, false, false, true));
        assert_eq!(*demand.borrow(), 2);
        assert_eq!(app.scrollback_offset(), 0);
        shell.request_scrollback(2);
        assert!(app.key(Key::Escape, false, false, false));
        assert_eq!(*demand.borrow(), 0);
        emit(receive(&mut shell, window, b"\0\x03two\0\x03one")).unwrap();
        app.poll();
        assert_eq!(app.scrollback_offset(), 0);
        assert!(!app.finish_paste(pending, "stale"));
        assert!(!app.scroll_rows(0.5));
        assert!(app.scroll_rows(0.5));
        assert_eq!(app.scrollback_offset(), 1);
        let two = app.frame().rows[0].clone();
        assert!(two.text.starts_with("two"));
        assert!(app.key(Key::Home, false, false, true));
        assert!(Arc::ptr_eq(&two, &app.frame().rows[1]));
        assert!(keys.try_recv().is_err());
        assert!(app.key(Key::Text("x".into()), false, false, false));
        assert_eq!(app.scrollback_offset(), 0);
        assert!(matches!(keys.try_recv(), Ok(Input::Keys(b)) if b.as_slice() == b"x"));
    }

    #[test]
    fn frozen_search_joins_soft_wraps_and_retires_on_rekey() {
        let (mut app, _keys) = pane();
        let latest = app.latest.clone();
        let mut emit = latest.session(app.size);
        let mut shell = terminal();
        let window = Window {
            generation: 1,
            first: 0,
            end: 2,
        };
        emit(receive(&mut shell, window, &[])).unwrap();
        app.poll();
        let mut search = app.snapshot(true);
        assert!(search.loading());
        assert!(!search.refresh());
        shell.request_scrollback(2);
        emit(receive(&mut shell, window, b"\x80\x03pre\0\x03old")).unwrap();
        app.poll();
        assert!(search.refresh());
        assert!(!search.loading());
        let doc = search.frame();
        let hit = doc.find("preprompt")[0];
        assert_eq!(doc.selected_text(hit), "preprompt");
        assert_eq!(hit.visible(2, 10, 80).unwrap().start(), (0, 0));
        assert_eq!(hit.visible(2, 10, 80).unwrap().end(), (5, 0));
        assert!(doc.find("oldpre").is_empty());

        app.scrollback_to(2);
        let selection = app.snapshot(false);
        let advance = Window {
            first: 1,
            end: 3,
            ..window
        };
        emit(receive(&mut shell, advance, &[])).unwrap();
        assert!(!selection.current());
        assert!(search.refresh());
        assert_eq!(search.frame().find("preprompt")[0].start(), (0, 0));
        assert!(search.frame().find("old").is_empty());
        // A handover and a new baseline can coalesce before the UI wakes.
        emit(Event::History(&Scrollback::default())).unwrap();
        let mut replacement = terminal();
        emit(receive(&mut replacement, window, &[])).unwrap();
        assert!(!search.current());
        app.poll();
        assert_eq!(app.scrollback_target(), 0);
        assert!(app.frame().rows[0].text.starts_with("prompt"));
        let frozen = app.snapshot(false);
        app.reset();
        // The worker still holds the previous mailbox during teardown.
        assert!(!frozen.current());
    }

    #[test]
    fn a_worker_cannot_keep_a_dropped_panes_review_current() {
        let (app, _keys) = pane();
        let latest = app.latest.clone();
        let selection = app.snapshot(false);
        assert!(selection.current());
        drop(app);
        assert!(!selection.current());
        drop(latest);
    }

    #[test]
    fn a_queued_close_cannot_certify_the_previous_screen() {
        let (app, _keys) = pane();
        let latest = app.latest.clone();
        let mut emit = latest.session(app.size);
        emit(Event::Closed).unwrap();
        assert!(!app.snapshot(false).current());
        assert!(!app.snapshot(true).current());
    }

    #[test]
    fn find_cannot_join_a_stale_screen_to_the_next_bindings_history() {
        let (mut app, _keys) = pane();
        let latest = app.latest.clone();
        let mut emit = latest.session(app.size);
        let demand = latest.slot.lock().unwrap().history.depth.subscribe();
        let window = Window {
            generation: 1,
            first: 0,
            end: 1,
        };
        emit(receive(&mut terminal(), window, &[])).unwrap();
        app.poll();
        emit(Event::History(&Scrollback::default())).unwrap();
        emit(receive(&mut terminal(), window, &[])).unwrap();
        emit(Event::Screen("\x1b[H\x1b[2Jreplacement".into())).unwrap();
        // A hidden pane may have consumed activity but not the new grid.
        app.poll_activity();
        let late = app.snapshot(true);
        assert!(!late.current());
        assert_eq!(*demand.borrow(), 0);
        app.poll();
        assert!(!late.current());
        let fresh = app.snapshot(true);
        assert!(fresh.current() && fresh.loading());
        assert!(fresh.frame().rows[0].text.starts_with("replacement"));
        assert_eq!(*demand.borrow(), 1);
    }

    #[test]
    fn a_handover_before_the_first_bounds_still_retires_selection() {
        let (app, _keys) = pane();
        let frozen = app.snapshot(false);
        let latest = app.latest.clone();
        let mut emit = latest.session(app.size);
        emit(Event::History(&Scrollback::default())).unwrap();
        assert!(!frozen.current());
    }

    #[test]
    fn burst_does_not_turn_a_live_suffix_into_numbered_history() {
        let (mut app, _keys) = pane();
        let latest = app.latest.clone();
        let mut emit = latest.session(app.size);
        let demand = latest.slot.lock().unwrap().history.depth.subscribe();
        let mut shell = terminal();
        let window = Window {
            generation: 1,
            first: 0,
            end: 1,
        };
        emit(receive(&mut shell, window, &[])).unwrap();
        app.poll();
        app.scrollback_to(1);
        shell.request_scrollback(1);
        emit(receive(&mut shell, window, b"\0\x03one")).unwrap();
        app.poll();
        assert!(app.frame().rows[1].text.starts_with("prompt"));
        let first = app.frame().rows[0].clone();

        let window = Window { end: 12, ..window };
        shell.request_scrollback(0);
        emit(receive(&mut shell, window, &[])).unwrap();
        app.poll();
        assert_eq!(*demand.borrow(), 12);
        assert_eq!(app.scrollback_offset(), 1);
        shell.request_scrollback(12);
        emit(receive(&mut shell, window, &b"\0\x03new".repeat(11))).unwrap();
        app.poll();
        assert_eq!(*demand.borrow(), 0);
        assert!(Arc::ptr_eq(&first, &app.frame().rows[0]));
        assert!(app.frame().rows[1].text.starts_with("new"));

        // The peer's new bounds can precede the ordered resize receipt.
        let next = Window {
            generation: 2,
            first: 0,
            end: 5,
        };
        emit(receive(&mut shell, next, &[])).unwrap();
        emit(Event::Screen("resized".into())).unwrap();
        emit(Event::Resized((100, 15))).unwrap();
        app.poll();
        assert_eq!(app.scrollback_target(), 0);
        assert_eq!(app.scrollback_available(), 5);
        assert_eq!(app.frame().cols, 100);
    }

    #[test]
    fn plain_rows_preserve_clusters_and_truncate_only_at_cell_boundaries() {
        let text = "A界e\u{301}🙂B❤\u{fe0f}";
        let row = Row::history(text, true, 9);
        assert!(row.wrapped);
        assert_eq!(
            row.glyphs
                .iter()
                .map(|g| (g.col, g.width))
                .collect::<Vec<_>>(),
            [(1, 2), (3, 1), (4, 2), (7, 2)]
        );
        let frame = Frame {
            cols: 9,
            rows: vec![Arc::new(row)],
            cursor: None,
        };
        assert_eq!(
            frame.selected_text(frame.find("界e\u{301}🙂")[0]),
            "界e\u{301}🙂"
        );
        let clipped = Row::history(text, false, 2);
        assert_eq!(clipped.text, "A ");
        assert!(clipped.glyphs.is_empty());
    }
}
