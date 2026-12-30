//! A projection of the current tabs. No logs, terminal data, or controls
//! over a remote service belong in the inbox.

use super::{Board, Open, Tab, View, Window};
use shellguard_client::{activity::Activity, protocol::jobs::JobRef};
use shellport::ActivityRevision;
use std::rc::Rc;

/// The output panel is pinned to one job for the life of this window.
/// An ordinary inspection can switch jobs. A PTY can clear and report
/// the very same hint before the window has drawn another frame.
#[derive(PartialEq, Eq)]
enum Cause {
    Hint(ActivityRevision),
    Job(JobRef, Activity),
    Output(&'static str),
    #[cfg(feature = "network")]
    Network(&'static str),
}

pub(super) struct Notice {
    tab: Tab,
    cause: Cause,
    dismissed: bool,
}

impl Board {
    /// At most one entry per tab, including dismissed but unresolved
    /// entries. Removing a cause also forgets its local dismissal.
    fn update(&mut self, tab: Tab, cause: Option<Cause>) -> bool {
        let index = self.notices.iter().position(|n| n.tab == tab);
        if index.map(|i| &self.notices[i].cause) == cause.as_ref() {
            return false;
        }
        if let Some(i) = index {
            self.notices.swap_remove(i);
        }
        if let Some(cause) = cause {
            self.fresh = true;
            self.notices.push(Notice {
                tab,
                cause,
                dismissed: false,
            });
        }
        // A queued press cannot acknowledge a fresh question in the
        // same row. Preserve keyboard navigation in unrelated rows.
        self.visit = Rc::default();
        if self.selection == Some(Open::Pane(tab)) {
            self.selection = None;
        }
        true
    }

    pub(super) fn dismiss(&mut self, tab: Tab) {
        if let Some(notice) = self.notices.iter_mut().find(|n| n.tab == tab) {
            notice.dismissed = true;
            self.retire_selection();
        }
    }

    fn pending(&self) -> impl Iterator<Item = Tab> + '_ {
        self.notices.iter().filter(|n| !n.dismissed).map(|n| n.tab)
    }
}

/// Sample workflows have their own filter results. They never light up
/// a real tab or contribute to a window's live attention count.
pub(crate) fn count(window: &Window) -> usize {
    window.activity.pending().count()
}

pub(crate) fn flagged(window: &Window, tab: Tab) -> bool {
    window.activity.pending().any(|candidate| candidate == tab)
}

/// Refresh on the window thread after polling every source. This reads
/// only locally available state. No tab switch or request is issued.
pub(crate) fn refresh(window: &mut Window) -> bool {
    let board = &mut window.activity;
    if !board.demo.is_empty() {
        return false;
    }
    let mut changed = false;
    for (index, slot) in window.ports.iter().enumerate() {
        let cause = slot
            .as_ref()
            .and_then(|port| port.activity_snapshot())
            .and_then(|(hint, revision)| hint.needs_attention().then_some(Cause::Hint(revision)));
        changed |= board.update(Tab::Terminal(index), cause);
    }
    let job = match &window.jobs.view {
        View::Result(snapshot, _) if snapshot.activity().needs_attention() => {
            Some(Cause::Job(snapshot.job, snapshot.activity()))
        }
        _ => None,
    };
    changed |= board.update(Tab::Jobs, job);
    let output = window
        .output
        .as_ref()
        .filter(|panel| panel.attention())
        .map(|panel| Cause::Output(panel.description()));
    changed |= board.update(Tab::Output, output);
    #[cfg(feature = "network")]
    {
        let network = window
            .network
            .as_ref()
            .filter(|panel| panel.attention())
            .map(|panel| Cause::Network(panel.description()));
        changed |= board.update(Tab::Network, network);
    }
    if std::mem::take(&mut board.fresh) {
        window.alerts.incident(window.active);
    }
    changed
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn dismiss_is_local_to_one_tab_and_one_report() {
        let mut board = Board::new(false);
        let tab = Tab::Terminal(1);
        let marker = ActivityRevision::default();
        let hint = || Some(Cause::Hint(marker.clone()));
        assert!(board.update(tab, hint()));
        assert!(board.update(Tab::Output, Some(Cause::Output("Gap"))));
        assert!(std::mem::take(&mut board.fresh));
        board.dismiss(tab);
        assert!(!board.update(tab, hint()));
        assert!(!board.fresh);
        assert_eq!(board.pending().collect::<Vec<_>>(), [Tab::Output]);
        assert!(board.update(tab, Some(Cause::Hint(ActivityRevision::default()))));
        assert!(std::mem::take(&mut board.fresh));
        assert_eq!(board.pending().count(), 2);
        assert!(board.update(tab, None));
        assert!(board.update(Tab::Output, None));
        assert!(board.notices.is_empty());
        assert!(!board.fresh);
    }

    #[test]
    fn replacement_invalidates_both_pointer_and_keyboard_actions() {
        let mut board = Board::new(false);
        let issue = |id| Some(Cause::Job(JobRef([id; 16]), Activity::InputBlocked));
        board.update(Tab::Jobs, issue(1));
        let previous = board.visit.clone();
        board.selection = Some(Open::Pane(Tab::Jobs));
        assert!(!board.update(Tab::Jobs, issue(1)));
        assert!(Rc::ptr_eq(&previous, &board.visit));
        assert!(board.update(Tab::Jobs, issue(2)));
        assert!(!Rc::ptr_eq(&previous, &board.visit));
        assert!(board.selection.is_none());
        board.dismiss(Tab::Jobs);
        assert_eq!(board.pending().count(), 0);
        board.update(Tab::Jobs, None);
        board.update(Tab::Jobs, issue(2));
        assert_eq!(board.pending().count(), 1);
    }
}
