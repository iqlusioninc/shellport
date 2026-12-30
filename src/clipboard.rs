//! Clipboard reads finish asynchronously. Reserve their place in the
//! originating attachment's input stream before asking the OS for text.

use crate::{Connection, Display, INPUT_LIMIT, Input, Key, Shellport, authority, input::Paste};
use std::sync::Arc;

/// A single-use handle to a pending clipboard read. It owns neither the
/// connection nor any text, and cannot match a later connection's reads.
#[must_use]
pub struct PasteRequest(Arc<()>, std::sync::Weak<()>);

impl PasteRequest {
    fn matches(&self, focused: bool, focus: &crate::handles::Focus, read: &Arc<()>) -> bool {
        authority::accept_ticket(focused, focus.accepts(&self.1), Arc::ptr_eq(read, &self.0))
    }
}

pub(super) enum Deferred {
    Reading(Arc<()>),
    Paste(Paste),
    Rejected,
    Ready(Input),
}

// Pick the longest complete ASCII message that fits without scrolling.
// Use the same decision for rendering and for accepting Ctrl-Y.
fn confirmation(size: (u16, u16), paste: &Paste) -> Option<String> {
    let (bytes, returns) = paste.counts();
    let detail = format!("Bytes {bytes}   Returns {returns}");
    let keys = "Ctrl-Y pastes. Esc cancels.";
    [
        format!("{keys}\r\n{detail}\r\nLine breaks can run commands.\r\nAny queued typing was discarded."),
        format!("{keys}\r\n{detail}\r\nLine breaks can run commands."),
        format!("{keys}\r\n{detail}   Can run commands."),
        format!("{keys} {detail}   Can run commands."),
    ]
    .into_iter()
    .find(|message| fits(message, size))
}

fn fits(message: &str, (cols, rows): (u16, u16)) -> bool {
    message.lines().count() <= usize::from(rows)
        && message.lines().all(|line| line.len() <= usize::from(cols))
}

impl Connection {
    // Discard typeahead after a cancelled, rejected or multiline paste.
    // In particular, Enter must not submit a partial command. Retain
    // non-key events in their original order.
    fn discard_typeahead(&mut self) {
        self.deferred
            .retain(|item| matches!(item, Deferred::Ready(Input::Resize(..) | Input::Detach)));
    }

    pub(super) fn show_prompt(&mut self, size: (u16, u16)) {
        let rejected = "Paste rejected. Press Esc to return.\r\n\
                        Use 1 to 65536 bytes of UTF-8 text without unsafe controls.\r\n\
                        Any queued typing was discarded.";
        // Even a one-line fallback may be wider than a minimized window.
        let fallback = |s: &'static str| &s[..s.len().min(usize::from(size.0))];
        let message = match self.deferred.front() {
            Some(Deferred::Paste(paste)) => confirmation(size, paste)
                .unwrap_or_else(|| fallback("Esc cancels. Enlarge window.").to_owned()),
            _ if fits(rejected, size) => rejected.to_owned(),
            _ => fallback("Paste rejected. Esc to return.").to_owned(),
        };
        let mut display = Display::default();
        let text = format!("\x1b[?25l{message}");
        display.update(size, text.as_bytes());
        self.prompt = Some(display.frame);
    }
}

impl Shellport {
    /// Reserve the paste's place before starting the read. Complete it
    /// with finish_paste or cancel outstanding reads with cancel_paste.
    pub fn begin_paste(&mut self) -> Option<PasteRequest> {
        if !self.permits_input() {
            return None;
        }
        self.scrollback_to(0);
        let connection = self.connection.as_mut()?;
        if connection.deferred.len() == INPUT_LIMIT {
            self.overload();
            return None;
        }
        let focus = connection.focus.ticket()?;
        let id = Arc::new(());
        connection.deferred.push_back(Deferred::Reading(id.clone()));
        Some(PasteRequest(id, focus))
    }

    /// A late completion cannot become input to another shell. Do not
    /// retain text for a stale ticket, even if a new read is pending.
    pub fn finish_paste(&mut self, request: PasteRequest, text: &str) -> bool {
        let Some(connection) = &mut self.connection else {
            return false;
        };
        let Some(slot) = connection
            .deferred
            .iter_mut()
            .find(|item| matches!(item, Deferred::Reading(id) if request.matches(self.focused, &connection.focus, id)))
        else {
            return false;
        };
        *slot = Paste::new(text).map_or(Deferred::Rejected, Deferred::Paste);
        self.flush_pastes()
    }

    /// Synchronous paste for a host that already has the text.
    pub fn paste(&mut self, text: &str) -> bool {
        if !self.is_live() {
            return false;
        }
        match self.begin_paste() {
            Some(request) => self.finish_paste(request, text),
            None => !self.is_live(),
        }
    }

    /// Escape or window deactivation retires even a stalled OS read.
    pub fn cancel_paste(&mut self) -> bool {
        let Some(connection) = &mut self.connection else {
            return false;
        };
        if connection.deferred.is_empty() {
            return false;
        }
        connection.prompt = None;
        connection.discard_typeahead();
        self.flush_pastes();
        true
    }

    /// Return None if the key should follow the ordinary input path.
    pub(super) fn paste_key(&mut self, key: &Key, ctrl_y: bool) -> Option<bool> {
        let connection = self.connection.as_mut()?;
        if *key == Key::Escape && !connection.deferred.is_empty() {
            return Some(self.cancel_paste());
        }
        connection.prompt.as_ref()?;
        if let Some(Deferred::Paste(text)) = connection.deferred.front()
            && authority::release_paste(
                self.focused,
                true,
                text.multiline(),
                ctrl_y,
                ctrl_y && !self.obscured && confirmation(self.size, text).is_some(),
            )
        {
            let bytes = text.encode(self.display.modes.paste);
            connection.deferred[0] = Deferred::Ready(Input::Keys(bytes));
            connection.prompt = None;
            self.flush_pastes();
            return Some(true);
        }
        Some(false)
    }

    fn flush_pastes(&mut self) -> bool {
        let Some(connection) = &mut self.connection else {
            return false;
        };
        let bracketed = self.display.modes.paste;
        while let Some(item) = connection.deferred.pop_front() {
            let input = match item {
                Deferred::Ready(input) => input,
                Deferred::Reading(_) => {
                    connection.deferred.push_front(item);
                    break;
                }
                Deferred::Paste(text)
                    if authority::release_paste(
                        self.focused,
                        connection.prompt.is_some(),
                        text.multiline(),
                        false,
                        false,
                    ) =>
                {
                    Input::Keys(text.encode(bracketed))
                }
                Deferred::Paste(_) | Deferred::Rejected => {
                    connection.discard_typeahead();
                    connection.deferred.push_front(item);
                    connection.show_prompt(self.size);
                    return true;
                }
            };
            if connection.send.try_send(input).is_err() {
                return self.overload();
            }
        }
        false
    }
}

#[cfg(test)]
pub(crate) mod tests {
    use super::*;
    use crate::{Args, Latest, Page};
    use clap::Parser;
    use tokio::sync::mpsc::{Receiver, channel};

    pub(crate) fn pane() -> (Shellport, Receiver<Input>) {
        let (send, rx) = channel(INPUT_LIMIT);
        let connection = Connection {
            viewport: Default::default(),
            tab_host: Some("example".into()),
            tab_destination: Some("example".into()),
            focus: Default::default(),
            send,
            cancel: Default::default(),
            deferred: Default::default(),
            prompt: None,
        };
        let mut app = Shellport {
            args: Args::parse_from(["shellport"]),
            focused: true,
            latest: Latest::new(Arc::new(|| {})),
            connection: Some(connection),
            display: Display::default(),
            size: (80, 10),
            obscured: false,
            page: Page::Live,
        };
        app.set_focused(true);
        app.display.update(app.size, b"prompt");
        (app, rx)
    }

    fn keys(rx: &mut Receiver<Input>, expected: &[u8]) {
        assert!(matches!(rx.try_recv(), Ok(Input::Keys(b)) if b.as_slice() == expected));
    }

    #[test]
    fn scoped_handles_preserve_focus_and_queue_order() {
        let (mut app, mut rx) = pane();
        app.set_focused(false);
        assert!(app.input_writer().is_none());
        assert!(app.detach_handle().is_none());
        app.resize_handle().resize(90, 20);
        assert!(matches!(rx.try_recv(), Ok(Input::Resize(90, 20))));

        app.set_focused(true);
        app.input_writer()
            .unwrap()
            .key(Key::Enter, false, false, false);
        keys(&mut rx, b"\r");
        assert!(app.detach_handle().unwrap().detach());
        assert!(app.input_writer().is_none());
        assert!(app.detach_handle().is_none());
        assert!(matches!(rx.try_recv(), Ok(Input::Detach)));
        assert!(rx.try_recv().is_err());
    }

    #[test]
    fn focus_tickets_survive_repaints_but_never_revive() {
        let (mut app, mut rx) = pane();
        let first = app.begin_paste().unwrap();
        app.latest
            .publish(crate::Update::Screen(app.size, Arc::new("again".into())));
        app.poll();
        app.set_focused(true);
        app.finish_paste(first, "ok");
        keys(&mut rx, b"ok");

        let old = app.begin_paste().unwrap();
        app.set_focused(false);
        app.set_focused(true);
        let new = app.begin_paste().unwrap();
        // Force an otherwise matching queue identity to isolate the focus check.
        let wrong = PasteRequest(new.0.clone(), old.1);
        assert!(!app.finish_paste(wrong, "stale"));
        assert!(rx.try_recv().is_err());
        app.finish_paste(new, "fresh");
        keys(&mut rx, b"fresh");
    }

    #[test]
    fn blur_retires_the_ticket_and_typeahead_even_after_refocus() {
        let (mut app, mut rx) = pane();
        let late = app.begin_paste().unwrap();
        app.key(Key::Enter, false, false, false);
        assert!(app.set_focused(false));
        assert!(app.begin_paste().is_none());
        app.key(Key::Enter, false, false, false);
        app.set_focused(true);
        let new = app.begin_paste().unwrap();
        assert!(!app.finish_paste(late, "wrong tab"));
        assert!(rx.try_recv().is_err());
        app.finish_paste(new, "ok");
        keys(&mut rx, b"ok");
        assert!(rx.try_recv().is_err());
    }

    #[test]
    fn slow_clipboard_keeps_keys_resizes_and_detach_in_order() {
        let (mut app, mut rx) = pane();
        let first = app.begin_paste().unwrap();
        app.key(Key::Enter, false, false, false);
        app.resize(90, 20);
        let second = app.begin_paste().unwrap();
        app.key(Key::Text("]".into()), true, false, false);
        assert!(!app.is_live());
        assert!(!app.finish_paste(second, "two"));
        assert!(rx.try_recv().is_err());
        app.finish_paste(first, "one");
        keys(&mut rx, b"one");
        keys(&mut rx, b"\r");
        assert!(matches!(rx.try_recv(), Ok(Input::Resize(90, 20))));
        keys(&mut rx, b"two");
        assert!(matches!(rx.try_recv(), Ok(Input::Detach)));
        assert!(rx.try_recv().is_err());
    }

    #[test]
    fn cancellation_and_replacement_retire_outstanding_reads() {
        let (mut old, _) = pane();
        let stale = old.begin_paste().unwrap();
        drop(old);
        let (mut app, mut rx) = pane();
        let pending = app.begin_paste().unwrap();
        app.key(Key::Enter, false, false, false);
        app.resize(96, 24);
        assert!(!app.finish_paste(stale, "wrong attachment"));
        assert!(rx.try_recv().is_err());
        assert!(app.key(Key::Escape, false, false, false));
        assert!(matches!(rx.try_recv(), Ok(Input::Resize(96, 24))));
        assert!(!app.finish_paste(pending, "too late"));
        let blurred = app.begin_paste().unwrap();
        assert!(app.cancel_paste());
        assert!(!app.finish_paste(blurred, "unfocused"));
        app.paste("ok");
        keys(&mut rx, b"ok");
        assert!(rx.try_recv().is_err());
    }

    #[test]
    fn line_breaks_require_explicit_consent_in_both_modes() {
        let (mut app, mut rx) = pane();
        let pending = app.begin_paste().unwrap();
        app.key(Key::Enter, false, false, false);
        assert!(app.finish_paste(pending, "one\r\ntwo"));
        assert_eq!(app.window_title(), "Shellport - Local paste prompt");
        assert!(app.frame().rows[0].text.contains("Ctrl-Y"));
        assert!(!app.key(Key::Enter, false, false, false));
        assert!(!app.key(Key::Text("y".into()), false, false, false));
        assert!(rx.try_recv().is_err());
        assert!(app.key(Key::Text("y".into()), true, false, false));
        keys(&mut rx, b"one\rtwo");
        assert!(rx.try_recv().is_err());
        assert!(app.frame().rows[0].text.starts_with("prompt"));
        app.display.modes.paste = true;
        assert!(app.paste("one\ntwo"));
        assert!(rx.try_recv().is_err());
        assert!(app.key(Key::Text("y".into()), true, false, false));
        keys(&mut rx, b"\x1b[200~one\rtwo\x1b[201~");
    }

    #[test]
    fn paste_summary_counts_encoded_returns_without_disclosing_clipboard_text() {
        let (mut app, mut rx) = pane();
        let value = "private\r\nβ\n\r";
        assert!(app.paste(value));
        let rows = &app.frame().rows;
        assert!(
            rows[1]
                .text
                .contains(&format!("Bytes {}   Returns 3", value.len()))
        );
        assert!(rows.iter().all(|r| !r.text.contains("private")));
        assert!(app.key(Key::Text("y".into()), true, false, false));
        keys(&mut rx, "private\rβ\r\r".as_bytes());
    }

    #[test]
    fn dragging_a_window_while_pasting_keeps_only_the_final_size() {
        let (mut app, mut rx) = pane();
        assert!(app.paste("one\ntwo"));
        for i in 0..2 * INPUT_LIMIT {
            app.resize(80 + (i % 2) as u16, 12);
        }
        assert!(app.is_live());
        assert!(app.key(Key::Escape, false, false, false));
        assert!(matches!(rx.try_recv(), Ok(Input::Resize(81, 12))));
        assert!(rx.try_recv().is_err());
    }

    #[test]
    fn short_window_keeps_the_paste_decision_visible() {
        let (mut app, mut rx) = pane();
        app.resize(80, 2);
        assert!(matches!(rx.try_recv(), Ok(Input::Resize(80, 2))));
        assert!(app.paste("one\ntwo"));
        assert!(app.frame().rows[0].text.contains("Ctrl-Y"));
        assert!(app.frame().rows[0].text.contains("Esc"));

        app.resize(0, 2);
        assert!(!app.key(Key::Text("y".into()), true, false, false));
        assert!(app.paste_prompt_visible());
        assert!(rx.try_recv().is_err());
        app.resize(1, 1);
        assert!(!app.key(Key::Text("y".into()), true, false, false));
        assert!(app.paste_prompt_visible());
        assert!(rx.try_recv().is_err());
        app.resize(80, 1);
        assert!(app.frame().rows[0].text.contains("Ctrl-Y"));
        assert!(app.key(Key::Text("y".into()), true, false, false));
        keys(&mut rx, b"one\rtwo");
        assert!(matches!(rx.try_recv(), Ok(Input::Resize(80, 1))));
        assert!(rx.try_recv().is_err());
    }

    #[test]
    fn rejection_cannot_be_overridden_and_prompt_survives_resize() {
        let (mut app, mut rx) = pane();
        app.resize(1, 1);
        assert!(app.paste("prefix\x1b[201~suffix"));
        assert!(app.resize(80, 10));
        assert!(app.frame().rows[0].text.starts_with("Paste rejected."));
        assert!(!app.key(Key::Text("Y".into()), true, false, false));
        assert!(app.key(Key::Escape, false, false, false));
        assert!(matches!(rx.try_recv(), Ok(Input::Resize(1, 1))));
        assert!(matches!(rx.try_recv(), Ok(Input::Resize(80, 10))));
        assert!(rx.try_recv().is_err());
    }

    #[test]
    fn overload_is_visible_even_when_triggered_by_layout() {
        let (mut app, mut rx) = pane();
        let pending = app.begin_paste().unwrap();
        for _ in 1..INPUT_LIMIT {
            app.key(Key::Enter, false, false, false);
        }
        assert!(!app.resize(0, 0));
        assert!(app.is_live());
        assert!(app.resize(91, 20));
        assert!(!app.is_live());
        assert!(!app.finish_paste(pending, "stale"));
        assert!(app.frame().rows[2].text.starts_with("Input stopped."));
        assert!(rx.try_recv().is_err());
    }
}

// Exercise the same strong and weak pointer comparisons used by finish_paste.
// Vary the two identities independently, including an old interval paired
// with the right queue slot. A repaint is another update(true).
#[cfg(kani)]
#[kani::proof]
#[kani::unwind(6)]
fn ticket_uses_both_identities() {
    use crate::handles::Focus;
    let [blur, active, same_read, focused]: [bool; 4] = kani::any();
    let mut focus = Focus::default();
    focus.update(true);
    let read = Arc::new(());
    let request = PasteRequest(read.clone(), focus.ticket().unwrap());
    focus.update(!blur);
    focus.update(active);
    let slot = if same_read { read } else { Arc::new(()) };
    let accept = request.matches(focused, &focus, &slot);
    assert_eq!(accept, focused && !blur && active && same_read);
    kani::cover!(accept, "repaint retains a read");
    kani::cover!(
        focused && blur && active && same_read,
        "revoked before refocus"
    );
    kani::cover!(
        focused && !blur && active && !same_read,
        "other read in this interval"
    );
    kani::cover!(
        !focused && !blur && active && same_read,
        "blur with stale interval"
    );
    kani::cover!(focused && !active && same_read, "no current focus ticket");
}
