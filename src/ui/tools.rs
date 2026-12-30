//! Local tools own either a list of local actions or one frozen frame.
//! Neither owns a connection. Revoke focus before taking a snapshot so a
//! pending clipboard completion cannot type behind the user's back.

mod palette;
mod review;

use super::{Tab, Window};
use palette::{Action, Palette};
use review::Review;
use rune::{Key, KeyEvent, Tx};
use shellport::{Frame, Selection};

pub(crate) use palette::palette;
pub(crate) use review::{drag, review_bar};

#[derive(Default)]
pub(crate) enum Tools {
    #[default]
    Closed,
    Actions(Palette),
    Review(Box<Review>),
}

impl Tools {
    pub fn modal(&self) -> bool {
        !matches!(self, Self::Closed)
    }
    pub fn reviewing(&self) -> bool {
        matches!(self, Self::Review(_))
    }
    pub fn clear(&mut self) {
        *self = Self::Closed;
    }

    pub fn screen<'a>(&'a self, index: usize, live: &'a Frame) -> (&'a Frame, Option<Selection>) {
        match self {
            Self::Review(view) if index == view.index && view.snapshot.is_some() => {
                (&view.frame, view.highlight())
            }
            _ => (live, None),
        }
    }
}

fn transition(state: &mut Window, tools: Tools, tx: &mut Tx) {
    state.tools = tools;
    state.activity.retire_selection();
    state.block_repeat = true;
    state.sync_focus();
    tx.blur();
    tx.settle();
    if let Tab::Terminal(_) = state.tab
        && let Some(port) = state.port()
    {
        tx.set_title(port.window_title());
    }
}

fn close(state: &mut Window, tx: &mut Tx) {
    transition(state, Tools::Closed, tx);
}

pub(crate) fn open(state: &mut Window, tx: &mut Tx) {
    if state.active && !state.tools.modal() && state.args.permits_terminal() {
        transition(state, Tools::Actions(Palette::new(state)), tx);
    }
}

// Both tools have a short local filter. Never treat a key chord or a
// control character as query text, nor forward a miss to the shell.
fn edit(query: &mut String, event: &KeyEvent) -> bool {
    match &event.key {
        Key::Backspace => query.pop().is_some(),
        Key::Text(text)
            if !event.mods.cmd
                && !event.mods.ctrl
                && !text.chars().any(char::is_control)
                && query.len() + text.len() <= 256 =>
        {
            query.push_str(text);
            true
        }
        _ => false,
    }
}

fn advance(pos: &mut usize, count: usize, back: bool) {
    if count != 0 {
        *pos = (*pos + if back { count - 1 } else { 1 }) % count;
    }
}

fn modified(event: &KeyEvent) -> bool {
    let m = event.mods;
    !m.alt
        && if cfg!(target_os = "macos") {
            m.cmd && !m.ctrl
        } else {
            m.ctrl && m.shift && !m.logo
        }
}

pub(crate) fn key(state: &mut Window, event: &KeyEvent, tx: &mut Tx) -> bool {
    if state.tools.modal() {
        match state.tools {
            _ if event.key == Key::Escape => close(state, tx),
            Tools::Actions(_) => palette::key(state, event, tx),
            Tools::Review(_) => review::key(state, event, tx),
            Tools::Closed => (),
        }
        return true;
    }
    if !modified(event) || !state.args.permits_terminal() {
        return false;
    }
    let action = if event.is_command('k') {
        if !tx.key_repeat() {
            open(state, tx);
        }
        return true;
    } else if event.is_command('f') && matches!(state.tab, Tab::Terminal(_)) {
        Action::Find
    } else if event.is_command('d') {
        Action::SplitNew(cfg!(target_os = "macos") && event.mods.shift)
    } else if event.is_command(']') {
        Action::Next
    } else if event.is_command('o') && event.mods.shift && state.output.is_some() {
        Action::Show(Tab::Output)
    } else if event.is_command('a') && event.mods.shift && cfg!(target_os = "macos") {
        Action::Inbox
    } else if event.is_command('=') || event.is_command('+') {
        Action::Zoom(1)
    } else if event.is_command('-') || event.is_command('_') {
        Action::Zoom(-1)
    } else {
        return false;
    };
    if !tx.key_repeat() {
        action.run(state, tx);
    }
    true
}
