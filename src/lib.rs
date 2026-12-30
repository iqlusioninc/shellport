//! One UI-independent ShellGuard pane. A connection owns its input queue,
//! worker and single pending image. Replacing it also replaces its mailbox,
//! so a late completion from the old connection cannot repaint the new one.

mod args;
mod authority;
mod clipboard;
mod discovery;
mod display;
mod handles;
mod history;
mod input;
pub use handles::{DetachHandle, InputWriter, ResizeHandle, ScreenReader, Surface};
pub use history::Snapshot;
pub mod jobs;
#[cfg(feature = "network")]
pub mod network;
pub mod observe;
pub mod recipes;
mod routes;
mod session;
#[cfg(test)]
mod validate;

pub use args::Args;
pub use authority::{Review, Revision};
pub use clipboard::PasteRequest;
pub use display::{CellStyle, Frame, Glyph, Row, Selection, StyleRun};
pub use input::Key;

use clipboard::Deferred;
use discovery::Endpoint;
use display::Display;
use session::{Event, Input};
use shellguard::tokio::Cancellation;
use shellguard_client::activity::Activity;
use shellguard_protocol::{MAX_COLS, MAX_ROWS};
use std::{
    collections::VecDeque,
    sync::{Arc, Mutex},
    thread,
};
use tokio::sync::mpsc::{self, Sender};

type Wake = Arc<dyn Fn() + Send + Sync>;
const INPUT_LIMIT: usize = 128;

enum Update {
    Peers(Vec<Endpoint>),
    Screen((u16, u16), Arc<String>),
    Notice(String),
}

/// A hidden pane keeps its last complete image until the user selects it.
/// An activity change must still wake the overview while that slot is full.
#[derive(Default)]
struct Mailbox {
    update: Option<Update>,
    history: history::History,
    activity: Option<Activity>,
    revision: ActivityRevision,
    activity_changed: bool,
}

/// The lifetime of one uninterrupted display hint. Compare revisions
/// locally to distinguish a repeated report from a new request with
/// the same text. A revision confers no authority over its source.
#[derive(Clone, Default)]
pub struct ActivityRevision(Arc<()>);

impl PartialEq for ActivityRevision {
    fn eq(&self, other: &Self) -> bool {
        Arc::ptr_eq(&self.0, &other.0)
    }
}

impl Eq for ActivityRevision {}

impl Mailbox {
    // Return true only for the first change since the last poll. A stream
    // of identical hints costs no extra frames on the UI thread.
    fn set_activity(&mut self, next: Option<Activity>) -> bool {
        if self.activity == next {
            return false;
        }
        // Rotate the marker if anyone still holds it. Changes coalesced
        // between frames cannot restore the identity of a dismissed hint.
        // With no outstanding snapshots this requires no allocation.
        Arc::make_mut(&mut self.revision.0);
        self.activity = next;
        !std::mem::replace(&mut self.activity_changed, true)
    }
}

#[derive(Clone)]
struct Latest {
    slot: Arc<Mutex<Mailbox>>,
    wake: Wake,
}

impl Latest {
    fn new(wake: Wake) -> Self {
        let mut slot = Mailbox::default();
        slot.history.present();
        Self {
            slot: Arc::new(Mutex::new(slot)),
            wake,
        }
    }

    fn publish(&self, update: Update) {
        self.publish_update(update, false);
    }

    fn publish_update(&self, update: Update, resized: bool) {
        let mut slot = self.slot.lock().unwrap();
        // A failed connection, close, or confirmed detach ends the lifetime
        // of every hint, even if the terminal stays hidden indefinitely.
        let cleared = matches!(update, Update::Notice(_)) && slot.set_activity(None);
        if matches!(update, Update::Notice(_)) {
            slot.history.clear();
        } else if resized {
            // Retire the old coordinates and queue the replacement grid
            // atomically. The pane must not acknowledge just the resize.
            slot.history.retire_view();
        }
        let previous = slot.update.replace(update);
        drop(slot);
        if previous.is_none() || cleared {
            (self.wake)();
        }
    }

    #[cfg(test)]
    fn take(&self) -> Option<Update> {
        self.slot.lock().unwrap().update.take()
    }

    // V0.1 has no geometry field on a repaint. A resize ACK can be
    // followed by Current indefinitely if the bytes still describe the
    // screen. Pair the last validated image with the last confirmed size
    // on the producer so either update can replace the other in the slot.
    fn session(&self, mut size: (u16, u16)) -> impl FnMut(Event) -> anyhow::Result<()> {
        let mut last = None;
        move |event| {
            let mut resized = false;
            match event {
                Event::History(view) => {
                    if self.slot.lock().unwrap().history.receive(view) {
                        (self.wake)();
                    }
                    return Ok(());
                }
                Event::Activity(activity) => {
                    if self.slot.lock().unwrap().set_activity(Some(activity)) {
                        (self.wake)();
                    }
                    return Ok(());
                }
                Event::Screen(text) => last = Some(Arc::new(text)),
                Event::Resized(confirmed) => {
                    resized = size != confirmed;
                    size = confirmed;
                }
                Event::Closed => {
                    self.publish(Update::Notice("Shell closed.".into()));
                    return Ok(());
                }
                Event::Detached(number) => {
                    self.publish(Update::Notice(format!(
                        "Detached. Resume with -r -S {number}."
                    )));
                    return Ok(());
                }
            }
            if let Some(text) = &last {
                self.publish_update(Update::Screen(size, Arc::clone(text)), resized);
            } else if resized {
                self.slot.lock().unwrap().history.retire_view();
            }
            Ok(())
        }
    }
}

struct Connection {
    viewport: history::Viewport,
    tab_host: Option<String>,
    tab_destination: Option<String>,
    focus: handles::Focus,
    send: Sender<Input>,
    cancel: Cancellation,
    // Only used while waiting for an asynchronous clipboard read or a
    // local decision. Never share the queue or its tickets across logins.
    deferred: VecDeque<Deferred>,
    prompt: Option<Frame>,
}

impl Drop for Connection {
    fn drop(&mut self) {
        self.cancel.cancel();
    }
}

enum Page {
    JobsOnly,
    Discovering,
    Address {
        value: String,
        peers: Vec<Endpoint>,
    },
    Picker {
        peers: Vec<Endpoint>,
        filter: String,
        selected: usize,
    },
    Connecting(String),
    Live,
    Detaching,
    Notice(String),
}

/// The Rune window drives this pane state machine. Return values from the
/// event methods indicate visible changes, independent of input delivery.
pub struct Shellport {
    args: Args,
    focused: bool,
    latest: Latest,
    connection: Option<Connection>,
    display: Display,
    size: (u16, u16),
    // Keep the PTY's last nonzero size while the local grid has no cells.
    obscured: bool,
    page: Page,
}

impl Drop for Shellport {
    fn drop(&mut self) {
        // The worker may outlive the pane and keep the mailbox allocated.
        // Only the pane could give it a new presentation epoch.
        if let Ok(mut slot) = self.latest.slot.lock() {
            slot.history.retire_view();
        }
    }
}

impl Shellport {
    /// Never send a shell request to a Jobs-only destination. An owner
    /// can first move that destination into the inspector with
    /// [`Args::take_inspection`], then open a separate picker.
    pub fn new(args: Args, wake: Wake) -> Self {
        let mut app = Self {
            args,
            focused: true,
            latest: Latest::new(wake),
            connection: None,
            display: Display::default(),
            size: (120, 36),
            obscured: false,
            page: Page::Discovering,
        };
        if !app.args.permits_terminal() {
            app.page = Page::JobsOnly;
            app.paint_page();
        } else if let Some(host) = app.args.host.clone() {
            app.connect(host);
        } else {
            app.discover();
        }
        app
    }

    /// Open the peer picker in a separate pane. Only the window's route
    /// reservations, launch settings, and event-loop notification are shared.
    pub fn new_tab(&self) -> Self {
        Self::new(self.args.new_tab(), self.latest.wake.clone())
    }

    /// A tab with a live or pending attachment needs an explicit detach
    /// or cancellation before the tab can be discarded.
    pub fn can_close(&self) -> bool {
        self.connection.is_none()
    }

    /// Local destination for a connecting or attached pane. Dropping
    /// the connection retires the label along with its input queue.
    pub fn tab_host(&self) -> Option<&str> {
        self.connection.as_ref()?.tab_host.as_deref()
    }

    /// Account-free display label for disambiguating duplicate tab
    /// names. Never use the display string to select a destination.
    pub fn tab_destination(&self) -> Option<&str> {
        self.connection.as_ref()?.tab_destination.as_deref()
    }

    /// Read the current attachment's display hints without acquiring a
    /// screen or consuming a frame. Terminal output cannot grant approval.
    pub fn activity(&self) -> Option<Activity> {
        self.activity_snapshot().map(|(value, _)| value)
    }

    /// Read the hint and its local revision under one mailbox lock.
    /// Replacing the connection also replaces the entire mailbox.
    pub fn activity_snapshot(&self) -> Option<(Activity, ActivityRevision)> {
        let slot = self.latest.slot.lock().unwrap();
        let mut activity = slot.activity?;
        if matches!(self.page, Page::Detaching) {
            activity = Activity::Detaching;
        }
        Some((activity, slot.revision.clone()))
    }

    /// Re-arm notifications for an overview that displays this pane. Call
    /// this on wake for every hidden pane. Its screen remains queued.
    pub fn poll_activity(&mut self) -> bool {
        let mut slot = self.latest.slot.lock().unwrap();
        if let Some(c) = &mut self.connection {
            c.viewport.retire_stale(&slot.history);
        }
        std::mem::take(&mut slot.activity_changed)
    }

    pub fn frame(&self) -> &Frame {
        self.connection
            .as_ref()
            .and_then(|c| c.prompt.as_ref().or(c.viewport.frame.as_ref()))
            .unwrap_or(&self.display.frame)
    }

    pub fn paste_prompt_visible(&self) -> bool {
        self.connection.as_ref().is_some_and(|c| c.prompt.is_some())
    }

    /// The native title always comes from the local pane, never remote text.
    pub fn window_title(&self) -> &'static str {
        if self.paste_prompt_visible() {
            return "Shellport - Local paste prompt";
        }
        if self.scrollback_target() > 0 {
            return "Shellport - Scrollback";
        }
        if self
            .connection
            .as_ref()
            .is_some_and(|c| !c.deferred.is_empty())
        {
            return "Shellport - Reading clipboard (Esc cancels)";
        }
        match self.page {
            Page::Live => "Shellport - Remote shell",
            Page::Address { .. } if self.args.embedded_tailscale() => {
                "Shellport - Embedded Tailscale"
            }
            Page::Picker { .. } | Page::Address { .. } => "Shellport - Select a peer",
            Page::Notice(_) | Page::JobsOnly => "Shellport - Local notice",
            _ => "Shellport",
        }
    }

    pub fn is_live(&self) -> bool {
        matches!(self.page, Page::Live)
    }

    /// Route focus in a window of indexed terminals. Pass `None` while
    /// displaying a nonterminal surface. Call for each pane after a window
    /// focus change, selection or pane creation.
    pub fn set_window_focus(&mut self, active: bool, selected: Option<usize>, pane: usize) -> bool {
        self.set_focused(authority::pane_focused(active, selected, pane))
    }

    /// A standalone pane starts focused. A window must revoke focus on
    /// tab switch or deactivation. Network processing continues while hidden.
    pub fn set_focused(&mut self, focused: bool) -> bool {
        self.focused = focused;
        if let Some(c) = &mut self.connection {
            c.focus.update(focused);
        }
        !focused && self.cancel_paste()
    }

    fn permits_input(&self) -> bool {
        self.args
            .launch()
            .permits_input(self.focused, self.is_live(), self.paste_prompt_visible())
    }

    /// The selector supplies a suggested route only. Never probe a peer
    /// merely because it is highlighted or was returned by Tailscale.
    pub fn selected_peer(&self) -> Option<String> {
        let Page::Picker {
            peers,
            filter,
            selected,
        } = &self.page
        else {
            return None;
        };
        let peer = matches(peers, filter).nth(*selected)?;
        Some(std::net::SocketAddr::new(peer.addr, self.args.port).to_string())
    }

    /// Allow headless render tests to wait for discovery or the first output.
    pub fn ready_to_capture(&self) -> bool {
        match self.page {
            Page::Picker { .. } | Page::Address { .. } | Page::Notice(_) | Page::JobsOnly => true,
            Page::Live => self
                .frame()
                .rows
                .iter()
                .any(|row| !row.text.trim().is_empty() || !row.glyphs.is_empty()),
            _ => false,
        }
    }

    fn reset(&mut self) {
        self.latest.slot.lock().unwrap().history.clear();
        self.connection = None;
        self.latest = Latest::new(self.latest.wake.clone());
    }

    fn discover(&mut self) {
        self.reset();
        if self.args.embedded_tailscale() {
            self.page = Page::Address {
                value: String::new(),
                peers: Vec::new(),
            };
            self.paint_page();
            return;
        }
        self.page = Page::Discovering;
        let path = self.args.tailscale.clone();
        let mailbox = self.latest.clone();
        thread::spawn(move || {
            mailbox.publish(match discovery::discover(path.as_deref()) {
                Ok(peers) => Update::Peers(peers),
                Err(e) => Update::Notice(format!("Tailscale unavailable. {e:#}")),
            });
        });
        self.paint_page();
    }

    fn connect(&mut self, target: String) {
        self.reset();
        let permit = match self.args.terminal_permit() {
            Ok(permit) => permit,
            Err(error) => {
                self.page = Page::Notice(format!("ShellGuard error. {error:#}"));
                self.paint_page();
                return;
            }
        };
        let (tx, rx) = mpsc::channel(INPUT_LIMIT);
        let cancelled = Cancellation::default();
        let pending = self.args.routes.terminal();
        let peers = match &self.page {
            Page::Picker { peers, .. } | Page::Address { peers, .. } => peers.as_slice(),
            _ => &[],
        };
        self.connection = Some(Connection {
            viewport: history::Viewport::default(),
            tab_host: discovery::tab_host(&target, peers),
            tab_destination: target
                .rsplit('@')
                .next()
                .and_then(discovery::label)
                .map(discovery::route_title),
            focus: handles::Focus::default(),
            send: tx,
            cancel: cancelled.clone(),
            deferred: VecDeque::new(),
            prompt: None,
        });
        self.page = Page::Connecting(target.clone());
        self.latest.slot.lock().unwrap().activity = Some(Activity::Connecting);
        self.paint_page();
        let size = self.size;
        let mailbox = self.latest.clone();
        let options = self.args.options();
        let controls = session::Controls {
            input: rx,
            lines: self.args.scrollback_lines(),
            depth: mailbox.slot.lock().unwrap().history.depth.subscribe(),
        };
        let port = self.args.port;
        thread::spawn(move || {
            let result = session::run(
                options,
                permit,
                (&target, port, pending),
                size,
                controls,
                cancelled.clone(),
                mailbox.session(size),
            );
            if let Err(e) = result
                && !cancelled.is_cancelled()
            {
                mailbox.publish(Update::Notice(format!("ShellGuard error. {e:#}")));
            }
        });
    }

    /// Drain the newest complete image before the view renders. Nothing
    /// reads the network, resolves hostnames or spawns subprocesses here.
    pub fn poll(&mut self) -> bool {
        let activity_changed = self.poll_activity();
        let (update, history_changed) = {
            let mut slot = self.latest.slot.lock().unwrap();
            if slot.update.is_some() || slot.history.changed {
                slot.history.present();
            }
            (
                slot.update.take(),
                std::mem::take(&mut slot.history.changed),
            )
        };
        match update {
            None => {
                if history_changed && self.is_live() {
                    self.refresh_viewport();
                }
                return activity_changed || history_changed;
            }
            Some(Update::Peers(peers)) => {
                self.page = Page::Picker {
                    peers,
                    filter: String::new(),
                    selected: 0,
                }
            }
            Some(Update::Screen(size, text)) => {
                if matches!(self.page, Page::Detaching) {
                    return false;
                }
                self.page = Page::Live;
                if let Some(c) = &mut self.connection {
                    c.focus.update(self.focused);
                }
                let changed = self.display.update(size, text.as_bytes());
                if history_changed || self.scrollback_target() > 0 {
                    self.refresh_viewport();
                }
                return history_changed
                    || activity_changed
                    || (changed && !self.paste_prompt_visible());
            }
            Some(Update::Notice(message)) => {
                self.reset();
                self.page = Page::Notice(message);
            }
        }
        self.paint_page()
    }

    fn overload(&mut self) -> bool {
        // Never drop a single key and keep forwarding a different command.
        // End the connection and make the uncertainty visible.
        self.reset();
        self.page = Page::Notice("Input stopped. Check session state before resuming.".into());
        self.paint_page();
        true
    }

    /// Resize from the trusted pane controller.
    pub fn resize(&mut self, cols: u16, rows: u16) -> bool {
        self.resize_handle().resize(cols, rows)
    }
    pub fn key(&mut self, key: Key, ctrl: bool, alt: bool, shift: bool) -> bool {
        if !self.focused {
            return false;
        }
        let ctrl_y =
            ctrl && !alt && !shift && matches!(&key, Key::Text(s) if s.eq_ignore_ascii_case("y"));
        if let Some(changed) = self.paste_key(&key, ctrl_y) {
            return changed;
        }
        // Keep Ctrl-L (clear screen) available to the remote shell. On
        // local pages it offers manual entry without changing transports.
        if matches!(
            self.page,
            Page::Discovering | Page::Picker { .. } | Page::Notice(_)
        ) && ctrl
            && !alt
            && !shift
            && matches!(&key, Key::Text(t) if t.eq_ignore_ascii_case("l") || t == "\x0c")
        {
            self.reset();
            let peers = match &mut self.page {
                Page::Picker { peers, .. } => std::mem::take(peers),
                _ => Vec::new(),
            };
            self.page = Page::Address {
                value: String::new(),
                peers,
            };
            return self.paint_page();
        }
        match &mut self.page {
            Page::Live => {
                if shift && !ctrl && !alt {
                    let page = self.display.frame.rows.len().saturating_sub(1).max(1) as u16;
                    let depth = self.scrollback_target();
                    match key {
                        Key::PageUp => return self.scrollback_to(depth.saturating_add(page)),
                        Key::PageDown => return self.scrollback_to(depth.saturating_sub(page)),
                        Key::Home => return self.scrollback_to(u16::MAX),
                        Key::End => return self.scrollback_to(0),
                        _ => (),
                    }
                }
                if key == Key::Escape && self.scrollback_target() > 0 {
                    return self.scrollback_to(0);
                }
                if ctrl && matches!(&key, Key::Text(t) if t == "]" || t == "\x1d") {
                    return self.detach_handle().is_some_and(DetachHandle::detach);
                }
                return self
                    .input_writer()
                    .is_some_and(|writer| writer.key(key, ctrl, alt, shift));
            }
            Page::Address { value, .. } => match key {
                Key::Enter
                    if !self.obscured
                        && !value.is_empty()
                        && manual_width(self.size, value).is_some() =>
                {
                    let host = value.clone();
                    self.connect(host);
                    return true;
                }
                Key::Escape | Key::Function(5) => {
                    self.discover();
                    return true;
                }
                Key::Backspace => {
                    value.pop();
                }
                Key::Text(text)
                    if !ctrl
                        && !alt
                        && value.len() + text.len() <= 512
                        && text.bytes().all(|b| b.is_ascii_graphic()) =>
                {
                    value.push_str(&text)
                }
                _ => return false,
            },
            Page::Picker {
                peers,
                filter,
                selected,
            } => match key {
                Key::Up => *selected = selected.saturating_sub(1),
                Key::Down => {
                    *selected =
                        (*selected + 1).min(matches(peers, filter).count().saturating_sub(1))
                }
                Key::Enter => {
                    let Some(peer) = matches(peers, filter).nth(*selected) else {
                        return false;
                    };
                    if self.obscured || !address_visible(self.size, peer) {
                        return false;
                    }
                    let host = peer.addr.to_string();
                    self.connect(host);
                    return true;
                }
                Key::Function(5) => {
                    self.discover();
                    return true;
                }
                Key::Backspace => {
                    filter.pop();
                    *selected = 0;
                }
                Key::Escape => {
                    filter.clear();
                    *selected = 0;
                }
                Key::Text(t)
                    if !ctrl
                        && !alt
                        && filter.len() + t.len() <= 128
                        && !t.contains(char::is_control) =>
                {
                    filter.push_str(&t.to_lowercase());
                    *selected = 0;
                }
                _ => return false,
            },
            Page::Notice(_) if matches!(key, Key::Enter | Key::Escape | Key::Function(5)) => {
                self.discover();
                return true;
            }
            Page::Connecting(_) if key == Key::Escape => {
                self.reset();
                self.page = Page::Notice(
                    "Connection cancelled. Check session state before retrying.".into(),
                );
            }
            _ => return false,
        }
        self.paint_page()
    }

    // Use the same grid for the keyboard picker and the session. Keep
    // local controls and metadata out of both the remote and input paths.
    fn paint_page(&mut self) -> bool {
        use unicode_width::{UnicodeWidthChar, UnicodeWidthStr};
        let (cols, rows) = self.size;
        let mut lines = vec!["Shellport".to_owned(), String::new()];
        let mut cursor = None;
        match &self.page {
            Page::JobsOnly => lines.push("Use the Jobs inspector for this request.".into()),
            Page::Discovering => {
                lines.push("Reading Tailscale peers...    Ctrl-L enters an address".into())
            }
            Page::Address { value, .. } => {
                // Manual entry accepts printable ASCII only. Keep the
                // insertion point on the last line even for a 512-byte
                // address on a split grid. A clipped suffix is edit-only.
                if let Some(width) = manual_width(self.size, value) {
                    let prompt = "Connect   /   ";
                    if prompt.len() + value.len() <= width {
                        lines.push(format!("{prompt}{value}"));
                    } else if value.is_empty() {
                        lines.push(String::new());
                    } else {
                        for start in (0..value.len()).step_by(width) {
                            lines.push(value[start..(start + width).min(value.len())].to_owned());
                        }
                    }
                    cursor = Some((lines.last().unwrap().len() as u16, lines.len() as u16 - 1));
                    if self.args.embedded_tailscale() {
                        lines.push(
                            "Embedded Tailscale (experimental)    [user@]host[:port]    Esc clears"
                                .into(),
                        );
                        lines.push(
                            "Enter connects with a new ephemeral node. No direct fallback.".into(),
                        );
                    } else {
                        lines.push(
                            "[user@]host[:port]    Enter connects    Esc returns to peers".into(),
                        );
                    }
                } else {
                    lines[0] = "Enlarge to connect".into();
                    let width = usize::from(cols.saturating_sub(1));
                    let suffix = &value[value.len().saturating_sub(width)..];
                    cursor = Some((suffix.len() as u16, 2));
                    lines.push(suffix.to_owned());
                }
            }
            Page::Picker {
                peers,
                filter,
                selected,
            } => {
                let query = format!("Tailscale   /   {filter}");
                cursor = Some((query.width() as u16, 2u16));
                lines.push(query);
                let help = lines.len();
                lines.push("Type to filter    Up/Down    Enter connects    F5 refreshes    Ctrl-L enters an address".into());
                lines.push(String::new());
                let visible = usize::from(rows.saturating_sub(PEER_ROW)).max(1);
                let start = (*selected + 1).saturating_sub(visible);
                for (index, peer) in matches(peers, filter).enumerate().skip(start).take(visible) {
                    if index == *selected && !address_visible(self.size, peer) {
                        lines[0] = "Enlarge to connect".into();
                        lines[help] = "Ctrl-L enters an address    F5 refreshes".into();
                    }
                    lines.push(format!(
                        "{} {:7}  {:<16}  {}",
                        if index == *selected { ">" } else { " " },
                        if peer.online { "online" } else { "offline" },
                        peer.addr,
                        peer.name
                    ));
                }
                if lines.len() == usize::from(PEER_ROW) {
                    lines.push("No matching peers.".into());
                }
            }
            Page::Notice(message) => {
                lines.push(message.clone());
                lines.push(String::new());
                lines.push(if self.args.embedded_tailscale() {
                    "Enter returns to Embedded Tailscale.".into()
                } else {
                    "Enter opens the Tailscale picker.    Ctrl-L enters an address.".into()
                });
            }
            Page::Connecting(host) => {
                lines.push(format!("Connecting to {host}    Esc cancels"));
                if self.args.embedded_tailscale() {
                    lines.push("Embedded Tailscale (experimental)".into());
                }
            }
            Page::Detaching => lines.push("Waiting for detach confirmation...".into()),
            Page::Live => return false,
        }
        let mut text = String::from("\x1b[?25l\x1b[m\x1b[H\x1b[J");
        for (i, line) in lines.iter().take(usize::from(rows)).enumerate() {
            if i != 0 {
                text.push_str("\r\n");
            }
            let mut width = 0;
            for ch in line.chars().filter(|ch| !ch.is_control()) {
                width += ch.width().unwrap_or(0);
                if width > usize::from(cols) {
                    break;
                }
                text.push(ch);
            }
        }
        if let Some((x, y)) = cursor
            && x < cols
            && y < rows
        {
            text.push_str(&format!("\x1b[{};{}H\x1b[?25h", y + 1, x + 1));
        }
        self.display.update(self.size, text.as_bytes())
    }
}

// Reserve a cursor cell and the same two header rows used by paint_page.
// Use this calculation for the edit-only warning and the Enter handler.
fn manual_width((cols, rows): (u16, u16), value: &str) -> Option<usize> {
    let width = usize::from(cols.saturating_sub(1));
    (rows >= 3 && width > 0 && value.len() <= width * usize::from(rows - 2)).then_some(width)
}

// The picker must display the complete address before Enter can use it.
const PEER_ROW: u16 = 5;

fn address_visible((cols, rows): (u16, u16), peer: &Endpoint) -> bool {
    rows > PEER_ROW && usize::from(cols) >= "> offline  ".len() + peer.addr.to_string().len()
}

fn matches<'a>(peers: &'a [Endpoint], filter: &'a str) -> impl Iterator<Item = &'a Endpoint> {
    peers.iter().filter(move |peer| {
        filter.is_empty()
            || peer.name.to_lowercase().contains(filter)
            || peer.addr.to_string().contains(filter)
    })
}

#[cfg(test)]
mod tests {
    use super::*;
    use clap::Parser;
    use std::sync::atomic::{AtomicUsize, Ordering};

    #[test]
    fn jobs_only_launch_cannot_be_mistaken_for_terminal_arguments() {
        let empty = tempfile::tempdir().unwrap();
        for flag in ["--status", "--inspect"] {
            let mut args = Args::parse_from([
                "shellport",
                "--config-dir",
                empty.path().to_str().unwrap(),
                flag,
                &"01".repeat(16),
                "127.0.0.1",
            ]);
            let pane = Shellport::new(args.clone(), Arc::new(|| {}));
            assert!(pane.can_close() && pane.tab_host().is_none());
            let (_, _, reader) = args.take_inspection().unwrap();
            assert_eq!(reader, flag == "--status");
            assert!(args.take_inspection().is_none());
            if reader {
                let reader = Shellport::new(args, Arc::new(|| {}));
                for mut pane in [reader.new_tab(), reader] {
                    assert!(!pane.key(Key::Text("l".into()), true, false, false));
                    assert!(!pane.key(Key::Enter, false, false, false));
                    assert!(pane.can_close());
                }
            }
        }
    }

    #[test]
    fn filtering_stays_local_and_a_retired_screen_cannot_replace_the_picker() {
        let mut port = Shellport {
            args: Args::parse_from(["shellport"]),
            focused: true,
            latest: Latest::new(Arc::new(|| {})),
            connection: None,
            display: Display::default(),
            size: (80, 10),
            obscured: false,
            page: Page::Discovering,
        };
        let retired = port.latest.clone();
        let old = port.surface();
        assert!(old.resize(&mut port).is_some());
        port.reset();
        assert!(!old.matches(&port));
        assert!(old.resize(&mut port).is_none());
        retired.session((80, 10))(Event::Activity(Activity::interactive())).unwrap();
        assert_eq!(port.activity(), None);
        assert!(!port.poll_activity());
        port.latest.publish(Update::Peers(vec![
            Endpoint {
                name: "alpha".into(),
                addr: "100.64.0.4".parse().unwrap(),
                online: true,
            },
            Endpoint {
                name: "bravo".into(),
                addr: "100.64.0.5".parse().unwrap(),
                online: false,
            },
        ]));
        let selected = |app: &Shellport| {
            app.frame()
                .rows
                .iter()
                .find(|row| row.text.starts_with('>'))
                .unwrap()
                .text
                .trim_end()
                .to_owned()
        };
        assert!(port.poll());
        assert!(selected(&port).ends_with("alpha"));
        assert!(port.key(Key::Down, false, false, false));
        assert!(selected(&port).ends_with("bravo"));
        assert!(port.key(Key::Text("PH".into()), false, false, false));
        assert!(selected(&port).ends_with("alpha"));
        retired.publish(Update::Screen((80, 10), Arc::new("late".into())));
        assert!(!port.poll());
        assert!(selected(&port).ends_with("alpha"));
        assert!(!port.is_live());
    }

    #[test]
    fn both_picker_paths_keep_the_selected_name_until_cancellation() {
        for direct in [false, true] {
            // Use an empty pairing. No login can leave the machine.
            let dir = tempfile::tempdir().unwrap();
            let mut port = Shellport {
                args: Args::parse_from(["shellport", "--config-dir", dir.path().to_str().unwrap()]),
                focused: true,
                latest: Latest::new(Arc::new(|| {})),
                connection: None,
                display: Display::default(),
                size: (80, 10),
                obscured: false,
                page: Page::Discovering,
            };
            port.latest.publish(Update::Peers(vec![Endpoint {
                name: "build-2.tail123.ts.net".into(),
                addr: "100.64.0.5".parse().unwrap(),
                online: true,
            }]));
            port.poll();
            assert_eq!(port.tab_host(), None);
            if direct {
                port.key(Key::Text("l".into()), true, false, false);
                port.key(Key::Text("100.64.0.5:2222".into()), false, false, false);
            }
            let too_small = if direct {
                [(80, 2), (1, 10), (2, 3), (15, 3), (0, 10), (80, 0)]
            } else {
                [(80, 4), (20, 10), (80, 5), (20, 6), (0, 10), (80, 0)]
            };
            for (cols, rows) in too_small {
                port.resize(cols, rows);
                if cols == 80 && rows != 0 {
                    assert!(port.frame().rows[0].text.starts_with("Enlarge to connect"));
                }
                assert!(!port.key(Key::Enter, false, false, false));
                assert!(port.can_close());
            }
            // A transient zero-sized surface cannot reuse approval from
            // the last visible frame, even if the PTY retains its size.
            port.resize(80, 10);
            port.resize(0, 10);
            assert!(!port.key(Key::Enter, false, false, false));
            if direct {
                port.resize(9, 4);
                let shown = &port.frame().rows[2..4];
                assert_eq!(
                    format!("{}{}", shown[0].text.trim_end(), shown[1].text.trim_end()),
                    "100.64.0.5:2222"
                );
            } else {
                port.resize(21, 6);
                assert!(port.frame().rows[5].text.contains("100.64.0.5"));
            }
            port.key(Key::Enter, false, false, false);
            assert_eq!(port.tab_host(), Some("build-2"));
            assert!(matches!(&port.page, Page::Connecting(host) if host.starts_with("100.64.0.5")));
            port.key(Key::Escape, false, false, false);
            assert_eq!(port.tab_host(), None);
        }
    }

    #[test]
    fn hidden_activity_wakes_independently_of_queued_images() {
        use shellguard_protocol::signals::SignalParser;

        let wakes = Arc::new(AtomicUsize::new(0));
        let count = wakes.clone();
        let latest = Latest::new(Arc::new(move || {
            count.fetch_add(1, Ordering::Relaxed);
        }));
        let mut app = Shellport {
            args: Args::parse_from(["shellport"]),
            focused: false,
            latest: latest.clone(),
            connection: None,
            display: Display::default(),
            size: (80, 10),
            obscured: false,
            page: Page::Live,
        };
        let mut emit = latest.session(app.size);
        let mut parser = SignalParser::new();
        assert!(parser.feed(b"\x1b]7501;state=blocked:kind=permission\x07"));
        let blocked = Activity::terminal(parser.signals());
        latest.publish(Update::Screen(app.size, Arc::new("first".into())));
        emit(Event::Activity(blocked)).unwrap();
        latest.publish(Update::Screen(app.size, Arc::new("last".into())));
        assert!(app.poll_activity());
        assert_eq!(app.activity(), Some(blocked));
        assert_eq!(wakes.load(Ordering::Relaxed), 2);

        // A repeat after polling does not wake us. The next clear does,
        // without discarding the last screen or reviving the first one.
        emit(Event::Activity(blocked)).unwrap();
        assert!(!app.poll_activity());
        assert!(parser.feed(b"\x1b]7501;state=clear\x07"));
        emit(Event::Activity(Activity::terminal(parser.signals()))).unwrap();
        assert!(app.poll_activity());
        assert_eq!(app.activity(), Some(Activity::interactive()));
        assert_eq!(wakes.load(Ordering::Relaxed), 3);
        assert!(matches!(latest.take(), Some(Update::Screen(_, text)) if *text == "last"));

        latest.publish(Update::Screen(app.size, Arc::new("pending".into())));
        emit(Event::Closed).unwrap();
        assert!(app.poll_activity());
        assert_eq!(app.activity(), None);
        assert_eq!(wakes.load(Ordering::Relaxed), 5);
        assert!(matches!(latest.take(), Some(Update::Notice(_))));
    }

    #[test]
    fn coalesced_clear_and_repeat_begin_a_new_attention_episode() {
        use shellguard_protocol::signals::ProgramState;

        let mut slot = Mailbox::default();
        let blocked = Some(Activity::Interactive(ProgramState::Blocked, None, None));
        assert!(slot.set_activity(blocked));
        let before = slot.revision.clone();
        assert!(!slot.set_activity(blocked));
        assert!(before == slot.revision);
        assert!(!slot.set_activity(Some(Activity::interactive())));
        assert!(!slot.set_activity(blocked));
        assert!(before != slot.revision);
        assert!(slot.revision != Mailbox::default().revision);
    }

    #[test]
    fn latest_wakes_once_and_drops_intermediate_images() {
        let wakes = Arc::new(AtomicUsize::new(0));
        let count = wakes.clone();
        let latest = Latest::new(Arc::new(move || {
            count.fetch_add(1, Ordering::Relaxed);
        }));
        for _ in 0..1000 {
            latest.publish(Update::Screen((80, 10), Arc::new("a".into())));
        }
        latest.publish(Update::Screen((80, 10), Arc::new("b".into())));
        assert_eq!(wakes.load(Ordering::Relaxed), 1);
        assert!(matches!(latest.take(),Some(Update::Screen(_, s)) if *s=="b"));
        latest.publish(Update::Screen((80, 10), Arc::new("c".into())));
        assert_eq!(wakes.load(Ordering::Relaxed), 2);
    }
}
