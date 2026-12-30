//! The window owns the pane. Renderers and event handlers borrow only the
//! operation they need. An exclusive borrow prevents focus changes, a new
//! login, or replacement of the queue until the handler returns. Clipboard
//! callbacks outlive that borrow, so they also carry a revocable focus ticket.

use crate::{Deferred, Frame, INPUT_LIMIT, Input, Key, Page, Shellport};
use std::sync::{Arc, Weak};

/// A retained layout or pointer callback may outlive its tab. The weak
/// reference designates the exact mailbox without keeping its screen alive.
/// A tab number or a fresh connection to the same host cannot replace it.
#[derive(Clone)]
pub struct Surface(Weak<std::sync::Mutex<crate::Mailbox>>);

impl Surface {
    /// Only the original pane can still be the recipient.
    pub fn matches(&self, pane: &Shellport) -> bool {
        self.0.ptr_eq(&Arc::downgrade(&pane.latest.slot))
    }

    /// Resolve at the last possible moment, with no second index lookup.
    pub fn resize<'a>(&self, pane: &'a mut Shellport) -> Option<ResizeHandle<'a>> {
        self.matches(pane).then_some(ResizeHandle(pane))
    }
}

/// Read one displayed frame, including a local prompt when present.
///
/// ```compile_fail
/// fn inject(screen: shellport::ScreenReader<'_>) {
///     screen.input_writer();
/// }
/// ```
pub struct ScreenReader<'a>(&'a Frame);

impl<'a> ScreenReader<'a> {
    /// Borrow the already decoded rows without draining the worker mailbox.
    pub fn frame(self) -> &'a Frame {
        self.0
    }
}

/// Send a key to the current shell. This is powerful enough to run commands.
/// The writer cannot detach, drive the picker, or confirm a local prompt.
///
/// ```compile_fail
/// fn detach(writer: shellport::InputWriter<'_>) {
///     writer.detach();
/// }
/// ```
///
/// ```compile_fail
/// fn stale(pane: &mut shellport::Shellport) {
///     let writer = pane.input_writer().unwrap();
///     pane.set_focused(false);
///     writer.key(shellport::Key::Enter, false, false, false);
/// }
/// ```
pub struct InputWriter<'a>(&'a mut Shellport);

/// Change the pane geometry, including while a connection is pending.
pub struct ResizeHandle<'a>(&'a mut Shellport);

/// Request an ordered detach. Only a remote receipt confirms it.
pub struct DetachHandle<'a>(&'a mut Shellport);

/// Each live, focused interval has one allocation. A weak reference cannot
/// keep it live, and retaining the weak reference prevents address reuse.
#[derive(Default)]
pub(super) struct Focus(Option<Arc<()>>);

impl Focus {
    pub(super) fn update(&mut self, active: bool) {
        if active {
            self.0.get_or_insert_with(Arc::default);
        } else {
            self.0 = None;
        }
    }

    pub(super) fn ticket(&self) -> Option<Weak<()>> {
        self.0.as_ref().map(Arc::downgrade)
    }

    pub(super) fn accepts(&self, ticket: &Weak<()>) -> bool {
        self.ticket().is_some_and(|current| current.ptr_eq(ticket))
    }
}

impl Shellport {
    /// Capture while rendering this connection, before registering callbacks.
    pub fn surface(&self) -> Surface {
        Surface(Arc::downgrade(&self.latest.slot))
    }

    /// Lend the renderer just the visible image.
    pub fn screen(&self) -> ScreenReader<'_> {
        ScreenReader(self.frame())
    }

    /// Mint a scoped writer only after checking the current Shikaku facts.
    pub fn input_writer(&mut self) -> Option<InputWriter<'_>> {
        self.permits_input().then_some(InputWriter(self))
    }

    /// Layout changes also apply to hidden and local pages.
    pub fn resize_handle(&mut self) -> ResizeHandle<'_> {
        ResizeHandle(self)
    }

    /// Detach follows the same focus and prompt rules as the local shortcut.
    pub fn detach_handle(&mut self) -> Option<DetachHandle<'_>> {
        self.permits_input().then_some(DetachHandle(self))
    }

    fn submit(&mut self, input: Input) -> bool {
        let Some(connection) = &mut self.connection else {
            return false;
        };
        if !connection.deferred.is_empty() {
            // A long drag can outlast a clipboard read. Match Inbox's
            // coalescing rule, keeping resizes on either side of a key,
            // paste, or detach in their original positions.
            if matches!(input, Input::Resize(..))
                && let Some(Deferred::Ready(last @ Input::Resize(..))) =
                    connection.deferred.back_mut()
            {
                *last = input;
                return false;
            }
            if connection.deferred.len() == INPUT_LIMIT {
                return self.overload();
            }
            connection.deferred.push_back(Deferred::Ready(input));
            return false;
        }
        if connection.send.try_send(input).is_ok() {
            return false;
        }
        self.overload()
    }
}
impl InputWriter<'_> {
    /// Consume the borrow on each submission so the next event must
    /// pass the policy again. True means the pane needs repainting.
    pub fn key(self, key: Key, ctrl: bool, alt: bool, shift: bool) -> bool {
        let Some(bytes) = key.encode(self.0.display.modes, ctrl, alt, shift) else {
            return false;
        };
        let redraw = self.0.scrollback_target() > 0 && self.0.scrollback_to(0);
        self.0.submit(Input::Keys(bytes)) || redraw
    }
}
impl DetachHandle<'_> {
    /// Preserve earlier queued input and stop accepting new keys.
    pub fn detach(self) -> bool {
        self.0.scrollback_to(0);
        if !self.0.submit(Input::Detach) {
            self.0.page = Page::Detaching;
            self.0.paint_page();
        }
        true
    }
}
impl ResizeHandle<'_> {
    /// Limit geometry to the wire bounds before queueing the resize.
    pub fn resize(self, cols: u16, rows: u16) -> bool {
        self.0.resize_inner(cols, rows)
    }
}
impl Shellport {
    fn resize_inner(&mut self, cols: u16, rows: u16) -> bool {
        // An obscured window can briefly have no drawable cells. Shrinking
        // the remote PTY to 1x1 would discard the visible screen.
        self.obscured = cols == 0 || rows == 0;
        if self.obscured {
            return false;
        }
        let size = (cols.min(crate::MAX_COLS), rows.min(crate::MAX_ROWS));
        if self.size == size {
            return false;
        }
        self.size = size;
        if matches!(self.page, Page::Connecting(_) | Page::Live)
            && self.submit(Input::Resize(size.0, size.1))
        {
            return true;
        }
        if let Some(connection) = &mut self.connection
            && connection.prompt.is_some()
        {
            connection.show_prompt(size);
            return true;
        }
        if self.is_live() {
            false
        } else {
            self.paint_page()
        }
    }
}
