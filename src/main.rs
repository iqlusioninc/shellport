//! Shellport's Rune frontend. The terminal is one fixed grid, the cursor
//! an independent block. The same `Rc<GridRow>` keeps Rune's layout and
//! (when the atlas and clip allow it) cached drawing instances alive.

mod ui;
use rune::{
    AppSpec, Color, Cx, El, GridRow, Key, KeyEvent, Span, TextStyle, Tx, Waker, col, el, grid,
};
use shellport::{Args, Frame, Key as InputKey, Row, Shellport};
use std::{cell::RefCell, collections::HashMap, rc::Rc, sync::Arc};

const CW: f32 = 9.;
const CH: f32 = 19.;
const PAD: f32 = 8.;

fn white() -> Color {
    Color::srgb_u8(255, 255, 255)
}
fn black() -> Color {
    Color::srgb_u8(0, 0, 0)
}

fn layout(row: &Row) -> GridRow {
    let style = TextStyle::new(15., 400.).lh(CH).mono();
    let spans = row
        .inverse
        .iter()
        .map(|range| {
            Span::new(range.start as usize, range.end as usize)
                .color(black())
                .mono()
        })
        .collect();
    let mut shaped = GridRow::new(row.text.clone(), spans, style).byte_order(true);
    for range in &row.inverse {
        shaped = shaped.fill(range.start, range.end, white());
    }
    for glyph in &row.glyphs {
        let inverse = row.inverse.iter().any(|r| r.contains(&glyph.col));
        shaped = shaped.cell(
            glyph.col,
            glyph.width,
            glyph.text.clone(),
            style,
            if inverse { black() } else { white() },
        );
    }
    shaped
}

/// The old rows own their Arc while pointers are used as keys. Retain a
/// single generation, including rows translated vertically by scrolling.
#[derive(Default)]
struct Cache {
    rows: Vec<(Arc<Row>, Rc<GridRow>)>,
}

impl Cache {
    fn prepare(&mut self, frame: &Frame) -> Vec<Rc<GridRow>> {
        if self.rows.len() != frame.rows.len()
            || self
                .rows
                .iter()
                .zip(&frame.rows)
                .any(|((old, _), new)| !Arc::ptr_eq(old, new))
        {
            let mut cached: HashMap<_, _> = self
                .rows
                .iter()
                .map(|(row, shaped)| (Arc::as_ptr(row), shaped.clone()))
                .collect();
            self.rows = frame
                .rows
                .iter()
                .map(|row| {
                    let grid = cached
                        .entry(Arc::as_ptr(row))
                        .or_insert_with(|| Rc::new(layout(row)));
                    (row.clone(), grid.clone())
                })
                .collect();
        }
        self.rows.iter().map(|(_, line)| line.clone()).collect()
    }
}

// Cmd-1 and Cmd-2 stay pinned to the original terminal and Jobs. Extra
// panes get stable slots on Cmd-3 through Cmd-9, even across a close.
const TERMINALS: usize = 8;

struct Window {
    args: Args,
    wake: Option<Waker>,
    ports: [Option<Shellport>; TERMINALS],
    last_terminal: usize,
    cache: RefCell<Cache>,
    block_repeat: bool,
    active: bool,
    jobs: ui::Jobs,
    activity: ui::activity::Board,
    tab: Tab,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
enum Tab {
    Terminal(usize),
    Jobs,
    Activity,
}

impl Tab {
    fn shortcut(self) -> usize {
        match self {
            Self::Terminal(0) => 1,
            Self::Jobs => 2,
            Self::Activity => 0,
            Self::Terminal(n) => n + 2,
        }
    }
}

impl Window {
    fn new(mut args: Args) -> Self {
        let inspection = args.take_inspection();
        let tab = if args.activity_demo {
            Tab::Activity
        } else if inspection.is_some() && args.target().is_none() {
            Tab::Jobs
        } else {
            Tab::Terminal(0)
        };
        Self {
            activity: ui::activity::Board::new(args.activity_demo),
            args,
            wake: None,
            ports: std::array::from_fn(|_| None),
            last_terminal: 0,
            cache: RefCell::default(),
            block_repeat: false,
            active: false,
            jobs: ui::Jobs::new(inspection),
            tab,
        }
    }

    fn port(&self) -> Option<&Shellport> {
        self.ports[self.last_terminal].as_ref()
    }

    fn add_tab(&mut self, tx: &mut Tx) {
        if !self.args.permits_terminal() {
            return;
        }
        let Some(first) = self.ports[0].as_ref() else {
            // An owner launched directly into Jobs has an unused picker.
            self.select(Tab::Terminal(0), tx);
            return;
        };
        if let Some(index) = self.ports.iter().position(Option::is_none) {
            self.ports[index] = Some(first.new_tab());
            self.select(Tab::Terminal(index), tx);
        }
    }

    fn close_tab(&mut self, index: usize, tx: &mut Tx) {
        if index == 0 || !self.ports[index].as_ref().is_some_and(Shellport::can_close) {
            return;
        }
        if self.tab == Tab::Terminal(index) {
            self.select(Tab::Terminal(0), tx);
        }
        if self.last_terminal == index {
            self.last_terminal = 0;
        }
        self.ports[index] = None;
        tx.settle();
    }

    // The native window owns focus even when no terminal view is mounted.
    // A selection alone cannot reactivate a pane after deactivation.
    fn sync_focus(&mut self) {
        let selected = match self.tab {
            Tab::Jobs | Tab::Activity => None,
            Tab::Terminal(index) => Some(index),
        };
        for (index, slot) in self.ports.iter_mut().enumerate() {
            if let Some(port) = slot {
                port.set_window_focus(self.active, selected, index);
            }
        }
    }

    fn select(&mut self, tab: Tab, tx: &mut Tx) {
        if self.tab == tab || !self.args.permits_terminal() {
            return;
        }
        if let Tab::Terminal(index) = tab
            && index != 0
            && self.ports[index].is_none()
        {
            return;
        }
        if self.tab == Tab::Jobs {
            self.jobs.cancel();
        } else if self.tab == Tab::Activity {
            self.activity.retire_selection();
        }
        self.tab = tab;
        self.sync_focus();
        self.block_repeat = true;
        // Focus and visible content must change in the same frame. A default
        // Rune transition briefly overlays the old form on the live PTY.
        tx.settle();
        tx.blur();
        match tab {
            Tab::Activity => {
                tx.set_title("Shellport - Activity");
                self.activity.close_detail();
            }
            Tab::Terminal(index) => {
                self.last_terminal = index;
                if let Some(port) = self.ports[index].as_mut() {
                    // While hidden the worker kept just the newest image.
                    port.poll();
                    tx.set_title(port.window_title());
                } else if let Some(wake) = self.wake.clone() {
                    self.ports[0] = Some(Shellport::new(self.args.clone(), wake));
                    self.sync_focus();
                    tx.set_title("Shellport");
                }
            }
            Tab::Jobs => {
                tx.set_title("Shellport - Jobs");
                self.open_jobs();
            }
        }
    }

    fn poll(&mut self, tx: &mut Tx) -> bool {
        match self.tab {
            Tab::Activity => {
                // Re-arm every mailbox even if a previous one changed.
                // Leave the newest screen queued until its pane is visible.
                let mut changed = false;
                for port in self.ports.iter_mut().flatten() {
                    changed |= port.poll_activity();
                }
                if changed {
                    tx.instant();
                }
                changed
            }
            Tab::Terminal(_) => self.update(tx, Shellport::poll),
            Tab::Jobs => {
                let changed = self.jobs.poll();
                if changed {
                    tx.instant();
                }
                changed
            }
        }
    }

    // Only local state can set the native title. A remote process may
    // draw a convincing imitation of the picker or a paste prompt.
    fn update<T: Default>(&mut self, tx: &mut Tx, f: impl FnOnce(&mut Shellport) -> T) -> T {
        let Tab::Terminal(index) = self.tab else {
            return T::default();
        };
        let Some(port) = self.ports[index].as_mut() else {
            return T::default();
        };
        let before = port.window_title();
        let live = port.is_live();
        let result = f(port);
        // A key held through login or shell exit belongs to the old
        // surface. Only a fresh press can start typing on the new one.
        if live != port.is_live() {
            self.block_repeat = true;
        }
        if before != port.window_title() {
            tx.set_title(port.window_title());
        }
        result
    }
}

fn setup(state: &mut Window, wake: Waker) {
    state.wake = Some(wake.clone());
    match state.tab {
        Tab::Terminal(index) => state.ports[index] = Some(Shellport::new(state.args.clone(), wake)),
        Tab::Jobs => state.open_jobs(),
        Tab::Activity => (),
    }
    state.sync_focus();
}

fn on_focus(state: &mut Window, active: bool, tx: &mut Tx) {
    if !active {
        state.block_repeat = true;
        state.activity.retire_selection();
    }
    state.active = active;
    state.sync_focus();
    if let Tab::Terminal(_) = state.tab
        && let Some(port) = state.port()
    {
        tx.set_title(port.window_title());
    }
}

fn grid_size(rect: [f32; 4]) -> (u16, u16) {
    // Rune reports logical points even when the drawable is at 2x scale.
    (
        ((rect[2] - 2. * PAD) / CW) as u16,
        ((rect[3] - 2. * PAD) / CH) as u16,
    )
}

fn view(state: &Window, cx: &mut Cx<Window>) -> El {
    let body = match state.tab {
        Tab::Terminal(_) => terminal(
            state.last_terminal,
            state.port().map(Shellport::screen),
            &state.cache,
        ),
        Tab::Jobs => ui::inspector(&state.jobs),
        Tab::Activity => ui::activity::view(state, cx.window_size().0),
    };
    col()
        .w_full()
        .h_full()
        .fill(black())
        // Reuse the whole strip, including its vector paths and labels,
        // while the terminal is scrolling. A resize invalidates the memo.
        .child(rune::memo(
            "tab-bar",
            (
                state.tab,
                state.jobs.reader,
                state.ports.each_ref().map(|p| {
                    p.as_ref()
                        .map(|port| (port.can_close(), port.tab_host(), port.tab_destination()))
                }),
            ),
            || ui::tabs(state, cx),
        ))
        .child(body)
}

fn terminal(
    index: usize,
    screen: Option<shellport::ScreenReader<'_>>,
    cache: &RefCell<Cache>,
) -> El {
    // Give each pane its own layout observation. At the same window
    // size a newly selected terminal may still need a PTY resize.
    let surface = el()
        .key(if index == 0 {
            "pane".into()
        } else {
            format!("pane-{}", index + 1)
        })
        .w_full()
        .h(0.)
        .grow(1.)
        .shrink()
        .px(PAD)
        .py(PAD)
        .fill(black());
    let Some(screen) = screen else {
        return surface;
    };
    let frame = screen.frame();
    let rows = cache.borrow_mut().prepare(frame);
    let mut terminal = grid(frame.cols, CW, CH, rows).color(white());
    if let Some((x, y)) = frame.cursor {
        terminal = terminal
            .grid_caret(x, y)
            .grid_caret_color(Color::srgb_u8(0, 255, 0));
    }
    surface
        .on_layout_tx(|state: &mut Window, rect: [f32; 4], tx: &mut Tx| {
            let (cols, rows) = grid_size(rect);
            if !state.update(tx, |port| port.resize_handle().resize(cols, rows)) {
                tx.live_only();
            }
        })
        .child(terminal)
}

fn keyboard(event: &KeyEvent) -> Option<InputKey> {
    // Rune uses Command for Ctrl shortcuts on Linux. A macOS Command
    // shortcut belongs to the app menu, while Ctrl+C belongs to the shell.
    if event.mods.cmd && (cfg!(target_os = "macos") || !event.mods.ctrl) {
        return None;
    }
    Some(match &event.key {
        Key::Text(t) => InputKey::Text(t.clone()),
        Key::Command(c) if event.mods.ctrl => InputKey::Text(c.to_string()),
        Key::Enter => InputKey::Enter,
        Key::Escape => InputKey::Escape,
        Key::Tab => InputKey::Tab,
        Key::Backspace => InputKey::Backspace,
        Key::Insert => InputKey::Insert,
        Key::Delete => InputKey::Delete,
        Key::Up => InputKey::Up,
        Key::Down => InputKey::Down,
        Key::Left => InputKey::Left,
        Key::Right => InputKey::Right,
        Key::PageUp => InputKey::PageUp,
        Key::PageDown => InputKey::PageDown,
        Key::Home => InputKey::Home,
        Key::End => InputKey::End,
        Key::Function(f) => InputKey::Function(*f),
        _ => return None,
    })
}

fn paste_shortcut(event: &KeyEvent, mac: bool) -> bool {
    let m = event.mods;
    if mac {
        event.is_command('v') && m.cmd && !m.ctrl && !m.alt && !m.shift
    } else {
        m.shift
            && !m.alt
            && !m.logo
            && ((event.is_command('v') && m.ctrl) || (event.key == Key::Insert && !m.ctrl))
    }
}

fn on_key(state: &mut Window, event: &KeyEvent, tx: &mut Tx) -> bool {
    if !state.active {
        return true;
    }
    let m = event.mods;
    // Ctrl-T transposes characters in a shell. Only Ctrl-Shift-T opens a
    // picker on Linux, where Rune maps Ctrl to the command modifier too.
    let new_tab = event.is_command('t')
        && !m.alt
        && if cfg!(target_os = "macos") {
            m.cmd && !m.ctrl && !m.shift
        } else {
            m.ctrl && m.shift && !m.logo
        };
    if new_tab {
        if !tx.key_repeat() {
            state.add_tab(tx);
        }
        return true;
    }
    if m.cmd
        && !m.alt
        && !m.shift
        && (!m.ctrl || !cfg!(target_os = "macos"))
        && let Some(n) = ('0'..='9').find(|&c| event.is_command(c))
    {
        if !tx.key_repeat() {
            state.select(
                match n {
                    '0' => Tab::Activity,
                    '1' => Tab::Terminal(0),
                    '2' => Tab::Jobs,
                    _ => Tab::Terminal(n as usize - '2' as usize),
                },
                tx,
            );
        }
        return true;
    }
    if state.tab == Tab::Activity {
        if !tx.key_repeat() {
            ui::activity::key(state, event, tx);
        }
        return true;
    }
    // Rune owns editing, selection, and paste in the local inspector.
    // No event in this branch can reach the terminal input queue.
    if state.tab == Tab::Jobs {
        tx.instant();
        if event.key == Key::Escape {
            state.jobs.cancel();
        } else if event.key == Key::Function(5)
            || event.is_command('r')
            || (event.key == Key::Enter && !state.jobs.editing())
        {
            if !tx.key_repeat() {
                state.inspect();
            }
        } else {
            return false;
        }
        return true;
    }
    // Require a fresh press to confirm. Holding Ctrl-Y through dismissal
    // must not send a second Ctrl-Y (often yank) to the shell.
    let prompt = state.port().is_some_and(Shellport::paste_prompt_visible);
    // One Enter may dismiss a notice or open a host, never both.
    let local_action = matches!(event.key, Key::Enter | Key::Escape | Key::Function(5))
        && !state.port().is_some_and(Shellport::is_live);
    if tx.key_repeat() && (state.block_repeat || prompt || local_action) {
        return true;
    }
    state.block_repeat = prompt || local_action;
    if prompt && m.ctrl && (m.alt || m.logo) {
        return true;
    }
    if paste_shortcut(event, cfg!(target_os = "macos")) {
        // A root on_paste callback has no attachment identity. Start the
        // read here and return the ticket to its original pane only.
        if !tx.key_repeat()
            && let Some(request) = state.update(tx, Shellport::begin_paste)
        {
            tx.read_clipboard_format(
                "text/plain;charset=utf-8",
                move |state: &mut Window, raw, tx| {
                    let bytes = zeroize::Zeroizing::new(raw.unwrap_or_default());
                    let text = str::from_utf8(&bytes).unwrap_or_default();
                    if !state.update(tx, |port| port.finish_paste(request, text)) {
                        tx.live_only();
                    }
                },
            );
        }
        return true;
    }
    let Some(key) = keyboard(event) else {
        return false;
    };
    if !state.update(tx, |port| {
        port.key(key, m.ctrl, m.alt && !cfg!(target_os = "macos"), m.shift)
    }) {
        tx.live_only();
    }
    true
}

fn main() -> anyhow::Result<()> {
    let Some(args) = Args::read()? else {
        return Ok(());
    };
    // Keep application arguments, including identity paths, out of Rune's
    // tooling parser. Only pass explicit options after the separator.
    let tools = std::env::args_os()
        .skip_while(|arg| arg != "--")
        .skip(1)
        .map(|arg| {
            arg.into_string()
                .map_err(|_| anyhow::anyhow!("invalid Rune argument"))
        })
        .collect::<anyhow::Result<Vec<_>>>()?;
    anyhow::ensure!(
        tools.is_empty() || cfg!(feature = "snapshots"),
        "rebuild with --features snapshots to pass Rune options"
    );
    AppSpec {
        setup: Some(setup),
        poll: Some(|state: &mut Window, _, tx| state.poll(tx)),
        on_key: Some(on_key),
        ..AppSpec::without_init("Shellport", (1096., 700. + ui::BAR), view)
    }
    .with_state(Window::new(args))
    .on_focus(on_focus)
    .titlebar(rune::Titlebar::new(ui::BAR))
    .args(tools)
    // The first repaint can be a blank PTY, before the program writes.
    // Headless --settle drives poll and layout while we wait for content.
    .settle_ready(std::time::Duration::from_secs(6), |window| {
        match window.tab {
            Tab::Terminal(_) => window.port().is_some_and(Shellport::ready_to_capture),
            Tab::Jobs => window.jobs.ready(),
            Tab::Activity => true,
        }
    })
    .run();
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;
    use clap::Parser;
    use rune::{Env, Runtime};

    fn window(args: &[&str]) -> Runtime<Window> {
        let state = Window::new(Args::parse_from(args));
        let env = Env {
            system_dark: true,
            scale: 2.,
        };
        let mut rt = Runtime::new(state, view, (1096., 700. + ui::BAR), env);
        rt.on_key = Some(on_key);
        rt.hooks.on_focus = Some(on_focus);
        rt.window_focus(true);
        rt.frame(0.);
        rt
    }

    fn click(rt: &mut Runtime<Window>, key: &str) {
        let (x, y) = rt.find(key).unwrap();
        rt.pointer_down(x, y);
        rt.pointer_up(x, y);
        rt.frame(1. / 60.);
    }

    fn command(rt: &mut Runtime<Window>, key: char) {
        let mut mods = rune::Mods::CMD;
        if !cfg!(target_os = "macos") {
            mods.ctrl = true;
            mods.shift = key == 't';
        }
        rt.key(KeyEvent {
            key: Key::Command(key),
            mods,
        });
        rt.frame(1. / 60.);
    }

    #[test]
    fn window_controls_never_overlap_either_end_of_the_strip() {
        for scale in [1., 2.] {
            let mut rt = window(&["shellport"]);
            rt.set_viewport((1096., 700. + ui::BAR), scale);
            // Simulate both sides, including a switch to full screen.
            for (left, right) in [(76., 0.), (0., 0.), (0., 82.), (94., 0.)] {
                rt.set_chrome_insets(rune::ChromeInsets::new(left, right, ui::BAR));
                rt.frame(1. / 60.);
                let [x, _, _, _] = rt.presented("Terminal").unwrap().0;
                let [end, _, width, _] = rt.presented("new-tab").unwrap().0;
                assert!(
                    x >= left && end + width <= 1096. - right,
                    "controls {left}/{right}, first tab at {x}, new tab at {end} with width {width}"
                );
                if left == 0. {
                    assert_eq!(x, 0.);
                }
                assert_eq!(grid_size(rt.presented("pane").unwrap().0), (120, 36));
            }
        }
    }

    #[test]
    fn tab_shoulders_and_selected_fill_meet_the_pane() {
        use rune::render::cpu_boot::{CpuPainter, Scene, Target};
        let mut rt = window(&["shellport"]);
        let (w, h) = (640, 220);
        rt.set_viewport((w as f32, h as f32), 1.);
        rt.frame(0.);
        rt.settle_all();
        rt.frame(0.);
        let mut painter = CpuPainter::new(1);
        let mut pixels = vec![0; (w * h * 4) as usize];
        for (active, other) in [("Terminal", "Jobs"), ("Jobs", "Terminal")] {
            let (x, y) = rt.find(active).unwrap();
            rt.pointer_move(x, y);
            rt.frame(1. / 60.);
            painter.fill_masks(&mut rt.text.atlas);
            let scene = Scene::new(&rt.instances, &rt.text.atlas, &rt.images, (w, h), [0.; 4])
                .srgb_blend(true)
                .spatial_nodes(rt.spatial_nodes());
            painter
                .paint(&scene, &mut Target::new(&mut pixels, w, h))
                .unwrap();
            let shade = |x: u32, y: u32| pixels[((y * w + x) * 4) as usize];
            let left = rt.presented(active).unwrap().0[0] as u32;
            let idle = rt.presented(other).unwrap().0[0] as u32;
            // Sample clear of the title and shortcut. The upper corner is
            // cut away, the panel below the sloping edge is solid black.
            assert!(shade(left + 8, 8) > 0);
            assert_eq!(shade(left + 8, 34), 0);
            assert_eq!(shade(left + 64, 18), 0);
            assert_eq!(shade(left + 64, ui::BAR as u32), 0);
            assert!((32..80).contains(&shade(idle + 64, 18)));
            click(&mut rt, other);
        }
    }

    #[test]
    fn tab_labels_refresh_without_rekeying_the_strip() {
        let mut rt = window(&["shellport"]);
        // Use conflicting account arguments so resolution stops before
        // DNS. This test drives only the local connecting view.
        let pane = |target: &str| {
            Shellport::new(
                Args::parse_from(["shellport", "-l", "local", target]),
                Arc::new(|| {}),
            )
        };
        let label = |rt: &Runtime<Window>, key: &str| {
            rt.elements()
                .into_iter()
                .find(|e| e.key.as_deref() == Some(key))
                .unwrap()
                .label
                .unwrap()
        };
        rt.state.ports[0] = Some(pane("user@dev.tail123.ts.net"));
        rt.state.ports[1] = Some(pane("user@dev.tail456.ts.net"));
        rt.invalidate();
        rt.frame(0.);
        assert_eq!(label(&rt, "Terminal"), "dev.tail123.ts.net");
        assert_eq!(label(&rt, "Terminal 2"), "dev.tail456.ts.net");

        // The slots, selected index, and close buttons haven't changed.
        // The host alone must invalidate Rune's memoized tab strip.
        let long = "a-very-long-hostname-with-a-distinct-suffix-02";
        rt.state.ports[0] = Some(pane(&format!("user@{long}.tail123.ts.net")));
        rt.invalidate();
        rt.frame(0.);
        assert_eq!(label(&rt, "Terminal"), long);
        assert_eq!(label(&rt, "Terminal 2"), "dev");
        rt.set_viewport((500., 220.), 2.);
        rt.frame(1. / 60.);
        let [x, _, w, _] = rt.presented("Terminal").unwrap().0;
        let title = rt
            .elements()
            .into_iter()
            .find(|e| e.text.as_deref() == Some(long))
            .unwrap();
        assert!(title.rect[0] >= x && title.rect[0] + title.rect[2] <= x + w);
        assert!(title.rect[3] <= ui::BAR);
        click(&mut rt, "Terminal 2");
        assert_eq!(rt.state.tab, Tab::Terminal(1));
    }

    #[test]
    fn selecting_a_terminal_while_blurred_cannot_grant_input() {
        let mut rt = window(&["shellport", "--tailscale", "/nonexistent"]);
        setup(&mut rt.state, Arc::new(|| {}));
        rt.invalidate();
        rt.frame(0.);
        rt.window_focus(true);
        click(&mut rt, "Jobs");
        rt.window_focus(false);
        click(&mut rt, "Terminal");
        assert_eq!(rt.state.tab, Tab::Terminal(0));
        assert!(!rt.window_focused());
        // Probe the pane itself, independently of native key delivery.
        let address = |rt: &mut Runtime<Window>| {
            rt.state.ports[0]
                .as_mut()
                .unwrap()
                .key(InputKey::Text("l".into()), true, false, false)
        };
        assert!(!address(&mut rt));
        rt.window_focus(true);
        assert!(address(&mut rt));
    }

    #[test]
    fn new_tabs_have_stable_shortcuts_and_independent_pickers() {
        let mut rt = window(&["shellport", "--tailscale", "/nonexistent"]);
        setup(&mut rt.state, Arc::new(|| {}));
        rt.invalidate();
        rt.frame(0.);
        click(&mut rt, "new-tab");
        assert_eq!(rt.state.tab, Tab::Terminal(1));
        assert!(rt.find("pane-2").is_some());
        command(&mut rt, 't');
        assert_eq!(rt.state.tab, Tab::Terminal(2));
        click(&mut rt, "close-2");
        assert_eq!(rt.state.tab, Tab::Terminal(2));
        assert!(rt.find("Terminal 2").is_none());
        command(&mut rt, '2');
        assert_eq!(rt.state.tab, Tab::Jobs);
        command(&mut rt, '4');
        assert_eq!(rt.state.tab, Tab::Terminal(2));
        click(&mut rt, "close-3");
        assert_eq!(rt.state.tab, Tab::Terminal(0));
        assert!(rt.find("Terminal 3").is_none());
    }

    #[test]
    fn tabs_switch_locally_without_taking_rows_from_the_initial_grid() {
        let mut rt = window(&["shellport"]);
        assert_eq!(grid_size(rt.presented("pane").unwrap().0), (120, 36));
        click(&mut rt, "Jobs");
        assert!(rt.state.tab == Tab::Jobs);
        assert_eq!(rt.presented("inspector").unwrap().1, 1.);
        assert!(rt.find("pane").is_none());
        assert!(rt.find("Inspect job").is_some());
        click(&mut rt, "Terminal");
        assert!(rt.state.tab == Tab::Terminal(0));
        assert_eq!(rt.presented("pane").unwrap().1, 1.);
        assert!(rt.find("inspector").is_none());
        assert_eq!(grid_size(rt.presented("pane").unwrap().0), (120, 36));
    }

    #[test]
    fn holding_enter_cannot_dismiss_a_local_notice() {
        let mut rt = window(&["shellport", "--tailscale", "/nonexistent"]);
        let (tx, rx) = std::sync::mpsc::channel();
        setup(
            &mut rt.state,
            Arc::new(move || {
                let _ = tx.send(());
            }),
        );
        rx.recv_timeout(std::time::Duration::from_secs(5)).unwrap();
        let port = rt.state.ports[0].as_mut().unwrap();
        assert!(port.poll());
        assert_eq!(port.window_title(), "Shellport - Local notice");
        rt.invalidate();
        rt.frame(0.);
        rt.repeat_key(KeyEvent {
            key: Key::Enter,
            mods: Default::default(),
        });
        rt.frame(0.);
        assert_eq!(
            rt.state.port().unwrap().window_title(),
            "Shellport - Local notice"
        );
    }

    #[test]
    fn restricted_window_has_no_terminal_or_owner_actions() {
        let mut rt = window(&["shellport", "--status", &"01".repeat(16), "host"]);
        rt.set_chrome_insets(rune::ChromeInsets::new(78., 0., ui::BAR));
        rt.frame(1. / 60.);
        assert!(rt.presented("Jobs").unwrap().0[0] >= 78.);
        assert!(rt.find("new-tab").is_none());
        command(&mut rt, 't');
        command(&mut rt, '1');
        command(&mut rt, '0');
        assert!(rt.find("Activity").is_none());
        assert!(rt.state.ports.iter().all(Option::is_none));
        assert!(rt.state.tab == Tab::Jobs);
        assert!(rt.state.args.target().is_none());
        assert!(rt.find("Terminal").is_none());
        assert!(rt.find("Inspect job").is_none());
        assert!(rt.find("Check status").is_some());
    }

    fn press(rt: &mut Runtime<Window>, key: Key) {
        rt.key(KeyEvent {
            key,
            mods: Default::default(),
        });
        rt.frame(1. / 60.);
    }

    fn shows(rt: &Runtime<Window>, text: &str) -> bool {
        rt.elements()
            .iter()
            .any(|e| e.text.as_deref() == Some(text))
    }

    #[test]
    fn activity_does_not_mix_demo_data_with_local_panes() {
        let mut rt = window(&["shellport"]);
        command(&mut rt, '0');
        assert_eq!(rt.state.tab, Tab::Activity);
        assert!(rt.find("item-0").is_none());
        assert!(!shows(&rt, "Demo data"));
        command(&mut rt, '2');
        assert_eq!(rt.state.tab, Tab::Jobs);
        assert!(Args::try_parse_from(["shellport", "--activity-demo", "example"]).is_err());
    }

    #[test]
    fn activity_explains_the_failed_step_and_retains_the_previous_log() {
        let mut rt = window(&["shellport", "--activity-demo"]);
        assert!(rt.state.ports.iter().all(Option::is_none));
        for value in [
            "04 / 13",
            "Clippy",
            "07 / 09",
            "Link",
            "12 / 12",
            "Verify",
            "Question",
            "Permission",
            "68%",
            "Failed",
            "Succeeded",
        ] {
            assert!(shows(&rt, value), "missing {value}");
        }
        click(&mut rt, "filter-4");
        for i in 0..6 {
            assert_eq!(
                rt.find(&format!("item-{i}")).is_some(),
                matches!(i, 0 | 2 | 4)
            );
        }
        click(&mut rt, "item-2");
        assert!(shows(&rt, "Failed   /   Exit 1"));
        assert!(shows(
            &rt,
            "ld: firmware exceeds the flash region by 4096 bytes"
        ));
        assert!(shows(&rt, "Skipped"));
        click(&mut rt, "step-6");
        assert!(shows(&rt, "Compile completed successfully."));
        press(&mut rt, Key::Down);
        assert!(shows(&rt, "07 / 09"));
        press(&mut rt, Key::Escape);
        assert!(rt.find("item-1").is_none());
        assert!(rt.find("item-2").is_some());
    }

    #[test]
    fn activity_reentry_requires_a_fresh_selection() {
        let mut rt = window(&["shellport", "--activity-demo"]);
        press(&mut rt, Key::Down);
        command(&mut rt, '2');
        command(&mut rt, '0');
        press(&mut rt, Key::Enter);
        assert!(rt.find("filter-0").is_some(), "stale row was opened");
        press(&mut rt, Key::Down);
        press(&mut rt, Key::Enter);
        assert!(rt.find("step-4").is_some());
    }

    #[test]
    fn activity_blur_retires_the_keyboard_selection() {
        let mut rt = window(&["shellport", "--activity-demo"]);
        press(&mut rt, Key::Down);
        rt.window_focus(false);
        rt.window_focus(true);
        press(&mut rt, Key::Enter);
        assert!(rt.find("filter-0").is_some());
    }

    #[test]
    fn activity_keyboard_navigation_works_at_compact_width() {
        let mut rt = window(&["shellport", "--activity-demo"]);
        rt.set_viewport((555., 736.), 2.);
        rt.frame(0.);
        assert!(shows(&rt, "sjc1   Workflow   step 7 of 9, Link"));
        press(&mut rt, Key::Left);
        assert!(rt.find("item-1").is_none());
        press(&mut rt, Key::Right);
        press(&mut rt, Key::Down);
        press(&mut rt, Key::Down);
        press(&mut rt, Key::Enter);
        assert!(shows(&rt, "07 / 09"));
        press(&mut rt, Key::Up);
        assert!(shows(&rt, "06 / 09"));
    }

    #[test]
    fn geometry_uses_logical_points_and_only_whole_cells() {
        assert_eq!(grid_size([0., 0., 1096., 700.]), (120, 36));
        assert_eq!(grid_size([0., 0., 1346. / 2., 564. / 2.]), (73, 14));
        assert_eq!(grid_size([0., 0., 1095., 699.]), (119, 35));
        assert_eq!(grid_size([0.; 4]), (0, 0));
    }

    #[test]
    fn paste_shortcuts_leave_terminal_ctrl_v_alone() {
        let mut ev = KeyEvent {
            key: Key::Command('v'),
            mods: rune::Mods::CMD,
        };
        assert!(paste_shortcut(&ev, true));
        ev.mods.ctrl = true;
        assert!(!paste_shortcut(&ev, true));
        assert!(!paste_shortcut(&ev, false));
        ev.mods.shift = true;
        assert!(paste_shortcut(&ev, false));
        ev.mods.alt = true;
        assert!(!paste_shortcut(&ev, false));
    }

    #[test]
    fn cursor_motion_keeps_layout_and_scroll_reuses_moved_rows() {
        let mut cache = Cache::default();
        let row = |s: &str| {
            Arc::new(Row {
                text: s.into(),
                ..Default::default()
            })
        };
        let mut frame = Frame {
            cols: 3,
            rows: vec![row("one"), row("two"), row("end")],
            cursor: None,
        };
        let original = cache.prepare(&frame);
        frame.cursor = Some((1, 0));
        let same = cache.prepare(&frame);
        assert!(same.iter().zip(&original).all(|(x, y)| Rc::ptr_eq(x, y)));
        frame.rows.rotate_left(1);
        frame.rows[2] = row("new");
        let moved = cache.prepare(&frame);
        assert!(Rc::ptr_eq(&original[1], &moved[0]));
        assert!(Rc::ptr_eq(&original[2], &moved[1]));
        assert!(!Rc::ptr_eq(&original[0], &moved[2]));
    }
}
