//! Shellport's Rune frontend. The terminal is one fixed grid, the cursor
//! an independent block. The same `Rc<GridRow>` keeps Rune's layout and
//! (when the atlas and clip allow it) cached drawing instances alive.

mod alerts;
mod paint;
mod ui;
mod workspace;

use paint::Cache;
use rune::{AppSpec, Color, Cx, El, Key, KeyEvent, Tx, Waker, col};
use shellport::{Args, Key as InputKey, Shellport};
use std::cell::RefCell;
use workspace::{Metrics, Split};

fn black() -> Color {
    Color::srgb_u8(0, 0, 0)
}

// Cmd-1 and Cmd-2 stay pinned to the original terminal and Jobs. Extra
// panes get stable slots on Cmd-3 through Cmd-9, even across a close.
const TERMINALS: usize = 8;

struct Window {
    args: Args,
    wake: Option<Waker>,
    ports: [Option<Shellport>; TERMINALS],
    last_terminal: usize,
    caches: [RefCell<Cache>; TERMINALS],
    metrics: Metrics,
    rects: [[f32; 4]; TERMINALS],
    split: Option<Split>,
    tools: ui::tools::Tools,
    output: Option<ui::output::Panel>,
    #[cfg(feature = "network")]
    network: Option<ui::network::Panel>,
    block_repeat: bool,
    active: bool,
    jobs: ui::Jobs,
    review_layout: Option<ui::ReviewLayout>,
    alerts: alerts::Alerts,
    activity: ui::activity::Board,
    tab: Tab,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
enum Tab {
    Terminal(usize),
    Jobs,
    Activity,
    Output,
    #[cfg(feature = "network")]
    Network,
}

impl Tab {
    fn shortcut(self) -> usize {
        match self {
            Self::Terminal(0) => 1,
            Self::Jobs => 2,
            Self::Activity => 0,
            Self::Output => 10,
            #[cfg(feature = "network")]
            Self::Network => 11,
            Self::Terminal(n) => n + 2,
        }
    }
}

impl Window {
    fn new(mut args: Args) -> Self {
        #[cfg(feature = "network")]
        let network = args.take_network().map(ui::network::Panel::new);
        let observer = args.take_observer();
        let standalone = observer.is_some() && !args.permits_terminal();
        let split = (observer.is_some() && !standalone).then_some(Split::beside(Tab::Output));
        let inspection = args.take_inspection();
        let tab = if standalone {
            Tab::Output
        } else if args.activity_demo {
            Tab::Activity
        } else if inspection.is_some() && args.target().is_none() {
            Tab::Jobs
        } else {
            Tab::Terminal(0)
        };
        #[cfg(feature = "network")]
        let (tab, split) = if network.is_none() {
            (tab, split)
        } else if args.permits_terminal() {
            (Tab::Terminal(0), Some(Split::beside(Tab::Network)))
        } else {
            (Tab::Network, None)
        };
        Self {
            activity: ui::activity::Board::new(args.activity_demo),
            args,
            wake: None,
            ports: std::array::from_fn(|_| None),
            last_terminal: 0,
            caches: std::array::from_fn(|_| RefCell::default()),
            metrics: Metrics::default(),
            rects: [[0.; 4]; TERMINALS],
            split,
            tools: ui::tools::Tools::default(),
            output: observer.map(ui::output::Panel::new),
            #[cfg(feature = "network")]
            network,
            block_repeat: false,
            active: false,
            jobs: ui::Jobs::new(inspection),
            review_layout: None,
            alerts: alerts::Alerts::default(),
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
        if self
            .split
            .is_some_and(|split| split.panes.contains(&Tab::Terminal(index)))
        {
            self.split = None;
        }
        self.ports[index] = None;
        self.rects[index] = [0.; 4];
        self.caches[index].take();
        tx.settle();
    }

    // The native window owns focus even when no terminal view is mounted.
    // A selection alone cannot reactivate a pane after deactivation.
    fn sync_focus(&mut self) {
        self.jobs.leave_review();
        if let Some(panel) = &mut self.output {
            panel.focus(self.active && self.tab == Tab::Output && !self.tools.modal());
        }
        #[cfg(feature = "network")]
        if let Some(panel) = &mut self.network {
            panel.focus(self.active && self.tab == Tab::Network && !self.tools.modal());
        }
        let selected = match self.tab {
            Tab::Terminal(index) => Some(index),
            _ => None,
        };
        for (index, slot) in self.ports.iter_mut().enumerate() {
            if let Some(port) = slot {
                port.set_window_focus(self.active && !self.tools.modal(), selected, index);
            }
        }
    }

    fn select(&mut self, tab: Tab, tx: &mut Tx) {
        #[cfg(feature = "network")]
        if tab == Tab::Network && self.network.is_none() {
            return;
        }
        if self.tab == tab
            || !self.args.permits_terminal()
            || (tab == Tab::Output && self.output.is_none())
        {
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
        self.tools.clear();
        self.tab = tab;
        self.sync_focus();
        self.block_repeat = true;
        // Focus and visible content must change in the same frame. A default
        // Rune transition briefly overlays the old form on the live PTY.
        tx.settle();
        tx.blur();
        match tab {
            #[cfg(feature = "network")]
            Tab::Network => tx.set_title("Shellport - Network"),
            Tab::Output => tx.set_title("Shellport - Read-only output"),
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
        // Re-arm activity on *every* worker, but only decode visible screens.
        // A hidden worker holds at most one complete, validated repaint.
        let split = self.visible_split();
        let mut changed = false;
        for index in 0..TERMINALS {
            let tab = Tab::Terminal(index);
            if self.tab == tab {
                changed |= self.update(tx, Shellport::poll);
            } else if let Some(port) = self.ports[index].as_mut() {
                changed |= if split.is_some_and(|pair| pair.panes.contains(&tab)) {
                    port.poll()
                } else {
                    port.poll_activity()
                };
            }
        }
        if self.tab == Tab::Jobs {
            changed |= self.jobs.poll();
            changed |= self.jobs.arm_review(tx);
        }
        if let Some(output) = self.output.as_mut() {
            changed |= output.poll();
        }
        #[cfg(feature = "network")]
        if let Some(panel) = &mut self.network {
            changed |= panel.poll();
        }
        changed |= ui::activity::refresh(self);
        let (job_changed, submitted) = self.jobs.poll_local(self.wake.as_ref());
        changed |= job_changed;
        changed |= self.alerts.poll(self.active, submitted);
        changed |= self.tools.refresh_review();
        if changed {
            tx.instant();
        }
        changed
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
        if live && !port.is_live() && self.tools.reviewing() {
            self.tools.clear();
            self.sync_focus();
            tx.settle();
        }
        result
    }
}

fn setup(state: &mut Window, wake: Waker) {
    state.wake = Some(wake.clone());
    if state.args.permits_terminal() && !state.args.activity_demo {
        state.alerts.setup(wake.clone());
    }
    match state.tab {
        Tab::Terminal(index) => {
            state.ports[index] = Some(Shellport::new(state.args.clone(), wake.clone()))
        }
        Tab::Jobs => state.open_jobs(),
        Tab::Activity | Tab::Output => (),
        #[cfg(feature = "network")]
        Tab::Network => (),
    }
    // First reserve the requested terminal, even if DNS is still pending.
    if let Some(output) = state.output.as_mut() {
        output.start(wake);
    }
    state.sync_focus();
}

fn on_focus(state: &mut Window, active: bool, tx: &mut Tx) {
    state.alerts.focus(active);
    if !active {
        state.block_repeat = true;
        state.activity.retire_selection();
        state.tools.clear();
    }
    state.active = active;
    state.sync_focus();
    if let Tab::Terminal(_) = state.tab
        && let Some(port) = state.port()
    {
        tx.set_title(port.window_title());
    }
}

fn view(state: &Window, cx: &mut Cx<Window>) -> El {
    let body = state.body(cx.window_size());
    let mut root = col().w_full().h_full().fill(black()).instant_changes();
    if state.tools.reviewing() {
        root = root.child(ui::tools::review_bar(state, cx));
    } else {
        // The chrome changes much less frequently than the visible grids.
        let flags = std::array::from_fn::<_, TERMINALS, _>(|i| {
            ui::activity::flagged(state, Tab::Terminal(i))
        });
        root = root.child(rune::memo(
            "tab-bar",
            (
                state.tab,
                state.jobs.reader,
                flags,
                ui::activity::count(state),
                [
                    ui::activity::flagged(state, Tab::Output),
                    ui::activity::flagged(state, Tab::Jobs),
                    #[cfg(feature = "network")]
                    ui::activity::flagged(state, Tab::Network),
                ],
                state.ports.each_ref().map(|p| {
                    p.as_ref().map(|port| {
                        (
                            port.can_close(),
                            port.tab_host(),
                            port.tab_destination(),
                            port.scrollback_target(),
                            port.scrollback_offset(),
                        )
                    })
                }),
            ),
            || ui::tabs(state, cx),
        ));
    }
    root = root.child(body);
    if let Some(palette) = ui::tools::palette(state, cx.window_size()) {
        root = root.child(palette);
    }
    root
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
    if ui::tools::key(state, event, tx) {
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
    if state.tab == Tab::Output {
        if event.is_command('c') || event.is_command('a') {
            return false;
        }
        ui::output::key(state, event, tx);
        return true;
    }
    #[cfg(feature = "network")]
    if state.tab == Tab::Network {
        // Selecting a service or pressing Enter cannot approve its request.
        ui::network::key(event, tx);
        return true;
    }
    // Rune owns editing, selection, and paste in the local inspector.
    // No event in this branch can reach the terminal input queue.
    if state.tab == Tab::Jobs {
        tx.instant();
        if !state.jobs.inspecting() {
            if event.key == Key::Escape {
                state.jobs.dismiss_preview();
                return true;
            }
            return false;
        }
        if event.key == Key::Escape {
            state.jobs.cancel();
        } else if event.key == Key::Function(5)
            || event.is_command('r')
            || (event.key == Key::Enter && !state.jobs.editing())
        {
            if state.can_review(Tab::Jobs) && !tx.key_repeat() {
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
    let local_action = (matches!(event.key, Key::Enter | Key::Escape | Key::Function(5))
        && !state.port().is_some_and(Shellport::is_live))
        || (event.key == Key::Escape && state.port().is_some_and(|p| p.scrollback_target() > 0));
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
            Tab::Output => window.output.as_ref().is_some_and(ui::output::Panel::ready),
            #[cfg(feature = "network")]
            Tab::Network => true,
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
    use shellport::{Frame, Row};
    use std::{rc::Rc, sync::Arc};

    fn grid_size(rect: [f32; 4]) -> (u16, u16) {
        Metrics::default().grid_size(rect)
    }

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
    fn command_draft_requires_a_fresh_choice_and_never_submits_on_enter() {
        let mut rt = window(&["shellport"]);
        rt.state.wake = Some(Arc::new(|| {}));
        click(&mut rt, "Jobs");
        let (x, y) = rt.find("New job").unwrap();
        rt.pointer_down(x, y);
        rt.frame(1. / 60.);
        rt.window_focus(false);
        rt.frame(1. / 60.);
        rt.window_focus(true);
        rt.frame(1. / 60.);
        rt.pointer_up(x, y);
        rt.frame(1. / 60.);
        assert!(rt.state.jobs.inspecting());
        click(&mut rt, "New job");
        click(&mut rt, "Add argument");
        assert!(rt.find("draft-Argument 1").is_some());
        press(&mut rt, Key::Enter);
        assert!(rt.find("Review job").is_some());
        assert!(rt.find("Run once").is_none());
        assert!(rt.state.jobs.editing());
        click(&mut rt, "Remove last");
        assert!(rt.find("draft-Argument 1").is_none());
        click(&mut rt, "Inspect");
        assert!(rt.find("Inspect job").is_some());
    }

    #[test]
    fn a_held_inspection_cannot_cross_focus_intervals() {
        let mut rt = window(&["shellport"]);
        click(&mut rt, "Jobs");
        // A fresh click on the empty form produces a local error. No
        // request can reach a remote listener in this test.
        rt.state.wake = Some(Arc::new(|| {}));
        let (x, y) = rt.find("Inspect job").unwrap();
        rt.pointer_down(x, y);
        rt.frame(1. / 60.);
        rt.window_focus(false);
        rt.frame(1. / 60.);
        rt.window_focus(true);
        rt.frame(1. / 60.);
        rt.pointer_up(x, y);
        rt.frame(1. / 60.);
        assert!(rt.state.jobs.editing());
        click(&mut rt, "Inspect job");
        assert!(!rt.state.jobs.editing());
        assert!(rt.find("error").is_some());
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
        assert!(shows(&rt, "Status only"));
        for key in ["New job", "Workflows", "Journal", "Run once"] {
            assert!(rt.find(key).is_none());
        }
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

    fn picker() -> Runtime<Window> {
        let mut rt = window(&["shellport", "--tailscale", "/nonexistent"]);
        setup(&mut rt.state, Arc::new(|| {}));
        rt.invalidate();
        rt.frame(0.);
        rt
    }

    fn shortcut(rt: &mut Runtime<Window>, key: char) {
        let mut mods = rune::Mods::CMD;
        if !cfg!(target_os = "macos") {
            mods.ctrl = true;
            mods.shift = true;
        }
        rt.key(KeyEvent {
            key: Key::Command(key),
            mods,
        });
        rt.frame(1. / 60.);
    }

    fn can_edit(rt: &mut Runtime<Window>, index: usize) -> bool {
        rt.state.ports[index]
            .as_mut()
            .unwrap()
            .key(InputKey::Text("l".into()), true, false, false)
    }

    #[test]
    fn split_tracks_one_focus_and_two_independent_rectangles() {
        let mut rt = picker();
        shortcut(&mut rt, 'd');
        assert_eq!(rt.state.tab, Tab::Terminal(1));
        assert!(!can_edit(&mut rt, 0));
        assert!(can_edit(&mut rt, 1));
        let left = rt.presented("pane").unwrap().0;
        let right = rt.presented("pane-2").unwrap().0;
        assert!(left[2] > 400. && left[0] + left[2] < right[0]);
        let (x, y) = rt.find("divider").unwrap();
        rt.pointer_down(x, y);
        rt.pointer_move(x + 75., y);
        rt.pointer_up(x + 75., y);
        rt.frame(1. / 60.);
        assert!(rt.presented("pane").unwrap().0[2] > left[2]);
        shortcut(&mut rt, ']');
        assert_eq!(rt.state.tab, Tab::Terminal(0));
        assert!(!can_edit(&mut rt, 1));
        assert!(can_edit(&mut rt, 0));
        click(&mut rt, "Jobs");
        assert!(rt.find("divider").is_none());
        command(&mut rt, '1');
        click(&mut rt, "expand-1");
        assert!(rt.state.split.is_none());
        assert!(rt.state.ports[1].is_some());
        assert_eq!(rt.presented("pane").unwrap().0[2], 1096.);
    }

    #[test]
    fn split_menu_uses_the_pane_number_even_when_jobs_owns_shortcut_two() {
        let mut rt = picker();
        shortcut(&mut rt, 'd');
        assert!(shows(&rt, "Terminal 2"));
        command(&mut rt, '1');
        click(&mut rt, "expand-1");
        shortcut(&mut rt, 'k');
        press(&mut rt, Key::Text("split with terminal".into()));
        assert!(shows(&rt, "Terminal 2"));
        assert!(!shows(&rt, "Tab 3"));
        press(&mut rt, Key::Enter);
        assert_eq!(
            rt.state.visible_split().unwrap().panes,
            [Tab::Terminal(0), Tab::Terminal(1)]
        );
        command(&mut rt, '3');
        assert_eq!(rt.state.tab, Tab::Terminal(1));
    }

    #[test]
    fn menu_filters_local_actions_and_blur_discards_the_query() {
        let mut rt = picker();
        click(&mut rt, "actions");
        assert!(rt.find("palette").is_some());
        assert!(!can_edit(&mut rt, 0));
        press(&mut rt, Key::Text("split below".into()));
        assert!(shows(&rt, "Split below"));
        press(&mut rt, Key::Enter);
        assert!(rt.state.visible_split().unwrap().stacked);
        assert!(rt.presented("pane").unwrap().0[1] < rt.presented("pane-2").unwrap().0[1]);
        shortcut(&mut rt, 'k');
        press(&mut rt, Key::Text("new terminal".into()));
        rt.window_focus(false);
        rt.window_focus(true);
        rt.frame(0.);
        assert!(!rt.state.tools.modal());
        assert!(rt.state.ports[2].is_none());
    }

    #[test]
    fn review_blocks_input_and_zoom_recomputes_geometry_in_place() {
        let mut rt = picker();
        let rect = rt.presented("pane").unwrap().0;
        shortcut(&mut rt, 'f');
        assert!(rt.state.tools.reviewing());
        press(&mut rt, Key::Text("shellport".into()));
        assert!(!can_edit(&mut rt, 0));
        press(&mut rt, Key::Escape);
        assert!(!rt.state.tools.modal());
        assert!(can_edit(&mut rt, 0));
        shortcut(&mut rt, '=');
        assert_eq!(rt.presented("pane").unwrap().0, rect);
        assert_eq!(rt.state.metrics.grid_size(rect), (108, 34));
        let (x, y) = rt.find("pane").unwrap();
        rt.pointer_down(x, y);
        rt.pointer_move(x + 60., y);
        rt.pointer_up(x + 60., y);
        rt.frame(0.);
        assert!(rt.state.tools.reviewing());
        assert!(!rt.state.ports[0].as_mut().unwrap().key(
            InputKey::Text("x".into()),
            false,
            false,
            false
        ));
        click(&mut rt, "review-Done");
        assert!(rt.state.ports[0].as_mut().unwrap().key(
            InputKey::Text("x".into()),
            false,
            false,
            false
        ));
    }

    #[test]
    fn standalone_output_never_gains_tabs_or_actions() {
        let mut rt = window(&[
            "shellport",
            "-i",
            "observer",
            "--observe",
            &"03".repeat(16),
            "local",
        ]);
        for c in ['k', 'd', 't', '1', '2', '0', 'f'] {
            shortcut(&mut rt, c);
        }
        command(&mut rt, '1');
        assert_eq!(rt.state.tab, Tab::Output);
        assert!(rt.state.ports.iter().all(Option::is_none));
        for key in [
            "actions", "new-tab", "Terminal", "Activity", "Jobs", "divider",
        ] {
            assert!(rt.find(key).is_none());
        }
        assert!(rt.find("Stdout").is_some());
        assert!(rt.find("Stderr").is_some());
    }

    #[cfg(feature = "network")]
    fn network_window(paired: bool) -> Runtime<Window> {
        let mut args = vec!["shellport"];
        if paired {
            args.push("localhost:51821");
        }
        args.extend([
            "--network",
            "alice@127.0.0.1:51822",
            "--network-dir",
            "/nonexistent/network",
            "--network-identity",
            "/nonexistent/key",
            "--name",
            "preview",
            "-L",
            "127.0.0.1:0:127.0.0.1:3000",
        ]);
        // Give button callbacks a wake handle. Skip setup to avoid
        // launching the adjacent terminal in this layout test.
        let mut rt = window(&args);
        rt.state.wake = Some(Arc::new(|| {}));
        rt
    }

    #[cfg(feature = "network")]
    #[test]
    fn standalone_service_requires_a_click_and_has_no_login_surface() {
        let mut rt = network_window(false);
        assert!(shows(&rt, "alice@127.0.0.1:51822"));
        assert!(shows(&rt, "127.0.0.1:3000"));
        for key in ['t', 'd', 'k'] {
            shortcut(&mut rt, key);
        }
        for key in ['0', '1', '2'] {
            command(&mut rt, key);
        }
        press(&mut rt, Key::Enter);
        assert_eq!(rt.state.tab, Tab::Network);
        assert!(rt.state.ports.iter().all(Option::is_none));
        for key in [
            "Terminal", "Jobs", "Activity", "new-tab", "actions", "palette",
        ] {
            assert!(rt.find(key).is_none());
        }
        assert_eq!(rt.state.network.as_ref().unwrap().description(), "Review");
        click(&mut rt, "30 s");
        assert_eq!(rt.state.network.as_ref().unwrap().description(), "Review");
        click(&mut rt, "Listen here");
        assert_ne!(rt.state.network.as_ref().unwrap().description(), "Review");
        assert!(shows(&rt, "30 seconds"));
        assert!(rt.find("90 s").is_none());
        assert!(rt.find("Decline").is_none());
        assert!(rt.find("Listen here").is_none());
    }

    #[cfg(feature = "network")]
    #[test]
    fn declining_retires_the_offer_across_tab_changes() {
        let mut rt = network_window(true);
        click(&mut rt, "Network");
        click(&mut rt, "30 s");
        click(&mut rt, "90 s");
        click(&mut rt, "Decline");
        command(&mut rt, '0');
        click(&mut rt, "activity-network");
        press(&mut rt, Key::Enter);
        assert_eq!(rt.state.tab, Tab::Network);
        assert_eq!(rt.state.network.as_ref().unwrap().description(), "Declined");
        assert!(shows(&rt, "No service was started."));
        for key in ["Listen here", "Decline", "30 s", "90 s", "Stop"] {
            assert!(rt.find(key).is_none());
        }
        assert!(rt.state.args.clone().take_network().is_none());
    }

    #[cfg(feature = "network")]
    #[test]
    fn short_offer_exposes_only_the_exact_operation_and_ceiling() {
        let mut rt = window(&[
            "shellport",
            "--network",
            "alice@127.0.0.1:51822",
            "--network-dir",
            "/nonexistent/network",
            "--network-identity",
            "/nonexistent/key",
            "--name",
            "report",
            "--download",
            "/tmp/report",
            "--bytes",
            "42",
            "--lease-seconds",
            "12",
        ]);
        assert!(shows(&rt, "12 seconds"));
        assert!(shows(&rt, "/tmp/report"));
        assert!(rt.find("Save file").is_some());
        for key in [
            "30 s",
            "Send file",
            "Listen here",
            "Listen on peer",
            "Start",
        ] {
            assert!(rt.find(key).is_none());
        }
        click(&mut rt, "Decline");
        assert!(rt.find("Save file").is_none());
    }

    #[cfg(feature = "network")]
    #[test]
    fn focus_and_navigation_cannot_start_a_service() {
        let mut rt = network_window(true);
        assert_eq!(rt.state.tab, Tab::Terminal(0));
        click(&mut rt, "Listen here");
        assert_eq!(rt.state.tab, Tab::Network);
        assert_eq!(rt.state.network.as_ref().unwrap().description(), "Review");
        command(&mut rt, '0');
        click(&mut rt, "activity-network");
        assert_eq!(rt.state.tab, Tab::Network);
        shortcut(&mut rt, 'k');
        press(&mut rt, Key::Text("show network".into()));
        press(&mut rt, Key::Enter);
        let (x, y) = rt.find("Listen here").unwrap();
        rt.pointer_down(x, y);
        shortcut(&mut rt, 'k');
        press(&mut rt, Key::Escape);
        rt.pointer_up(x, y);
        rt.frame(1. / 60.);
        rt.window_focus(false);
        click(&mut rt, "Listen here");
        rt.window_focus(true);
        rt.frame(0.);
        assert_eq!(rt.state.network.as_ref().unwrap().description(), "Review");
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
        let original = cache.prepare(&frame, 15., 19., None);
        frame.cursor = Some((1, 0));
        let same = cache.prepare(&frame, 15., 19., None);
        assert!(same.iter().zip(&original).all(|(x, y)| Rc::ptr_eq(x, y)));
        frame.rows.rotate_left(1);
        frame.rows[2] = row("new");
        let moved = cache.prepare(&frame, 15., 19., None);
        assert!(Rc::ptr_eq(&original[1], &moved[0]));
        assert!(Rc::ptr_eq(&original[2], &moved[1]));
        assert!(!Rc::ptr_eq(&original[0], &moved[2]));
    }
}
