//! A split is a view of two existing tabs. Reflow, keyboard focus and
//! authentication have independent lifetimes. Rejoining leaves both workers
//! connected and changing a divider never borrows an input writer.

use super::{Tab, Window, black, ui};
use rune::{Color, Drag, El, Phase, Tx, col, el, grid, row};

const PAD: f32 = 8.;
const DIVIDER: f32 = 6.;

#[derive(Clone, Copy)]
pub(super) struct Metrics {
    size: i8,
}

impl Default for Metrics {
    fn default() -> Self {
        Self { size: 15 }
    }
}

impl Metrics {
    pub fn zoom(&mut self, delta: i8) {
        self.size = if delta == 0 {
            15
        } else {
            (self.size + delta).clamp(10, 28)
        };
    }

    pub fn size(self) -> f32 {
        self.size.into()
    }

    // Keep the 9 x 19 logical-point grid at the default 15 point font.
    // Layout, painting, pointer hit tests and PTY resize all use this pair.
    fn cell(self) -> (f32, f32) {
        (
            (self.size() * 0.6).round(),
            (self.size() * 19. / 15.).round(),
        )
    }

    pub fn grid_size(self, rect: [f32; 4]) -> (u16, u16) {
        let (w, h) = self.cell();
        (
            ((rect[2] - 2. * PAD) / w) as u16,
            ((rect[3] - 2. * PAD) / h) as u16,
        )
    }

    pub fn point(self, x: f32, y: f32) -> (u16, u16) {
        let (w, h) = self.cell();
        (((x - PAD) / w) as u16, ((y - PAD) / h) as u16)
    }
}

#[derive(Clone, Copy, Debug, PartialEq)]
pub(super) struct Split {
    pub panes: [Tab; 2],
    pub stacked: bool,
    ratio: f32,
}

impl Split {
    pub fn beside(right: Tab) -> Self {
        Self {
            panes: [Tab::Terminal(0), right],
            stacked: false,
            ratio: 0.58,
        }
    }

    fn other(self, current: Tab) -> Tab {
        if self.panes[0] == current {
            self.panes[1]
        } else {
            self.panes[0]
        }
    }
}

impl Window {
    pub(super) fn visible_split(&self) -> Option<Split> {
        self.split.filter(|split| split.panes.contains(&self.tab))
    }

    pub(super) fn next_pane(&mut self, tx: &mut Tx) {
        if let Some(split) = self.visible_split() {
            self.select(split.other(self.tab), tx);
        }
    }

    pub(super) fn split_with(&mut self, other: Tab, stacked: bool, tx: &mut Tx) {
        if !self.args.permits_terminal()
            || !matches!(self.tab, Tab::Terminal(_))
            || self.tab == other
        {
            return;
        }
        match other {
            Tab::Terminal(i) if self.ports[i].is_some() => (),
            Tab::Output if self.output.is_some() => (),
            #[cfg(feature = "network")]
            Tab::Network if self.network.is_some() => (),
            Tab::Activity => (),
            _ => return,
        }
        self.split = Some(Split {
            panes: [self.tab, other],
            stacked,
            ratio: 0.5,
        });
        tx.settle();
    }

    pub(super) fn split_new(&mut self, stacked: bool, tx: &mut Tx) {
        if !matches!(self.tab, Tab::Terminal(_)) || !self.args.permits_terminal() {
            return;
        }
        let before = self.tab;
        self.add_tab(tx);
        if self.tab != before {
            self.split = Some(Split {
                panes: [before, self.tab],
                stacked,
                ratio: 0.5,
            });
            tx.settle();
        }
    }

    pub(super) fn body(&self, size: (f32, f32)) -> El {
        let height = size.1 - ui::BAR;
        let Some(pair) = self.visible_split() else {
            return self.render_tab(self.tab, size.0, height);
        };
        let (axis, length) = if pair.stacked {
            (col(), height)
        } else {
            (row(), size.0)
        };
        let length = (length - DIVIDER).max(1.);
        let pane = |id: Tab, weight: f32| {
            let width = if pair.stacked {
                size.0
            } else {
                length * weight
            };
            let base = col().min_w(0.).min_h(0.).clip_soft(0.).grow(weight);
            let base = if pair.stacked {
                base.w_full().h(0.)
            } else {
                base.h_full().w(0.)
            };
            // The cap is local chrome. Even a blank or deactivated pane
            // has an unambiguous focus target outside its remote contents.
            let name = match id {
                Tab::Terminal(i) => self.ports[i]
                    .as_ref()
                    .and_then(shellport::Shellport::tab_host)
                    .unwrap_or("Select a peer"),
                Tab::Output => "Output",
                #[cfg(feature = "network")]
                Tab::Network => "Network",
                Tab::Activity => "Activity",
                Tab::Jobs => "Jobs",
            };
            let active = id == self.tab;
            let mut cap = row()
                .w_full()
                .h(25.)
                .px(10.)
                .items_center()
                .key(format!("focus-{}", id.shortcut()))
                .fill(ui::gray(if active { 34 } else { 19 }))
                .on_press(move |s: &mut Self, tx: &mut Tx| s.select(id, tx));
            // Keep the local role visible even when two untrusted labels
            // are visually indistinguishable or truncated to the same text.
            if let Tab::Terminal(i) = id {
                cap = cap
                    .gap(7.)
                    .child(ui::label(format!("Terminal {}", i + 1), 12., 550., 175));
            }
            let cap = cap
                .child(
                    ui::label(name, 12., 550., if active { 244 } else { 155 })
                        .truncate_middle()
                        .shrink(),
                )
                .child(el().grow(1.))
                .child(
                    el().key(format!("expand-{}", id.shortcut()))
                        .role("button")
                        .label("Show this pane alone")
                        .px(7.)
                        .h(21.)
                        .center()
                        .radius(4.)
                        .hover(ui::gray(61))
                        .cursor(rune::Cursor::Pointer)
                        .on_press(move |s: &mut Self, tx: &mut Tx| {
                            if s.visible_split().is_some_and(|v| v.panes == pair.panes) {
                                s.select(id, tx);
                                s.split = None;
                                tx.settle();
                            }
                        })
                        .child(ui::label("Expand", 11., 500., 166)),
                );
            let pane_height = if pair.stacked {
                length * weight
            } else {
                height
            };
            let body = self.render_tab(id, width, pane_height - 25.);
            let base = base.child(cap).child(body);
            if matches!(id, Tab::Terminal(_)) || active {
                return base;
            }
            // The first press only moves focus. It cannot start a
            // service, acknowledge an alert, or skip an output gap.
            base.selection_enabled(false).child(
                el().key("focus-panel")
                    .absolute(0., 25.)
                    .w_full()
                    .h_full()
                    .label("Focus pane")
                    .press_on_down()
                    .on_press(move |w: &mut Self, tx: &mut Tx| {
                        if !w.tools.modal()
                            && w.visible_split().is_some_and(|p| p.panes.contains(&id))
                        {
                            w.select(id, tx);
                        }
                    }),
            )
        };
        let divider = if pair.stacked {
            el().h(DIVIDER).w_full()
        } else {
            el().w(DIVIDER).h_full()
        };
        let divider = divider
            .key("divider")
            .role("separator")
            .label("Resize panes")
            .center()
            .fill(ui::gray(23))
            .hover(ui::gray(62))
            .on_drag(move |state: &mut Self, d: &mut Drag, tx: &mut Tx| {
                if let Some(split) = &mut state.split
                    && split.panes == pair.panes
                {
                    if d.phase == Phase::Down {
                        d.data = split.ratio;
                    }
                    let delta = if split.stacked { d.dy } else { d.dx };
                    split.ratio = if d.cancelled() {
                        d.data
                    } else if d.clicks == 2 {
                        0.5
                    } else {
                        (d.data + delta / length).clamp(0.2, 0.8)
                    };
                    tx.instant();
                }
            })
            .child(
                if pair.stacked {
                    el().size(30., 2.)
                } else {
                    el().size(2., 30.)
                }
                .radius(1.)
                .fill(ui::gray(95)),
            );
        axis.w_full()
            .h(0.)
            .grow(1.)
            .shrink()
            .instant_changes()
            .child(pane(pair.panes[0], pair.ratio))
            .child(divider)
            .child(pane(pair.panes[1], 1. - pair.ratio))
    }

    fn render_tab(&self, id: Tab, width: f32, height: f32) -> El {
        match id {
            Tab::Terminal(index) => self.terminal(index),
            _ => ui::review_panel(self, id, width, height),
        }
    }

    fn terminal(&self, index: usize) -> El {
        let metrics = self.metrics;
        let active = self.tab == Tab::Terminal(index);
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
            .clip_soft(0.)
            .px(PAD)
            .py(PAD)
            .fill(black());
        let Some(port) = self.ports[index].as_ref() else {
            return surface;
        };
        let layout = port.surface();
        let gesture = layout.clone();
        let wheel = layout.clone();
        let (frame, highlight) = self.tools.screen(index, port.screen().frame());
        let (cw, ch) = metrics.cell();
        let rows = self.caches[index]
            .borrow_mut()
            .prepare(frame, metrics.size(), ch, highlight);
        let mut terminal = grid(frame.cols, cw, ch, rows).color(Color::srgb_u8(255, 255, 255));
        if active
            && !self.tools.modal()
            && let Some((x, y)) = frame.cursor
        {
            terminal = terminal
                .grid_caret(x, y)
                .grid_caret_color(Color::srgb_u8(0, 255, 0));
        }
        surface
            .on_wheel(move |s: &mut Self, e, tx| {
                let tab = Tab::Terminal(index);
                if e.cancelled
                    || !s.active
                    || s.tools.modal()
                    || e.dy == 0.
                    || !(s.tab == tab
                        || s.visible_split()
                            .is_some_and(|pair| pair.panes.contains(&tab)))
                {
                    return false;
                }
                let height = s.metrics.cell().1;
                let Some(pane) = s.ports[index].as_mut().filter(|p| wheel.matches(p)) else {
                    return false;
                };
                // Wheel deltas are logical points. Never focus the pane
                // under the pointer or translate a gesture to arrow keys.
                if pane.scroll_rows(e.dy / height) {
                    if s.tab == tab {
                        tx.set_title(pane.window_title());
                    }
                    tx.instant();
                } else {
                    tx.live_only();
                }
                true
            })
            .on_layout_tx(move |state: &mut Self, rect: [f32; 4], tx: &mut Tx| {
                // Ignore layout callbacks from an unmounted tab. Resizing an
                // inactive split pane must never resize its focused sibling.
                let tab = Tab::Terminal(index);
                let visible = state.tab == tab
                    || state
                        .visible_split()
                        .is_some_and(|s| s.panes.contains(&tab));
                let (cols, rows) = state.metrics.grid_size(rect);
                if visible
                    && let Some(port) = &mut state.ports[index]
                    && let Some(resize) = layout.resize(port)
                {
                    state.rects[index] = rect;
                    if resize.resize(cols, rows) {
                        return;
                    }
                }
                tx.live_only();
            })
            .on_drag(move |s: &mut Self, d: &mut Drag, tx: &mut Tx| {
                if s.ports[index].as_ref().is_some_and(|p| gesture.matches(p)) {
                    ui::tools::drag(s, index, d, tx);
                }
            })
            .child(terminal)
    }
}
