//! A finite menu of navigation and layout commands. The query can only
//! remove items from this list. It is never interpreted as a host, a
//! command line, a request to a listener, or input for a shell.

use super::{Tab, Tools, Window, advance, close, edit, review};
use crate::ui::{activity, gray, label};
use rune::{Color, Cursor, El, Key, KeyEvent, Tx, col, el, row};
use shellport::Review as Visit;

#[derive(Clone, Copy, PartialEq)]
pub(super) enum Action {
    Show(Tab),
    New,
    SplitNew(bool),
    Beside(Tab),
    Next,
    Single,
    Inbox,
    Find,
    Zoom(i8),
}

impl Action {
    pub(super) fn run(self, state: &mut Window, tx: &mut Tx) {
        if !state.active || !state.args.permits_terminal() {
            return;
        }
        match self {
            Self::Show(id) => state.select(id, tx),
            Self::New => state.add_tab(tx),
            Self::SplitNew(stacked) => state.split_new(stacked, tx),
            Self::Beside(tab) => state.split_with(tab, false, tx),
            Self::Next => state.next_pane(tx),
            Self::Single => {
                state.split = None;
                tx.settle();
            }
            Self::Inbox => activity::open_inbox(state, tx),
            Self::Find => review::find(state, tx),
            Self::Zoom(delta) => {
                // Changing the font leaves the layout rectangles untouched.
                // Recompute both visible PTYs now. Hidden tabs will receive
                // their first layout event when mounted again.
                state.metrics.zoom(delta);
                let pair = state.visible_split();
                for (index, slot) in state.ports.iter_mut().enumerate() {
                    let tab = Tab::Terminal(index);
                    let rect = state.rects[index];
                    if rect[2] > 0.
                        && (state.tab == tab || pair.is_some_and(|p| p.panes.contains(&tab)))
                        && let Some(port) = slot
                    {
                        let (w, h) = state.metrics.grid_size(rect);
                        port.resize_handle().resize(w, h);
                    }
                }
                tx.settle();
            }
        }
    }
}

struct Item {
    name: String,
    action: Action,
    hint: String,
}

pub(crate) struct Palette {
    visit: Visit,
    query: String,
    items: Vec<Item>,
    pos: usize,
}

impl Palette {
    pub(super) fn new(state: &Window) -> Self {
        let mut items = Vec::new();
        let mut add = |name: String, action, hint: String| items.push(Item { name, action, hint });
        let modifier = if cfg!(target_os = "macos") {
            "Cmd"
        } else {
            "Ctrl"
        };
        let shortcut = if cfg!(target_os = "macos") {
            "Cmd"
        } else {
            "Ctrl Shift"
        };
        let terminal = matches!(state.tab, Tab::Terminal(_));
        if state.visible_split().is_some() {
            add(
                "Focus other pane".into(),
                Action::Next,
                format!("{shortcut} ]"),
            );
            add(
                "Show focused pane alone".into(),
                Action::Single,
                "Keep tabs".into(),
            );
        }
        if terminal {
            add(
                "Find in terminal and scrollback".into(),
                Action::Find,
                format!("{shortcut} F"),
            );
        }
        add(
            "Needs attention".into(),
            Action::Inbox,
            format!("{} pending", activity::count(state)),
        );
        if state.output.is_some() {
            add(
                "Show output".into(),
                Action::Show(Tab::Output),
                "Read only".into(),
            );
            if terminal {
                add(
                    "Split with output".into(),
                    Action::Beside(Tab::Output),
                    "Read only".into(),
                );
            }
        }
        #[cfg(feature = "network")]
        if state.network.is_some() {
            add(
                "Show network".into(),
                Action::Show(Tab::Network),
                "Service".into(),
            );
            if terminal {
                add(
                    "Split with network".into(),
                    Action::Beside(Tab::Network),
                    "Service".into(),
                );
            }
        }
        if state.ports.iter().any(Option::is_none) {
            add(
                "New terminal tab".into(),
                Action::New,
                format!("{shortcut} T"),
            );
            if terminal {
                add(
                    "Split right".into(),
                    Action::SplitNew(false),
                    format!("{shortcut} D"),
                );
                add(
                    "Split below".into(),
                    Action::SplitNew(true),
                    if cfg!(target_os = "macos") {
                        "Cmd Shift D"
                    } else {
                        "New picker"
                    }
                    .into(),
                );
            }
        }
        if terminal {
            add(
                "Split with activity".into(),
                Action::Beside(Tab::Activity),
                "Overview".into(),
            );
        }
        add(
            "Activity".into(),
            Action::Show(Tab::Activity),
            format!("{modifier} 0"),
        );
        add(
            "Jobs".into(),
            Action::Show(Tab::Jobs),
            format!("{modifier} 2"),
        );
        for (index, slot) in state.ports.iter().enumerate() {
            let id = Tab::Terminal(index);
            if state.tab == id || (index != 0 && slot.is_none()) {
                continue;
            }
            let name = slot
                .as_ref()
                .and_then(shellport::Shellport::tab_destination)
                .unwrap_or("Terminal");
            add(
                format!("Switch to {name}"),
                Action::Show(id),
                format!("{modifier} {}", id.shortcut()),
            );
            if terminal && slot.is_some() {
                add(
                    format!("Split with {name}"),
                    Action::Beside(id),
                    format!("Terminal {}", index + 1),
                );
            }
        }
        add("Zoom in".into(), Action::Zoom(1), format!("{shortcut} +"));
        add("Zoom out".into(), Action::Zoom(-1), format!("{shortcut} -"));
        add("Reset zoom".into(), Action::Zoom(0), "15 pt".into());
        Self {
            items,
            visit: Visit::default(),
            query: String::new(),
            pos: 0,
        }
    }

    fn matches(&self) -> Vec<&Item> {
        let query = self.query.to_ascii_lowercase();
        self.items
            .iter()
            .filter(|item| {
                let name = item.name.to_ascii_lowercase();
                query.split_whitespace().all(|word| name.contains(word))
            })
            .collect()
    }
}

pub(super) fn key(state: &mut Window, event: &KeyEvent, tx: &mut Tx) {
    let Tools::Actions(menu) = &mut state.tools else {
        return;
    };
    match event.key {
        Key::Down | Key::Up | Key::Tab => {
            let count = menu.matches().len();
            advance(
                &mut menu.pos,
                count,
                event.key == Key::Up || event.mods.shift,
            );
        }
        Key::Enter if !tx.key_repeat() => {
            if let Some(action) = menu.matches().get(menu.pos).map(|i| i.action) {
                close(state, tx);
                action.run(state, tx);
            }
        }
        _ if edit(&mut menu.query, event) => {
            menu.pos = 0;
            menu.visit.renew();
        }
        _ => (),
    }
    tx.instant();
}

pub(crate) fn palette(state: &Window, (width, height): (f32, f32)) -> Option<El> {
    let Tools::Actions(menu) = &state.tools else {
        return None;
    };
    let hits = menu.matches();
    let capacity = (((height - 150.) / 34.) as usize).clamp(1, 9);
    let start = menu
        .pos
        .saturating_sub(capacity / 2)
        .min(hits.len().saturating_sub(capacity));
    let mut card = col()
        .key("palette")
        .w((width - 32.).clamp(1., 518.))
        .padding(8.)
        .radius(11.)
        .fill(gray(36))
        .clip_soft(11.)
        .child(
            row()
                .h(42.)
                .w_full()
                .px(10.)
                .items_center()
                .child(
                    label(
                        if menu.query.is_empty() {
                            "Search actions and tabs"
                        } else {
                            &menu.query
                        },
                        15.,
                        500.,
                        if menu.query.is_empty() { 171 } else { 255 },
                    )
                    .truncate_middle()
                    .shrink(),
                )
                .child(el().grow(1.))
                .child(label(
                    format!("{} / {}", (menu.pos + 1).min(hits.len()), hits.len()),
                    12.,
                    450.,
                    165,
                )),
        )
        .child(el().h(1.).w_full().fill(gray(64)));
    for (i, item) in hits.iter().enumerate().skip(start).take(capacity) {
        let action = item.action;
        let visit = menu.visit.revision();
        let current = menu.pos == i;
        card = card.child(
            row()
                .key(format!("action-{i}-{visit}"))
                .w_full()
                .h(34.)
                .radius(5.)
                .fill(gray(if current { 73 } else { 36 }))
                .hover(gray(64))
                .cursor(Cursor::Pointer)
                .px(10.)
                .items_center()
                .role("button")
                .label(item.name.clone())
                .on_press(move |s: &mut Window, tx: &mut Tx| {
                    if matches!(&s.tools,Tools::Actions(m) if m.visit.accepts(visit, s.active, true))
                    {
                        close(s, tx);
                        action.run(s, tx);
                    }
                })
                .child(
                    label(&item.name, 13., 500., if current { 255 } else { 219 })
                        .truncate_middle()
                        .shrink(),
                )
                .child(el().grow(1.))
                .child(label(&item.hint, 12., 450., 177)),
        );
    }
    if hits.is_empty() {
        card = card.child(label("No matching actions", 13., 450., 180).padding(10.));
    }
    card = card.child(row().h(29.).px(10.).items_center().child(label(
        "Up / Down to select     Enter to open     Esc to close",
        11.,
        450.,
        165,
    )));
    Some(
        el().key("action-overlay")
            .absolute(0., 0.)
            .w_full()
            .h_full()
            .center()
            .child(
                el().absolute(0., 0.)
                    .w_full()
                    .h_full()
                    .fill(Color { a: 0.55, ..gray(0) })
                    .on_press(|s: &mut Window, tx: &mut Tx| {
                        if matches!(s.tools, Tools::Actions(_)) {
                            close(s, tx)
                        }
                    }),
            )
            .child(card),
    )
}
