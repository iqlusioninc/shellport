//! Retain visual rows across ShellGuard repaints. V0.1 splices serialized
//! bytes, so a one-byte change may affect every cell and a deletion may
//! send no replacement bytes at all. Compare complete, decoded screens.
//!
//! The CPU model is independent of the renderer. A row's Arc identity
//! means its visible contents survived the last update, even after a scroll.
//! Cursor position and input modes have separate lifetimes.

mod selection;
mod style;

use std::{collections::HashSet, ops::Range, sync::Arc};
use vt100::Parser;

pub use selection::Selection;
pub use style::{CellStyle, StyleRun};

#[derive(Debug, Eq, Hash, PartialEq)]
pub struct Glyph {
    pub col: u16,
    pub width: u16,
    pub text: String,
}

/// Each ASCII byte indexes one column. Substitute explicit, pinned clusters
/// for non-ASCII cells so fallback fonts cannot shift the following text.
#[derive(Debug, Default, Eq, Hash, PartialEq)]
pub struct Row {
    pub text: String,
    pub glyphs: Vec<Glyph>,
    pub inverse: Vec<Range<u16>>,
    /// Non-default cell attributes, in ascending column order.
    pub styles: Vec<StyleRun>,
    /// The emulator continued this line on the next row.
    pub wrapped: bool,
    /// Unwritten cells at the right margin. Explicit spaces are text.
    pub padding: u16,
}

impl Row {
    /// Decode plain text directly into grid cells. Nonzero width scalars
    /// start cells, subsequent combining marks belong to the preceding
    /// cell, and an emoji selector can widen it. Never run history through
    /// the live parser or treat it as an escape sequence.
    pub(crate) fn history(text: &str, wrapped: bool, cols: u16) -> Self {
        use unicode_width::{UnicodeWidthChar, UnicodeWidthStr};

        let mut row = Self {
            wrapped,
            text: String::with_capacity(usize::from(cols)),
            ..Self::default()
        };
        let mut chars = text.char_indices().peekable();
        while let Some((start, c)) = chars.next() {
            let col = row.text.len();
            if col >= usize::from(cols) || c.is_control() {
                break;
            }
            while chars.next_if(|(_, ch)| ch.width() == Some(0)).is_some() {}
            let end = chars.peek().map_or(text.len(), |&(i, _)| i);
            let cell = &text[start..end];
            let width = cell.width().clamp(1, 2);
            if col + width > usize::from(cols) {
                break;
            }
            if cell.len() == 1 && c.is_ascii() {
                row.text.push(c);
            } else {
                row.text.push_str(if width == 2 { "  " } else { " " });
                row.glyphs.push(Glyph {
                    col: col as u16,
                    width: width as u16,
                    text: cell.into(),
                });
            }
        }
        row.padding = cols - row.text.len() as u16;
        row.text
            .extend(std::iter::repeat_n(' ', usize::from(row.padding)));
        row
    }

    /// A pinned glyph uses the style of its leading cell. The renderer
    /// can look it up without expanding the sparse runs to per-cell styles.
    pub fn style_at(&self, col: u16) -> CellStyle {
        let i = self.styles.partition_point(|run| run.cols.end <= col);
        self.styles
            .get(i)
            .filter(|run| run.cols.start <= col)
            .map_or_else(CellStyle::default, |run| run.style)
    }

    fn read(&mut self, screen: &vt100::Screen, y: u16, cols: u16) {
        self.text.clear();
        self.inverse.clear();
        self.glyphs.clear();
        self.styles.clear();
        self.wrapped = screen.row_wrapped(y);
        self.padding = cols;
        for x in 0..cols {
            let cell = screen.cell(y, x).expect("within the current screen");
            // vt100 gives the continuation default attributes. The leading
            // cell owns the glyph and the background of both columns.
            if cell.is_wide_continuation() {
                self.text.push(' ');
                continue;
            }
            let width = if cell.is_wide() && x + 1 < cols { 2 } else { 1 };
            // Compare styles in addition to text. Underlining a word
            // changes exactly its row, even if every byte stayed put.
            let style = CellStyle::from(cell);
            if style != CellStyle::default() {
                if let Some(run) = self.styles.last_mut()
                    && run.cols.end == x
                    && run.style == style
                {
                    run.cols.end += width;
                } else {
                    self.styles.push(StyleRun {
                        cols: x..x + width,
                        style,
                    });
                }
            }
            if style.inverse {
                if let Some(span) = self.inverse.last_mut()
                    && span.end == x
                {
                    span.end += width;
                } else {
                    self.inverse.push(x..x + width);
                }
            }
            let s = cell.contents();
            if !s.is_empty() {
                self.padding = cols - (x + width);
            }
            match s.as_bytes() {
                [c] if c.is_ascii() => self.text.push(char::from(*c)),
                [] => self.text.push(' '),
                _ => {
                    self.text.push(' ');
                    self.glyphs.push(Glyph {
                        col: x,
                        width,
                        text: s.to_owned(),
                    });
                }
            }
        }
    }
}

#[derive(Clone, Default)]
pub struct Frame {
    pub cols: u16,
    pub rows: Vec<Arc<Row>>,
    /// Zero-based (column, row). A hidden cursor leaves no overlay.
    pub cursor: Option<(u16, u16)>,
}

#[derive(Clone, Copy, Default)]
pub(crate) struct Modes {
    pub cursor: bool,
    pub paste: bool,
}

/// Keep the emulator and scratch space hot. A complete repaint begins with
/// cursor visibility, SGR reset, home and erase, and ends with input modes.
#[derive(Default)]
pub(crate) struct Display {
    parser: Option<Parser>,
    pub frame: Frame,
    pub modes: Modes,
    spare: Vec<Arc<Row>>,
    scratch: Row,
}

impl Display {
    /// Only pass locally composed screens or a complete validated repaint.
    pub fn update(&mut self, size: (u16, u16), bytes: &[u8]) -> bool {
        let (cols, rows) = size;
        if self.frame.cols != cols || self.frame.rows.len() != usize::from(rows) {
            self.parser = Some(Parser::new(
                rows.try_into().unwrap(),
                cols.try_into().unwrap(),
                0,
            ));
        }
        let parser = self.parser.as_mut().unwrap();
        parser.process(bytes);
        let screen = parser.screen();
        let (y, x) = screen.cursor_position();
        let cursor = (!screen.hide_cursor()).then(|| (x.min(cols - 1), y.min(rows - 1)));
        self.modes = Modes {
            cursor: screen.application_cursor(),
            paste: screen.bracketed_paste(),
        };

        let old = &self.frame.rows;
        let mut changed = self.frame.cursor != cursor
            || self.frame.cols != cols
            || old.len() != usize::from(rows);
        let mut index = None;
        for y in 0..rows {
            self.scratch.read(screen, y, cols);
            // Sparse edits usually stay on the same line. Pay for a lookup
            // table only after a mismatch. HashSet also checks full equality.
            let row = if let Some(same) = old
                .get(usize::from(y))
                .filter(|r| r.as_ref() == &self.scratch)
            {
                Arc::clone(same)
            } else {
                changed = true;
                let old_rows =
                    index.get_or_insert_with(|| old.iter().cloned().collect::<HashSet<_>>());
                old_rows
                    .get(&self.scratch)
                    .cloned()
                    .unwrap_or_else(|| Arc::new(std::mem::take(&mut self.scratch)))
            };
            self.spare.push(row);
        }
        std::mem::swap(&mut self.frame.rows, &mut self.spare);
        self.spare.clear();
        self.frame.cursor = cursor;
        self.frame.cols = cols;
        changed
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    const CLEAR: &str = "\x1b[?25h\x1b[m\x1b[H\x1b[J";

    #[test]
    fn delta_reuses_rows_even_when_they_move() {
        let mut display = Display::default();
        let mut kept = Vec::new();
        for body in [
            "alpha\r\nbeta\r\ngamma",
            "alpha\r\nbetA\r\ngamma",
            "betA\r\ngamma\r\ndelta",
        ] {
            assert!(display.update((12, 3), format!("{CLEAR}{body}").as_bytes()));
            kept.push(display.frame.rows.clone());
        }
        assert!(Arc::ptr_eq(&kept[0][0], &kept[1][0]));
        assert!(Arc::ptr_eq(&kept[0][2], &kept[1][2]));
        assert!(!Arc::ptr_eq(&kept[0][1], &kept[1][1]));
        assert!(Arc::ptr_eq(&kept[1][1], &kept[2][0]));
        assert!(Arc::ptr_eq(&kept[1][2], &kept[2][1]));
    }

    #[test]
    fn mode_only_update_needs_no_redraw() {
        let mut d = Display::default();
        d.update((12, 1), format!("{CLEAR}prompt").as_bytes());
        let row = d.frame.rows[0].clone();
        assert!(!d.update((12, 1), format!("{CLEAR}prompt\x1b[?2004h").as_bytes()));
        assert!(d.modes.paste);
        assert!(d.update((12, 1), format!("{CLEAR}prompt\x1b[H").as_bytes()));
        assert!(Arc::ptr_eq(&row, &d.frame.rows[0]));
        assert_eq!(d.frame.cursor, Some((0, 0)));
    }

    // Exercise the full decode and row comparison path at launch size.
    // Every row is distinct, so accidental deduplication cannot inflate
    // the number of retained rows. Timing is informational, never a gate.
    #[test]
    fn repaint_workloads() {
        use std::{fmt::Write, time::Instant};
        const COUNT: usize = 40;
        for (name, expected) in [("cursor", 36), ("sparse", 35), ("scroll", 35), ("flood", 0)] {
            let mut d = Display::default();
            let mut elapsed = std::time::Duration::ZERO;
            let mut body = String::new();
            for tick in 0..=COUNT {
                body.clear();
                body.push_str(CLEAR);
                for line in 0..36 {
                    if line != 0 {
                        body.push_str("\r\n");
                    }
                    let value = match name {
                        "sparse" if line == 0 => tick * 36,
                        "scroll" => line + tick,
                        "flood" => line + tick * 36,
                        _ => line,
                    };
                    write!(
                        &mut body,
                        "{value:010} Lorem ipsum dolor sit amet, consectetur adipiscing elit."
                    )
                    .unwrap();
                }
                write!(&mut body, "\x1b[1;{}H\x1b>\x1b[?1l\x1b[?2004l", tick + 1).unwrap();
                let previous = d.frame.rows.clone();
                let start = Instant::now();
                let repaint = crate::validate::screen(body.as_bytes()).unwrap();
                assert!(d.update((120, 36), repaint.as_bytes()));
                if tick != 0 {
                    elapsed += start.elapsed();
                    let retained = d
                        .frame
                        .rows
                        .iter()
                        .filter(|new| previous.iter().any(|old| Arc::ptr_eq(old, new)))
                        .count();
                    assert_eq!(retained, expected, "{name} at frame {tick}");
                }
            }
            eprintln!(
                "{name}   {expected}/36 retained   {:?} per update",
                elapsed / COUNT as u32
            );
        }
    }

    #[test]
    fn wide_and_combining_clusters_keep_cell_coordinates() {
        let mut d = Display::default();
        d.update(
            (12, 2),
            format!("{CLEAR}A界e\u{301}🙂B\x1b[7mXY\x1b[m").as_bytes(),
        );
        let row = &d.frame.rows[0];
        assert_eq!(row.text, "A     BXY   ");
        assert_eq!(row.glyphs[0].width, 2);
        assert_eq!(row.glyphs[1].col, 3);
        assert_eq!(row.glyphs[2].col, 4);
        assert_eq!(row.glyphs[2].width, 2);
        assert_eq!(row.inverse.len(), 1);
        assert_eq!(row.inverse[0], 7..9);
        assert_eq!(d.frame.cursor, Some((9, 0)));
    }

    #[test]
    fn inverse_covers_wide_glyphs_through_the_right_margin() {
        // Serialize like sgd, including a glyph widened by a variation selector.
        let mut p = Parser::new(1.try_into().unwrap(), 8.try_into().unwrap(), 0);
        p.process("a\x1b[7m界b\x1b[mcd\x1b[7m❤\u{fe0f}".as_bytes());
        let mut frame = p.screen().contents_formatted();
        frame.push_str("\x1b>\x1b[?1l\x1b[?2004l");
        let frame = crate::validate::screen(frame.as_bytes()).unwrap();
        let mut d = Display::default();
        d.update((8, 1), frame.as_bytes());
        let row = &d.frame.rows[0];
        assert_eq!(row.text, "a  bcd  ");
        assert_eq!(row.inverse, [1..4, 6..8]);
        assert_eq!(d.frame.cursor, Some((7, 0)));

        // Replaying an old frame while resizing must also fit a one-cell grid.
        assert!(d.update((1, 1), frame.as_bytes()));
        let row = &d.frame.rows[0];
        assert_eq!(row.text.len(), 1);
        assert!(row.glyphs.is_empty());
        assert!(row.inverse.iter().all(|span| span.end <= 1));
        assert_eq!(d.frame.cursor, Some((0, 0)));
    }
}
