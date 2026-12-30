//! Copy and search the visible terminal. A row's ASCII placeholders exist
//! for layout only. Both operations walk the same cell contents, joining
//! soft wraps and preserving hard breaks. No history is inferred from an
//! earlier frame, since a ShellGuard viewer may skip intermediate images.

use super::{Frame, Row};
use std::ops::Range;

/// An inclusive range on one frame in zero-based (column, row) coordinates.
/// Both endpoints include their entire glyph. Keep the frame for as long as
/// the selection is displayed, or discard the selection when text changes.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct Selection {
    start: (u16, u16),
    end: (u16, u16),
}

impl Selection {
    /// Clip a document match to a viewport and translate to grid rows.
    /// The original match remains intact for copying across page edges.
    pub fn visible(self, top: u16, height: u16, cols: u16) -> Option<Self> {
        let bottom = top.checked_add(height.checked_sub(1)?)?;
        if self.end.1 < top || self.start.1 > bottom || cols == 0 {
            return None;
        }
        let start = if self.start.1 < top {
            (0, 0)
        } else {
            (self.start.0, self.start.1 - top)
        };
        let end = if self.end.1 > bottom {
            (cols - 1, height - 1)
        } else {
            (self.end.0, self.end.1 - top)
        };
        Some(Self { start, end })
    }

    /// First cell in reading order.
    pub fn start(self) -> (u16, u16) {
        self.start
    }

    /// Last cell in reading order, including a wide glyph's second column.
    pub fn end(self) -> (u16, u16) {
        self.end
    }

    /// Half-open horizontal extent of this highlight on one physical row.
    pub fn columns(self, row: u16, cols: u16) -> Option<Range<u16>> {
        if !(self.start.1..=self.end.1).contains(&row) {
            return None;
        }
        let left = if row == self.start.1 { self.start.0 } else { 0 };
        let right = if row == self.end.1 {
            self.end.0.saturating_add(1).min(cols)
        } else {
            cols
        };
        (left < right).then_some(left..right)
    }
}

impl Row {
    /// Convert the layout row back to text in one forward pass. Emit
    /// (first column, last column, text) once per glyph, including spaces
    /// between words but excluding the unused part of the right margin.
    fn cells(&self) -> impl Iterator<Item = (u16, u16, &str)> {
        let used = self.text.len().saturating_sub(usize::from(self.padding));
        let mut glyphs = self.glyphs.iter().peekable();
        let mut next = 0;
        (0..u16::try_from(used).unwrap_or(u16::MAX)).filter_map(move |col| {
            if col < next {
                return None;
            }
            if let Some(g) = glyphs.next_if(|g| g.col == col) {
                next = col.saturating_add(g.width.max(1));
                return Some((col, next - 1, g.text.as_str()));
            }
            let i = usize::from(col);
            Some((col, col, self.text.get(i..i + 1)?))
        })
    }

    /// A drag may start or finish on either half of a wide character.
    fn bounds(&self, col: u16) -> (u16, u16) {
        let i = self.glyphs.partition_point(|glyph| glyph.col <= col);
        if i > 0 {
            let g = &self.glyphs[i - 1];
            let last = g.col.saturating_add(g.width.saturating_sub(1));
            if col <= last {
                return (g.col, last);
            }
        }
        (col, col)
    }
}

impl Frame {
    /// Select a space-delimited token on one physical row. A single
    /// forward pass keeps paths intact, even when they contain a wide
    /// character and the pointer landed on its second column.
    pub fn word_at(&self, x: u16, y: u16) -> Option<Selection> {
        let row = self.rows.get(usize::from(y))?;
        let mut start = 0;
        let mut end = None;
        for (_, last, text) in row.cells() {
            if text.chars().any(char::is_whitespace) {
                if last >= x {
                    break;
                }
                start = last + 1;
            } else if last >= x {
                end = Some(last);
            }
        }
        let (left, right) = end.map_or((x, x), |right| (start, right));
        self.selection((left, y), (right, y))
    }

    /// Turn two pointer hits into a selection in reading order. Reject
    /// coordinates outside this frame, including an empty initial viewport.
    pub fn selection(&self, anchor: (u16, u16), end: (u16, u16)) -> Option<Selection> {
        let ((x, y), (u, v)) = if (anchor.1, anchor.0) <= (end.1, end.0) {
            (anchor, end)
        } else {
            (end, anchor)
        };
        if x >= self.cols || u >= self.cols {
            return None;
        }
        Some(Selection {
            start: (self.rows.get(usize::from(y))?.bounds(x).0, y),
            end: (self.rows.get(usize::from(v))?.bounds(u).1, v),
        })
    }

    /// Plain text for a selection on this frame, with LF at hard breaks.
    /// Never copy SGR attributes, layout placeholders, or terminal commands.
    pub fn selected_text(&self, selection: Selection) -> String {
        let mut out = String::new();
        for y in selection.start.1..=selection.end.1 {
            let Some(row) = self.rows.get(usize::from(y)) else {
                break;
            };
            if let Some(cols) = selection.columns(y, self.cols) {
                for (first, last, text) in row.cells() {
                    if last >= cols.start && first < cols.end {
                        out.push_str(text);
                    }
                }
            }
            if y < selection.end.1 && !row.wrapped {
                out.push('\n');
            }
        }
        out
    }

    /// Non-overlapping matches in reading order. Fold ASCII case only,
    /// preserving UTF-8 byte positions and matching other scalars exactly.
    /// A match on a combining mark selects its entire cell. Search one
    /// logical line at a time so a hard break always ends a candidate.
    pub fn find(&self, query: &str) -> Vec<Selection> {
        if query.is_empty() {
            return Vec::new();
        }
        let needle = query.to_ascii_lowercase();
        let mut hits = Vec::new();
        let mut line = String::new();
        let mut positions = Vec::new();

        for (i, row) in self.rows.iter().enumerate() {
            let Ok(y) = u16::try_from(i) else { break };
            // Store a single entry at each cell's byte boundary. Every
            // byte before the next boundary belongs to the same glyph.
            for (first, last, text) in row.cells() {
                positions.push((line.len(), (first, y), (last, y)));
                line.push_str(text);
            }
            if row.wrapped && i + 1 < self.rows.len() {
                continue;
            }
            line.make_ascii_lowercase();
            for (offset, _) in line.match_indices(&needle) {
                // A nonempty match covers bytes [offset, offset + length).
                // Each endpoint belongs to the last cell starting at or
                // before that byte. The first cell always starts at zero.
                let first = positions.partition_point(|p| p.0 <= offset) - 1;
                let last = positions.partition_point(|p| p.0 < offset + needle.len()) - 1;
                let hit = Selection {
                    start: positions[first].1,
                    end: positions[last].2,
                };
                if hits.last() != Some(&hit) {
                    hits.push(hit);
                }
            }
            line.clear();
            positions.clear();
        }
        hits
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::display::Display;

    // Round-trip through the exact repaint grammar instead of asserting
    // properties of a local PTY stream that the viewer never receives.
    fn frame(cols: u16, text: &str) -> Frame {
        let mut p = vt100::Parser::new(4.try_into().unwrap(), cols.try_into().unwrap(), 0);
        p.process(text.as_bytes());
        let mut wire = p.screen().contents_formatted();
        wire.push_str("\x1b>\x1b[?1l\x1b[?2004l");
        let safe = crate::validate::screen(wire.as_bytes()).unwrap();
        let mut display = Display::default();
        display.update((cols, 4), safe.as_bytes());
        display.frame
    }

    #[test]
    fn drag_in_either_direction_includes_complete_cells() {
        let f = frame(12, "A界e\u{301}🙂B");
        let selection = f.selection((4, 0), (2, 0)).unwrap();
        assert_eq!(f.selection((2, 0), (4, 0)), Some(selection));
        assert_eq!(selection.columns(0, f.cols), Some(1..6));
        assert_eq!(selection.columns(1, f.cols), None);
        assert_eq!(f.selected_text(selection), "界e\u{301}🙂");
        assert_eq!(f.selected_text(f.selection((2, 0), (2, 0)).unwrap()), "界");
        assert_eq!(f.find("界e\u{301}🙂"), [selection]);
        assert_eq!(f.find("\u{301}")[0].columns(0, f.cols), Some(3..4));
        assert!(f.find(" ").is_empty());
    }

    #[test]
    fn token_keeps_host_punctuation_and_complete_clusters() {
        let f = frame(18, " /界.dev:22 end");
        for x in 1..11 {
            assert_eq!(f.selected_text(f.word_at(x, 0).unwrap()), "/界.dev:22");
        }
        assert_eq!(f.selected_text(f.word_at(11, 0).unwrap()), " ");
        assert_eq!(f.selected_text(f.word_at(13, 0).unwrap()), "end");
        assert_eq!(f.word_at(18, 0), None);
    }

    #[test]
    fn search_and_copy_follow_soft_wraps_only() {
        let f = frame(5, "abcDEfg\r\nHI\r\nhi");
        let hits = f.find("def");
        assert_eq!(hits.len(), 1);
        assert_eq!(hits[0].columns(0, 5), Some(3..5));
        assert_eq!(hits[0].columns(1, 5), Some(0..1));
        assert_eq!(f.selected_text(hits[0]), "DEf");
        assert_eq!(
            f.selected_text(f.selection((4, 2), (1, 0)).unwrap()),
            "bcDEfg\nHI"
        );
        assert!(f.find("gh").is_empty());
        assert_eq!(f.find("hi").len(), 2);
        assert!(f.find("").is_empty());
    }

    #[test]
    fn empty_cells_in_the_middle_are_spaces_and_paint_is_never_copied() {
        let f = frame(10, "\x1b[31mA\x1b[2CB \x1b[m\r\n\r\nC");
        let s = f.selection((0, 0), (9, 2)).unwrap();
        assert_eq!(f.selected_text(s), "A  B \n\nC");
        assert_eq!(f.find("  B")[0].columns(0, f.cols), Some(1..4));
        assert_eq!(f.selection((10, 0), (0, 0)), None);
        assert_eq!(f.selection((0, 0), (0, 4)), None);
        assert_eq!(Frame::default().selection((0, 0), (0, 0)), None);
    }
}
