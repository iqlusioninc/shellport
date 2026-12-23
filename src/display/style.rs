//! Keep SGR attributes in the retained row. Resolve colors only while
//! shaping that row, so a repaint of plain text needs no palette lookups.

use std::ops::Range;

/// A maximal run of matching non-default attributes. Columns are half-open.
#[derive(Debug, Eq, Hash, PartialEq)]
pub struct StyleRun {
    pub cols: Range<u16>,
    pub style: CellStyle,
}

/// Attributes supported by the ShellGuard V0.1 repaint grammar.
#[derive(Clone, Copy, Debug, Default, Eq, Hash, PartialEq)]
pub struct CellStyle {
    foreground: Ink,
    background: Ink,
    pub bold: bool,
    pub dim: bool,
    pub italic: bool,
    pub underline: bool,
    pub inverse: bool,
}

impl From<&vt100::Cell> for CellStyle {
    fn from(cell: &vt100::Cell) -> Self {
        Self {
            foreground: cell.fgcolor().into(),
            background: cell.bgcolor().into(),
            bold: cell.bold(),
            dim: cell.dim(),
            italic: cell.italic(),
            underline: cell.underline(),
            inverse: cell.inverse(),
        }
    }
}

impl CellStyle {
    /// Foreground and background in 8-bit sRGB. Resolve defaults before
    /// inversion, so an inverted plain cell is black on white. For faint
    /// text, move each displayed component halfway toward its background.
    pub fn colors(self) -> ([u8; 3], [u8; 3]) {
        let mut fg = self.foreground.rgb([255; 3]);
        let mut bg = self.background.rgb([0; 3]);
        if self.inverse {
            std::mem::swap(&mut fg, &mut bg);
        }
        if self.dim {
            for (component, backdrop) in fg.iter_mut().zip(bg) {
                *component = component.midpoint(backdrop);
            }
        }
        (fg, bg)
    }
}

// Keep palette references distinct from literal RGB values. A later
// change to the palette should leave true-color content alone.
#[derive(Clone, Copy, Debug, Default, Eq, Hash, PartialEq)]
enum Ink {
    #[default]
    Default,
    Indexed(u8),
    Rgb([u8; 3]),
}

impl From<vt100::Color> for Ink {
    fn from(value: vt100::Color) -> Self {
        match value {
            vt100::Color::Default => Self::Default,
            vt100::Color::Idx(index) => Self::Indexed(index),
            vt100::Color::Rgb(r, g, b) => Self::Rgb([r, g, b]),
        }
    }
}

impl Ink {
    fn rgb(self, default: [u8; 3]) -> [u8; 3] {
        // The first 16 entries are terminal preferences. Give normal blue
        // enough light to make directory names legible on a black screen.
        const ANSI: [[u8; 3]; 16] = [
            [0, 0, 0],
            [205, 72, 72],
            [77, 174, 91],
            [204, 166, 58],
            [90, 141, 224],
            [181, 117, 203],
            [70, 171, 181],
            [214, 214, 214],
            [128, 128, 128],
            [255, 111, 111],
            [126, 222, 137],
            [252, 212, 110],
            [134, 183, 255],
            [226, 161, 250],
            [123, 219, 227],
            [255, 255, 255],
        ];

        match self {
            Self::Default => default,
            Self::Rgb(rgb) => rgb,
            Self::Indexed(n @ 0..=15) => ANSI[usize::from(n)],
            // In the xterm 256-color palette the next 6^3 indices
            // enumerate the color cube in RGB order, blue changing fastest.
            // Recover the base-6 digits of n - 16 = 36r + 6g + b.
            Self::Indexed(n @ 16..=231) => {
                const LEVELS: [u8; 6] = [0, 95, 135, 175, 215, 255];
                let i = usize::from(n - 16);
                [LEVELS[i / 36], LEVELS[i / 6 % 6], LEVELS[i % 6]]
            }
            // The final 24 entries run from 8 through 238 by tens.
            Self::Indexed(n) => [8 + (n - 232) * 10; 3],
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::display::Display;
    use std::sync::Arc;

    #[test]
    fn cube_and_grayscale_boundaries() {
        for (n, rgb) in [
            (16, [0; 3]),
            (17, [0, 0, 95]),
            (22, [0, 95, 0]),
            (52, [95, 0, 0]),
            (231, [255; 3]),
            (232, [8; 3]),
            (255, [238; 3]),
        ] {
            assert_eq!(Ink::Indexed(n).rgb([42; 3]), rgb);
        }
    }

    #[test]
    fn style_edits_invalidate_only_the_changed_row() {
        let mut display = Display::default();
        let repaint = |fg| {
            format!(
                "\x1b[?25h\x1b[m\x1b[H\x1b[J.\x1b[38;2;{fg};30;40;48;5;232;1;3;4;7m界!\x1b[m.\r\nplain"
            )
        };
        display.update((12, 2), repaint(20).as_bytes());
        let prior = display.frame.clone();
        let row = &prior.rows[0];
        assert_eq!(row.styles.len(), 1);
        assert_eq!(row.styles[0].cols, 1..4);
        let s = row.style_at(1);
        assert_eq!(s, row.style_at(2));
        assert_eq!(s, row.style_at(3));
        assert!(s.bold && s.italic && s.underline && s.inverse && !s.dim);
        assert_eq!(s.colors(), ([8; 3], [20, 30, 40]));
        assert_eq!(row.style_at(4), CellStyle::default());
        assert!(display.update((12, 2), repaint(90).as_bytes()));
        assert!(!Arc::ptr_eq(&prior.rows[0], &display.frame.rows[0]));
        assert!(Arc::ptr_eq(&prior.rows[1], &display.frame.rows[1]));
    }

    #[test]
    fn faint_text_uses_the_displayed_background_even_in_reverse_video() {
        let mut s = CellStyle::default();
        assert_eq!(s.colors(), ([255; 3], [0; 3]));
        s.inverse = true;
        assert_eq!(s.colors(), ([0; 3], [255; 3]));
        s.dim = true;
        assert_eq!(s.colors(), ([127; 3], [255; 3]));
    }
}
