//! Shape retained terminal rows for Rune. Selection belongs to the local
//! view, so moving it leaves the original row and its shaped layout intact.

use rune::{Color, GridRow, Span, TextStyle};
use shellport::{CellStyle, Frame, Row, Selection};
use std::{collections::HashMap, ops::Range, rc::Rc, sync::Arc};

fn color([r, g, b]: [u8; 3]) -> Color {
    Color::srgb_u8(r, g, b)
}

// A single local color pair keeps selected text legible even when the
// program specifies its own background or uses reverse video.
const SELECTED_TEXT: [u8; 3] = [255; 3];
const SELECTED_BG: [u8; 3] = [53, 88, 126];

fn span(bytes: Range<usize>, attr: CellStyle, fg: Color) -> Span {
    let mut span = Span::new(bytes.start, bytes.end).color(fg);
    if attr.bold {
        span = span.bold();
    }
    if attr.italic {
        span = span.italic();
    }
    if attr.underline {
        span = span.underline(fg);
    }
    span
}

/// Columns index bytes in the ASCII line. Split only at style or
/// selection boundaries so Rune receives ordered, non-overlapping spans.
/// The base text is already monospace. Color alone need not affect shaping.
fn spans(row: &Row, selected: Option<&Range<u16>>) -> Vec<Span> {
    let mut out = Vec::with_capacity(row.styles.len());
    let mut push = |cols: Range<u16>, attr: CellStyle, active: bool| {
        if !cols.is_empty() && (active || attr != CellStyle::default()) {
            let fg = if active {
                SELECTED_TEXT
            } else {
                attr.colors().0
            };
            out.push(span(
                usize::from(cols.start)..usize::from(cols.end),
                attr,
                color(fg),
            ));
        }
    };
    let mut paint = |cols: Range<u16>, attr: CellStyle| {
        if let Some(s) = selected
            && cols.start < s.end
            && s.start < cols.end
        {
            let start = cols.start.max(s.start);
            let end = cols.end.min(s.end);
            push(cols.start..start, attr, false);
            push(start..end, attr, true);
            push(end..cols.end, attr, false);
        } else {
            push(cols, attr, false);
        }
    };
    let mut x = 0;
    for run in &row.styles {
        paint(x..run.cols.start, CellStyle::default());
        paint(run.cols.clone(), run.style);
        x = run.cols.end;
    }
    if let Some(s) = selected {
        paint(x..s.end, CellStyle::default());
    }
    out
}

fn layout(row: &Row, style: TextStyle, selected: Option<&Range<u16>>) -> GridRow {
    let mut grid = GridRow::new(row.text.clone(), spans(row, selected), style)
        .byte_order(true)
        .wraps(row.wrapped);

    // A later fill covers an earlier one. Place the selection last,
    // underneath both the ASCII line and any pinned glyphs.
    for run in &row.styles {
        let bg = run.style.colors().1;
        if bg != [0; 3] {
            grid = grid.fill(run.cols.start, run.cols.end, color(bg));
        }
    }
    if let Some(s) = selected {
        grid = grid.fill(s.start, s.end, color(SELECTED_BG));
    }

    // Pinned text has its own UTF-8 coordinates. Apply the lead cell's
    // attributes to the entire cluster, even across multiple columns.
    for glyph in &row.glyphs {
        let attr = row.style_at(glyph.col);
        let fg = if selected.is_some_and(|s| s.contains(&glyph.col)) {
            color(SELECTED_TEXT)
        } else {
            color(attr.colors().0)
        };
        grid = if attr.bold || attr.italic || attr.underline {
            grid.cell_rich(
                glyph.col,
                glyph.width,
                glyph.text.clone(),
                vec![span(0..glyph.text.len(), attr, fg)],
                style,
                fg,
            )
        } else {
            grid.cell(glyph.col, glyph.width, glyph.text.clone(), style, fg)
        };
    }
    grid
}

#[derive(Clone)]
struct Line {
    row: Arc<Row>,
    normal: Rc<GridRow>,
    selected: Option<(Range<u16>, Rc<GridRow>)>,
}

#[derive(Default)]
pub(super) struct Cache {
    rows: Vec<Line>,
    metrics: [f32; 2],
}

impl Cache {
    pub(super) fn prepare(
        &mut self,
        frame: &Frame,
        font: f32,
        height: f32,
        highlight: Option<Selection>,
    ) -> Vec<Rc<GridRow>> {
        if self.metrics != [font, height] {
            self.metrics = [font, height];
            self.rows.clear();
        }
        let style = TextStyle::new(font, 400.).lh(height).mono();

        // Cursor-only frames avoid the index. Otherwise retain just the
        // current viewport, including moved rows. Each key has an owning
        // Arc in its value throughout the lookup, preventing address reuse.
        if self.rows.len() != frame.rows.len()
            || self
                .rows
                .iter()
                .zip(&frame.rows)
                .any(|(line, row)| !Arc::ptr_eq(&line.row, row))
        {
            let mut kept: HashMap<_, _> = self
                .rows
                .drain(..)
                .map(|line| (Arc::as_ptr(&line.row), line))
                .collect();
            self.rows.extend(frame.rows.iter().map(|row| {
                kept.entry(Arc::as_ptr(row))
                    .or_insert_with(|| Line {
                        row: row.clone(),
                        normal: Rc::new(layout(row, style, None)),
                        selected: None,
                    })
                    .clone()
            }));
        }

        // Rebuild only changed highlight extents. While dragging across
        // rows, the fully selected middle lines keep their existing layout.
        self.rows
            .iter_mut()
            .enumerate()
            .map(|(y, line)| {
                let Some(cols) = highlight.and_then(|s| s.columns(y as u16, frame.cols)) else {
                    line.selected = None;
                    return line.normal.clone();
                };
                if let Some((previous, grid)) = &line.selected
                    && *previous == cols
                {
                    return grid.clone();
                }
                let grid = Rc::new(layout(&line.row, style, Some(&cols)));
                line.selected = Some((cols, grid.clone()));
                grid
            })
            .collect()
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use shellport::{Glyph, StyleRun};

    #[test]
    fn selection_keeps_rune_rows_reusable_until_zoom_changes() {
        let frame = Frame {
            cols: 3,
            rows: ["one", "two", "end"]
                .map(|s| {
                    Arc::new(Row {
                        text: s.into(),
                        ..Row::default()
                    })
                })
                .into(),
            cursor: None,
        };
        let mut cache = Cache::default();
        let original = cache.prepare(&frame, 15., 19., None);
        let first = cache.prepare(&frame, 15., 19., frame.selection((1, 0), (0, 1)));
        let second = cache.prepare(&frame, 15., 19., frame.selection((1, 0), (2, 1)));
        assert_eq!(second[0].fill_count(), 1);
        assert!(Rc::ptr_eq(&first[0], &second[0]));
        assert!(!Rc::ptr_eq(&first[1], &second[1]));
        assert!(Rc::ptr_eq(&original[2], &second[2]));

        let cleared = cache.prepare(&frame, 15., 19., None);
        assert!(original.iter().zip(&cleared).all(|(a, b)| Rc::ptr_eq(a, b)));
        let zoom = cache.prepare(&frame, 18., 23., None);
        assert!(cleared.iter().zip(&zoom).all(|(a, b)| !Rc::ptr_eq(a, b)));
        assert_eq!(zoom[0].style().size, 18.);
        assert_eq!(zoom[0].style().line_height, 23.);
    }

    #[test]
    fn selection_over_a_styled_cluster_uses_cell_and_utf8_ranges() {
        let mut parser = vt100::Parser::new(1.try_into().unwrap(), 4.try_into().unwrap(), 0);
        parser.process("\x1b[31;42;1;3;4mA界B".as_bytes());
        let style = CellStyle::from(parser.screen().cell(0, 0).unwrap());
        let row = Row {
            text: "A  B".into(),
            wrapped: true,
            glyphs: vec![Glyph {
                col: 1,
                width: 2,
                text: "界".into(),
            }],
            styles: vec![StyleRun { cols: 0..4, style }],
            ..Row::default()
        };
        let font = TextStyle::new(15., 400.).lh(19.).mono();
        let grid = layout(&row, font, Some(&(1..3)));
        assert!(grid.is_wrapped());
        assert_eq!(grid.fill_count(), 2);
        let spans = grid.spans();
        assert_eq!(spans.len(), 3);
        assert_eq!((spans[1].start, spans[1].end), (1, 3));
        assert_eq!(spans[1].color, Some(color(SELECTED_TEXT)));
        assert_eq!(spans[2].color, spans[0].color);
        let glyph = &grid.cell_spans(1)[0];
        assert_eq!((glyph.start, glyph.end), (0, 3));
        assert_eq!(glyph.color, spans[1].color);
        assert!(glyph.italic && glyph.weight.is_some() && glyph.underline.is_some());
    }
}
