use std::fmt::Write as _;

use alacritty_terminal::grid::{Charsets, Cursor, Dimensions, Grid};
use alacritty_terminal::index::{Column, Line};
use alacritty_terminal::term::cell::{Cell, Flags, Hyperlink};
use alacritty_terminal::term::{Term, TermMode};
use alacritty_terminal::vte::ansi::{
    CharsetIndex, Color, CursorShape, CursorStyle, Handler, KeyboardModes,
    KeyboardModesApplyBehavior, ModifyOtherKeys, NamedColor, StandardCharset,
};

use crate::handler::{
    is_default_bg, EventCollector, ExtMouseEncoding, KittyKeyboardState, SidecarState,
};

/// Synchronized reset header emitted at the start of every snapshot (never emits `\x1b[3J`).
///
/// Uses `\x1b[H\x1b[J` (CUP home + ED 0) rather than `\x1b[2J\x1b[H` because Alacritty's
/// `ED 2` (`clear_viewport`) pushes a phantom blank line into scrollback even on an empty grid,
/// whereas `CUP(1,1) + ED(0)` clears the full visible viewport in place across all terminals.
const SNAPSHOT_HEADER: &[u8] = b"\x1b[?2026h\x1b[?25l\x1b[0m\x1b[r\x1b[?6l\x1b[?7h\x1b[H\x1b[J";

/// Neutralize OSC 8, IRM, LNM, and G0..G3 graphic charsets before painting grid cells.
const NEUTRALIZE_CHARSET_AND_MODES: &[u8] =
    b"\x1b]8;;\x1b\\\x1b[4l\x1b[20l\x1b(B\x1b)B\x1b*B\x1b+B\x0f";

/// Reset pen SGR, OSC 8 hyperlink, and G0..G3 charsets back to clean ASCII defaults.
const RESET_PEN_AND_CHARSETS: &[u8] = b"\x1b[0m\x1b]8;;\x1b\\\x1b(B\x1b)B\x1b*B\x1b+B\x0f";

/// Subset of `Flags` that map to SGR style parameters.
const STYLE_FLAGS_MASK: Flags = Flags::BOLD
    .union(Flags::DIM)
    .union(Flags::ITALIC)
    .union(Flags::ALL_UNDERLINES)
    .union(Flags::INVERSE)
    .union(Flags::HIDDEN)
    .union(Flags::STRIKEOUT);

/// Comparable SGR style state for incremental diffing.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
struct CellStyle {
    fg: Color,
    bg: Color,
    flags: Flags,
    underline_color: Option<Color>,
}

impl Default for CellStyle {
    fn default() -> Self {
        Self {
            fg: Color::Named(NamedColor::Foreground),
            bg: Color::Named(NamedColor::Background),
            flags: Flags::empty(),
            underline_color: None,
        }
    }
}

impl CellStyle {
    #[inline]
    fn from_cell(cell: &Cell) -> Self {
        Self {
            fg: cell.fg,
            bg: cell.bg,
            flags: cell.flags & STYLE_FLAGS_MASK,
            underline_color: cell.underline_color(),
        }
    }

    #[inline]
    fn is_default(&self) -> bool {
        *self == Self::default()
    }
}

/// Active pen state (SGR + OSC 8 hyperlink) during ANSI snapshot emission.
#[derive(Default)]
struct PenState {
    style: CellStyle,
    hyperlink: Option<Hyperlink>,
}

impl PenState {
    fn sync(&mut self, cell: &Cell, out: &mut Vec<u8>) {
        let target_style = CellStyle::from_cell(cell);
        if target_style != self.style {
            emit_sgr_diff(&self.style, &target_style, out);
            self.style = target_style;
        }

        let target_link = cell.hyperlink();
        if target_link != self.hyperlink {
            match &target_link {
                Some(link) => emit_osc8_open(link, out),
                None => out.extend_from_slice(b"\x1b]8;;\x1b\\"),
            }
            self.hyperlink = target_link;
        }
    }

    fn reset_style(&mut self, out: &mut Vec<u8>) {
        if !self.style.is_default() {
            out.extend_from_slice(b"\x1b[0m");
            self.style = CellStyle::default();
        }
    }

    fn close_hyperlink(&mut self, out: &mut Vec<u8>) {
        if self.hyperlink.is_some() {
            out.extend_from_slice(b"\x1b]8;;\x1b\\");
            self.hyperlink = None;
        }
    }
}

/// Returns `true` if a cell is a trailing blank that can safely be trimmed on non-wrapped rows.
///
/// Spaces with non-default background, inverse, underline, strikeout, or hyperlink are preserved
/// so BCE visuals and clickable regions remain lossless.
#[inline]
fn is_trimmable_blank(cell: &Cell) -> bool {
    cell.c == ' '
        && cell.zerowidth().map_or(true, <[char]>::is_empty)
        && is_default_bg(cell.bg)
        && !cell.flags.intersects(
            Flags::INVERSE
                | Flags::ALL_UNDERLINES
                | Flags::STRIKEOUT
                | Flags::WIDE_CHAR
                | Flags::WIDE_CHAR_SPACER
                | Flags::LEADING_WIDE_CHAR_SPACER,
        )
        && cell.hyperlink().is_none()
}

/// Compute the number of leading columns to emit on a non-wrapped row.
fn trimmed_row_len(row: &alacritty_terminal::grid::Row<Cell>, cols: usize) -> usize {
    for col in (0..cols).rev() {
        if !is_trimmable_blank(&row[Column(col)]) {
            return col + 1;
        }
    }
    0
}

#[inline]
fn push_char_utf8(c: char, out: &mut Vec<u8>) {
    let mut buf = [0u8; 4];
    out.extend_from_slice(c.encode_utf8(&mut buf).as_bytes());
}

fn emit_osc8_open(link: &Hyperlink, out: &mut Vec<u8>) {
    out.extend_from_slice(b"\x1b]8;id=");
    out.extend_from_slice(link.id().as_bytes());
    out.push(b';');
    out.extend_from_slice(link.uri().as_bytes());
    out.extend_from_slice(b"\x1b\\");
}

fn push_sep(out: &mut Vec<u8>, first: &mut bool) {
    if *first {
        *first = false;
    } else {
        out.push(b';');
    }
}

fn push_u8_decimal(val: u8, out: &mut Vec<u8>) {
    if val >= 100 {
        out.push(b'0' + (val / 100));
        out.push(b'0' + ((val / 10) % 10));
        out.push(b'0' + (val % 10));
    } else if val >= 10 {
        out.push(b'0' + (val / 10));
        out.push(b'0' + (val % 10));
    } else {
        out.push(b'0' + val);
    }
}

fn emit_fg_color(color: Color, out: &mut Vec<u8>) {
    match color {
        Color::Named(named) => match named {
            NamedColor::Black | NamedColor::DimBlack => out.extend_from_slice(b"30"),
            NamedColor::Red | NamedColor::DimRed => out.extend_from_slice(b"31"),
            NamedColor::Green | NamedColor::DimGreen => out.extend_from_slice(b"32"),
            NamedColor::Yellow | NamedColor::DimYellow => out.extend_from_slice(b"33"),
            NamedColor::Blue | NamedColor::DimBlue => out.extend_from_slice(b"34"),
            NamedColor::Magenta | NamedColor::DimMagenta => out.extend_from_slice(b"35"),
            NamedColor::Cyan | NamedColor::DimCyan => out.extend_from_slice(b"36"),
            NamedColor::White | NamedColor::DimWhite => out.extend_from_slice(b"37"),
            NamedColor::BrightBlack => out.extend_from_slice(b"90"),
            NamedColor::BrightRed => out.extend_from_slice(b"91"),
            NamedColor::BrightGreen => out.extend_from_slice(b"92"),
            NamedColor::BrightYellow => out.extend_from_slice(b"93"),
            NamedColor::BrightBlue => out.extend_from_slice(b"94"),
            NamedColor::BrightMagenta => out.extend_from_slice(b"95"),
            NamedColor::BrightCyan => out.extend_from_slice(b"96"),
            NamedColor::BrightWhite => out.extend_from_slice(b"97"),
            NamedColor::Foreground
            | NamedColor::Background
            | NamedColor::Cursor
            | NamedColor::BrightForeground
            | NamedColor::DimForeground => out.extend_from_slice(b"39"),
        },
        Color::Indexed(idx) => {
            out.extend_from_slice(b"38;5;");
            push_u8_decimal(idx, out);
        }
        Color::Spec(rgb) => {
            out.extend_from_slice(b"38;2;");
            push_u8_decimal(rgb.r, out);
            out.push(b';');
            push_u8_decimal(rgb.g, out);
            out.push(b';');
            push_u8_decimal(rgb.b, out);
        }
    }
}

fn emit_bg_color(color: Color, out: &mut Vec<u8>) {
    match color {
        Color::Named(named) => match named {
            NamedColor::Black | NamedColor::DimBlack => out.extend_from_slice(b"40"),
            NamedColor::Red | NamedColor::DimRed => out.extend_from_slice(b"41"),
            NamedColor::Green | NamedColor::DimGreen => out.extend_from_slice(b"42"),
            NamedColor::Yellow | NamedColor::DimYellow => out.extend_from_slice(b"43"),
            NamedColor::Blue | NamedColor::DimBlue => out.extend_from_slice(b"44"),
            NamedColor::Magenta | NamedColor::DimMagenta => out.extend_from_slice(b"45"),
            NamedColor::Cyan | NamedColor::DimCyan => out.extend_from_slice(b"46"),
            NamedColor::White | NamedColor::DimWhite => out.extend_from_slice(b"47"),
            NamedColor::BrightBlack => out.extend_from_slice(b"100"),
            NamedColor::BrightRed => out.extend_from_slice(b"101"),
            NamedColor::BrightGreen => out.extend_from_slice(b"102"),
            NamedColor::BrightYellow => out.extend_from_slice(b"103"),
            NamedColor::BrightBlue => out.extend_from_slice(b"104"),
            NamedColor::BrightMagenta => out.extend_from_slice(b"105"),
            NamedColor::BrightCyan => out.extend_from_slice(b"106"),
            NamedColor::BrightWhite => out.extend_from_slice(b"107"),
            NamedColor::Foreground
            | NamedColor::Background
            | NamedColor::Cursor
            | NamedColor::BrightForeground
            | NamedColor::DimForeground => out.extend_from_slice(b"49"),
        },
        Color::Indexed(idx) => {
            out.extend_from_slice(b"48;5;");
            push_u8_decimal(idx, out);
        }
        Color::Spec(rgb) => {
            out.extend_from_slice(b"48;2;");
            push_u8_decimal(rgb.r, out);
            out.push(b';');
            push_u8_decimal(rgb.g, out);
            out.push(b';');
            push_u8_decimal(rgb.b, out);
        }
    }
}

fn emit_underline_color(color: Option<Color>, out: &mut Vec<u8>) {
    match color {
        None => out.extend_from_slice(b"59"),
        Some(Color::Spec(rgb)) => {
            // Colon subparameter form (ITU T.416) is universally parsed by vte, xterm, Kitty,
            // Windows Terminal, and xterm.js without confusing `2` with SGR Dim.
            out.extend_from_slice(b"58:2::");
            push_u8_decimal(rgb.r, out);
            out.push(b':');
            push_u8_decimal(rgb.g, out);
            out.push(b':');
            push_u8_decimal(rgb.b, out);
        }
        Some(Color::Indexed(idx)) => {
            out.extend_from_slice(b"58:5:");
            push_u8_decimal(idx, out);
        }
        Some(Color::Named(named)) => {
            let idx = named as usize;
            if idx < 16 {
                out.extend_from_slice(b"58:5:");
                push_u8_decimal(idx as u8, out);
            } else {
                out.extend_from_slice(b"59");
            }
        }
    }
}

/// Emit minimal incremental SGR parameters to transition `current -> target`.
fn emit_sgr_diff(current: &CellStyle, target: &CellStyle, out: &mut Vec<u8>) {
    if target.is_default() {
        out.extend_from_slice(b"\x1b[0m");
        return;
    }

    out.extend_from_slice(b"\x1b[");
    let mut first = true;

    // Bold & Dim share SGR 22 as universal reset (avoid SGR 21 which means DoubleUnderline in xterm).
    let cur_bd = current.flags & (Flags::BOLD | Flags::DIM);
    let tgt_bd = target.flags & (Flags::BOLD | Flags::DIM);
    if cur_bd != tgt_bd {
        let removed_bd = cur_bd & !tgt_bd;
        if !removed_bd.is_empty() {
            push_sep(out, &mut first);
            out.extend_from_slice(b"22");
            if tgt_bd.contains(Flags::BOLD) {
                push_sep(out, &mut first);
                out.push(b'1');
            }
            if tgt_bd.contains(Flags::DIM) {
                push_sep(out, &mut first);
                out.push(b'2');
            }
        } else {
            if tgt_bd.contains(Flags::BOLD) && !cur_bd.contains(Flags::BOLD) {
                push_sep(out, &mut first);
                out.push(b'1');
            }
            if tgt_bd.contains(Flags::DIM) && !cur_bd.contains(Flags::DIM) {
                push_sep(out, &mut first);
                out.push(b'2');
            }
        }
    }

    if current.flags.contains(Flags::ITALIC) != target.flags.contains(Flags::ITALIC) {
        push_sep(out, &mut first);
        if target.flags.contains(Flags::ITALIC) {
            out.push(b'3');
        } else {
            out.extend_from_slice(b"23");
        }
    }

    let cur_ul = current.flags & Flags::ALL_UNDERLINES;
    let tgt_ul = target.flags & Flags::ALL_UNDERLINES;
    if cur_ul != tgt_ul {
        push_sep(out, &mut first);
        if tgt_ul.contains(Flags::UNDERLINE) {
            out.push(b'4');
        } else if tgt_ul.contains(Flags::DOUBLE_UNDERLINE) {
            out.extend_from_slice(b"4:2");
        } else if tgt_ul.contains(Flags::UNDERCURL) {
            out.extend_from_slice(b"4:3");
        } else if tgt_ul.contains(Flags::DOTTED_UNDERLINE) {
            out.extend_from_slice(b"4:4");
        } else if tgt_ul.contains(Flags::DASHED_UNDERLINE) {
            out.extend_from_slice(b"4:5");
        } else {
            out.extend_from_slice(b"24");
        }
    }

    if current.flags.contains(Flags::INVERSE) != target.flags.contains(Flags::INVERSE) {
        push_sep(out, &mut first);
        if target.flags.contains(Flags::INVERSE) {
            out.push(b'7');
        } else {
            out.extend_from_slice(b"27");
        }
    }

    if current.flags.contains(Flags::HIDDEN) != target.flags.contains(Flags::HIDDEN) {
        push_sep(out, &mut first);
        if target.flags.contains(Flags::HIDDEN) {
            out.push(b'8');
        } else {
            out.extend_from_slice(b"28");
        }
    }

    if current.flags.contains(Flags::STRIKEOUT) != target.flags.contains(Flags::STRIKEOUT) {
        push_sep(out, &mut first);
        if target.flags.contains(Flags::STRIKEOUT) {
            out.push(b'9');
        } else {
            out.extend_from_slice(b"29");
        }
    }

    if current.fg != target.fg {
        push_sep(out, &mut first);
        emit_fg_color(target.fg, out);
    }

    if current.bg != target.bg {
        push_sep(out, &mut first);
        emit_bg_color(target.bg, out);
    }

    if current.underline_color != target.underline_color {
        push_sep(out, &mut first);
        emit_underline_color(target.underline_color, out);
    }

    out.push(b'm');
}

fn emit_cell_content(cell: &Cell, pen: &mut PenState, out: &mut Vec<u8>) {
    pen.sync(cell, out);
    let ch = if cell.c.is_control() { ' ' } else { cell.c };
    push_char_utf8(ch, out);
    if let Some(zw) = cell.zerowidth() {
        for &c in zw {
            push_char_utf8(c, out);
        }
    }
}

/// Emit `cursor.template` SGR & OSC 8 brush starting from a reset pen.
fn emit_template_brush(template: &Cell, out: &mut Vec<u8>) {
    let style = CellStyle::from_cell(template);
    if !style.is_default() {
        emit_sgr_diff(&CellStyle::default(), &style, out);
    }
    if let Some(link) = template.hyperlink() {
        emit_osc8_open(&link, out);
    }
}

/// Emit G0..G3 charset designations assuming G0..G3 were previously reset to `Ascii`.
fn emit_charset_designations(charsets: &Charsets, out: &mut Vec<u8>) {
    if charsets[CharsetIndex::G0] == StandardCharset::SpecialCharacterAndLineDrawing {
        out.extend_from_slice(b"\x1b(0");
    }
    if charsets[CharsetIndex::G1] == StandardCharset::SpecialCharacterAndLineDrawing {
        out.extend_from_slice(b"\x1b)0");
    }
    if charsets[CharsetIndex::G2] == StandardCharset::SpecialCharacterAndLineDrawing {
        out.extend_from_slice(b"\x1b*0");
    }
    if charsets[CharsetIndex::G3] == StandardCharset::SpecialCharacterAndLineDrawing {
        out.extend_from_slice(b"\x1b+0");
    }
}

/// Emit active charset invocation (`SI` / `SO`) assuming `G0` is currently invoked.
fn emit_active_charset(active: CharsetIndex, out: &mut Vec<u8>) {
    match active {
        CharsetIndex::G0 => {}
        CharsetIndex::G1 => out.push(0x0e), // SO
        CharsetIndex::G2 | CharsetIndex::G3 => {}
    }
}

/// Position cursor to `cursor.point` and, when `cursor.input_needs_wrap` is set on the last
/// column (and that cell does not carry `WRAPLINE`), re-emit the last column cell (or wide
/// character starting at `cols - 2`) with its exact style so the outer terminal enters the
/// deferred pending-wrap state (`input_needs_wrap = true`) without scrolling.
///
/// Precondition: current charset is ASCII G0 and current pen is reset (default SGR, no OSC 8).
/// Postcondition: current pen is reset (default SGR, no OSC 8) and cursor is positioned with
/// exact `point` & `input_needs_wrap`.
fn emit_cursor_and_pending_wrap(
    grid: &Grid<Cell>,
    cursor: &Cursor<Cell>,
    origin_mode: bool,
    scroll_top_0: usize,
    out: &mut Vec<u8>,
) {
    let cols = grid.columns();
    let rows = grid.screen_lines();
    let line_0 = (cursor.point.line.0.max(0) as usize).min(rows.saturating_sub(1));
    let col_0 = cursor.point.column.0.min(cols.saturating_sub(1));

    let cup_row = if origin_mode {
        line_0.saturating_sub(scroll_top_0) + 1
    } else {
        line_0 + 1
    };

    let row = &grid[Line(line_0 as i32)];
    let can_restore_pending_wrap = cursor.input_needs_wrap
        && col_0 + 1 == cols
        && !row[Column(cols - 1)].flags.contains(Flags::WRAPLINE);

    let mut cup_buf = String::with_capacity(20);
    if can_restore_pending_wrap {
        let last_cell = &row[Column(cols - 1)];
        let mut pen = PenState::default();
        if last_cell.flags.contains(Flags::WIDE_CHAR_SPACER)
            && cols >= 2
            && row[Column(cols - 2)].flags.contains(Flags::WIDE_CHAR)
        {
            // Wide character spans (cols - 2, cols - 1); re-emitting from cols - 2 sets
            // cursor at cols - 1 with `input_needs_wrap = true` and zero scroll.
            let _ = write!(cup_buf, "\x1b[{cup_row};{}H", cols - 1);
            out.extend_from_slice(cup_buf.as_bytes());
            emit_cell_content(&row[Column(cols - 2)], &mut pen, out);
        } else {
            let _ = write!(cup_buf, "\x1b[{cup_row};{cols}H");
            out.extend_from_slice(cup_buf.as_bytes());
            emit_cell_content(last_cell, &mut pen, out);
        }
        // Resetting SGR/OSC 8 does NOT clear `input_needs_wrap`.
        pen.close_hyperlink(out);
        pen.reset_style(out);
    } else {
        let _ = write!(cup_buf, "\x1b[{cup_row};{}H", col_0 + 1);
        out.extend_from_slice(cup_buf.as_bytes());
    }
}

/// Restore the active screen's `DECSC`/`DECRC` saved cursor slot (`grid.saved_cursor`) via `\x1b7`.
///
/// Precondition: `DECSTBM` is full screen, `DECOM` is off, `DECAWM` is on (`?7h`), and pen &
/// charsets are reset to default ASCII G0.
/// Postcondition: pen & charsets are reset to default ASCII G0.
fn emit_saved_cursor_slot(grid: &Grid<Cell>, out: &mut Vec<u8>) {
    let saved = &grid.saved_cursor;
    emit_cursor_and_pending_wrap(grid, saved, false, 0, out);
    emit_charset_designations(&saved.charsets, out);
    emit_template_brush(&saved.template, out);
    out.extend_from_slice(b"\x1b7");
    out.extend_from_slice(RESET_PEN_AND_CHARSETS);
}

/// Emit Primary scrollback + Primary screen rows so that:
/// - When `H > 0`: exactly `H` history rows are pushed into the outer terminal's native
///   scrollback buffer and rows `0..R` align 1:1 with outer viewport rows `1..=R`.
/// - When `H == 0`: only `0..=max(cursor_row, last_non_empty_row)` are emitted.
fn emit_primary_grid(grid: &Grid<Cell>, out: &mut Vec<u8>) {
    let history = grid.history_size();
    let rows = grid.screen_lines();
    let cols = grid.columns();

    let (first_line, last_line) = if history > 0 {
        (-(history as i32), (rows as i32) - 1)
    } else {
        let mut last = grid.cursor.point.line.0.clamp(0, (rows as i32) - 1);
        for r in (0..rows as i32).rev() {
            let row = &grid[Line(r)];
            if row[Column(cols - 1)].flags.contains(Flags::WRAPLINE)
                || trimmed_row_len(row, cols) > 0
            {
                last = last.max(r);
                break;
            }
        }
        (0, last)
    };

    let mut pen = PenState::default();
    let mut pending_wrap = false;

    for line_idx in first_line..=last_line {
        let is_last_emitted = line_idx == last_line;
        let row = &grid[Line(line_idx)];
        let last_cell = &row[Column(cols - 1)];
        let has_wrap = last_cell.flags.contains(Flags::WRAPLINE);

        // If this row ended with a LEADING_WIDE_CHAR_SPACER and the next row starts with a wide
        // char, skip emitting the spacer column so the outer terminal's DECAWM automatically
        // wraps the wide char and recreates the spacer + WRAPLINE identically.
        let skip_leading_spacer = !is_last_emitted
            && has_wrap
            && last_cell.flags.contains(Flags::LEADING_WIDE_CHAR_SPACER)
            && grid[Line(line_idx + 1)][Column(0)]
                .flags
                .contains(Flags::WIDE_CHAR);

        let end_col = if skip_leading_spacer {
            cols - 1
        } else if has_wrap {
            cols
        } else {
            let trimmed = trimmed_row_len(row, cols);
            if pending_wrap {
                // Force at least one cell so the preceding row's pending deferred wrap triggers
                // and records WRAPLINE without losing a row.
                trimmed.max(1)
            } else {
                trimmed
            }
        };

        for col in 0..end_col {
            let cell = &row[Column(col)];
            if cell.flags.contains(Flags::WIDE_CHAR_SPACER) {
                if col > 0 && row[Column(col - 1)].flags.contains(Flags::WIDE_CHAR) {
                    continue;
                }
                // Defensive fallback if an orphaned spacer ever exists at col 0.
                pen.sync(cell, out);
                out.push(b' ');
                continue;
            }

            emit_cell_content(cell, &mut pen, out);
        }

        if is_last_emitted {
            pending_wrap = false;
        } else if has_wrap {
            pending_wrap = true;
        } else {
            pending_wrap = false;
            pen.close_hyperlink(out);
            // Reset SGR before CRLF to prevent BCE (Background Color Erase) from tinting the next row.
            pen.reset_style(out);
            out.extend_from_slice(b"\r\n");
        }
    }

    pen.close_hyperlink(out);
    pen.reset_style(out);
}

/// Emit Alternate Screen rows `0..R` using explicit `CUP` positioning (never `\r\n`),
/// preserving `WRAPLINE` on rows `r < R - 1` via natural DECAWM wrap without scrolling, and
/// guarding the bottom-right cell `(R-1, C-1)` with temporary `\x1b[?7l` to prevent scrolling.
fn emit_alt_grid(grid: &Grid<Cell>, out: &mut Vec<u8>) {
    let rows = grid.screen_lines();
    let cols = grid.columns();
    let mut pen = PenState::default();
    let mut cup_buf = String::with_capacity(16);
    let mut pending_wrap = false;

    for r in 0..rows {
        let is_bottom_row = r + 1 == rows;
        let row = &grid[Line(r as i32)];
        let last_cell = &row[Column(cols - 1)];
        let has_wrap = !is_bottom_row && last_cell.flags.contains(Flags::WRAPLINE);
        let skip_leading_spacer = has_wrap
            && last_cell.flags.contains(Flags::LEADING_WIDE_CHAR_SPACER)
            && grid[Line((r + 1) as i32)][Column(0)]
                .flags
                .contains(Flags::WIDE_CHAR);

        let end_col = if skip_leading_spacer {
            cols - 1
        } else if has_wrap || (is_bottom_row && last_cell.flags.contains(Flags::WRAPLINE)) {
            cols
        } else {
            let trimmed = trimmed_row_len(row, cols);
            if pending_wrap {
                trimmed.max(1)
            } else {
                trimmed
            }
        };

        if end_col == 0 && !pending_wrap {
            continue;
        }

        if !pending_wrap {
            cup_buf.clear();
            let _ = write!(cup_buf, "\x1b[{};1H", r + 1);
            out.extend_from_slice(cup_buf.as_bytes());
        }

        for col in 0..end_col {
            let cell = &row[Column(col)];
            if cell.flags.contains(Flags::WIDE_CHAR_SPACER) {
                if col > 0 && row[Column(col - 1)].flags.contains(Flags::WIDE_CHAR) {
                    continue;
                }
                if is_bottom_row && col + 1 == cols {
                    out.extend_from_slice(b"\x1b[?7l");
                }
                pen.sync(cell, out);
                out.push(b' ');
                continue;
            }

            // Guard bottom-right corner write against triggering an unwanted scroll.
            let reaches_bottom_right = is_bottom_row
                && ((cell.flags.contains(Flags::WIDE_CHAR) && col + 2 >= cols)
                    || (!cell.flags.contains(Flags::WIDE_CHAR) && col + 1 == cols));
            if reaches_bottom_right {
                out.extend_from_slice(b"\x1b[?7l");
            }

            emit_cell_content(cell, &mut pen, out);
        }

        if has_wrap {
            pending_wrap = true;
        } else {
            pending_wrap = false;
            pen.close_hyperlink(out);
        }
    }

    pen.close_hyperlink(out);
    pen.reset_style(out);
}

fn emit_kitty_keyboard_state(kitty: &KittyKeyboardState, out: &mut Vec<u8>) {
    let mut buf = String::with_capacity(16);
    for &entry in &kitty.stack {
        buf.clear();
        let _ = write!(buf, "\x1b[>{}u", entry.bits());
        out.extend_from_slice(buf.as_bytes());
    }
    let stack_top = kitty.stack.last().copied().unwrap_or(KeyboardModes::NO_MODE);
    if kitty.current != stack_top {
        buf.clear();
        let _ = write!(buf, "\x1b[={};1u", kitty.current.bits());
        out.extend_from_slice(buf.as_bytes());
    }
}

fn cursor_style_to_decscusr(style: CursorStyle) -> u8 {
    match (style.shape, style.blinking) {
        (CursorShape::Block, true) => 1,
        (CursorShape::Block, false) => 2,
        (CursorShape::Underline, true) => 3,
        (CursorShape::Underline, false) => 4,
        (CursorShape::Beam, true) => 5,
        (CursorShape::Beam, false) => 6,
        (CursorShape::HollowBlock | CursorShape::Hidden, _) => 0,
    }
}

/// Serialize full terminal state (Primary Scrollback + Primary Screen + optional Alt Screen +
/// saved DECSC slot + all tracked terminal modes, charsets, cursor, pending wrap, active brush,
/// and live continuation bytes for unclosed `?2026h` sync frames or incomplete parser sequences)
/// into a lossless ANSI byte stream.
///
/// Guarantees that internal `term` and `sidecar` state is 100% unchanged upon return.
pub(crate) fn serialize_snapshot(
    term: &mut Term<EventCollector>,
    sidecar: &mut SidecarState,
    sync_buffer: &[u8],
    pending_parser_tail: &[u8],
) -> Vec<u8> {
    let in_alt = term.mode().contains(TermMode::ALT_SCREEN);
    let sync_output = sidecar.sync_output;

    let estimated_cap = (term.screen_lines()
        + sidecar
            .saved_primary_history_lines
            .max(term.grid().history_size()))
    .saturating_mul(term.columns().min(160))
    .saturating_add(sync_buffer.len())
    .saturating_add(pending_parser_tail.len())
    .clamp(1024, 2 * 1024 * 1024);
    let mut out = Vec::with_capacity(estimated_cap);

    // 1. Synchronized reset header (explicitly no `\x1b[3J`).
    out.extend_from_slice(SNAPSHOT_HEADER);
    // Neutralize any stale hyperlink / IRM / LNM / DEC graphic charset on the outer terminal.
    out.extend_from_slice(NEUTRALIZE_CHARSET_AND_MODES);

    // 2. Primary Scrollback + Primary Screen (and Alt Screen if active).
    if in_alt {
        // Lossless double-buffer read:
        // Clone alt_grid (zero scrollback) -> swap_alt() to read Primary+Scrollback ->
        // swap_alt() back to Alt -> restore cloned alt_grid + exact Kitty mode bits.
        let saved_alt_grid = term.grid().clone();
        term.swap_alt();

        sidecar.saved_primary_history_lines = term.grid().history_size();
        emit_primary_grid(term.grid(), &mut out);

        // Restore Primary cursor position & pending-wrap, Kitty stack, G0..G3 charsets, and
        // Primary `cursor.template` SGR/OSC8 BEFORE `\x1b[?1049h` so exiting Alt Screen later
        // restores Primary's exact cursor, brush, charsets, and Kitty stack.
        let prim_grid = term.grid();
        emit_cursor_and_pending_wrap(prim_grid, &prim_grid.cursor, false, 0, &mut out);
        emit_kitty_keyboard_state(&sidecar.kitty_primary, &mut out);
        emit_charset_designations(&prim_grid.cursor.charsets, &mut out);
        emit_template_brush(&prim_grid.cursor.template, &mut out);

        // Swap back to Alt and restore the cloned Alt grid verbatim.
        term.swap_alt();
        *term.grid_mut() = saved_alt_grid;
        Handler::set_keyboard_mode(
            term,
            sidecar.kitty_alt.current,
            KeyboardModesApplyBehavior::Replace,
        );

        // Enter Alt Screen on the outer terminal, neutralize pen & charsets so Primary's
        // template/charsets cannot bleed into Alt grid painting, then paint Alt via explicit CUP.
        out.extend_from_slice(b"\x1b[?1049h");
        out.extend_from_slice(RESET_PEN_AND_CHARSETS);
        out.extend_from_slice(b"\x1b[?7h");
        emit_alt_grid(term.grid(), &mut out);
        // Re-enable `?7h` in case `emit_alt_grid` disabled it for the bottom-right corner cell.
        out.extend_from_slice(b"\x1b[?7h");
    } else {
        // #78: If `?47l` preserved an inactive Alternate Screen, populate it via `?47h ... ?47l`
        // BEFORE drawing Primary, then immediately clear Primary viewport with `\x1b[H\x1b[J`
        // (zero side effects even if an outer terminal ignores `?47`).
        if let Some(ref preserved_alt) = sidecar.preserved_alt_grid {
            out.extend_from_slice(b"\x1b[?47h");
            emit_alt_grid(preserved_alt, &mut out);
            out.extend_from_slice(b"\x1b[?7h");
            emit_saved_cursor_slot(preserved_alt, &mut out);
            emit_cursor_and_pending_wrap(preserved_alt, &preserved_alt.cursor, false, 0, &mut out);
            emit_charset_designations(&preserved_alt.cursor.charsets, &mut out);
            emit_template_brush(&preserved_alt.cursor.template, &mut out);
            out.extend_from_slice(b"\x1b[?47l");
            out.extend_from_slice(RESET_PEN_AND_CHARSETS);
            out.extend_from_slice(b"\x1b[?7h\x1b[H\x1b[J");
        }

        sidecar.saved_primary_history_lines = term.grid().history_size();
        emit_primary_grid(term.grid(), &mut out);
    }

    // 3. Restore active screen's DECSC saved cursor slot (`grid.saved_cursor`) while DECSTBM is
    //    full screen, DECOM is off, DECAWM is on, and charsets/pen are reset.
    emit_saved_cursor_slot(term.grid(), &mut out);

    // 4. Strict control-mode restoration order:
    //    DECSTBM -> DECOM -> DECAWM -> DECSCUSR -> CUP (+ pending wrap) -> ?25 -> IRM/LNM ->
    //    DECCKM/DECKPAM/Mouse/Paste/Focus/Kitty/modifyOtherKeys/Title -> G0..G3 & active charset ->
    //    cursor.template SGR & OSC 8 -> ?2026l -> (?2026h + sync_buffer | pending_parser_tail).
    let mode = *term.mode();
    let mut buf = String::with_capacity(32);

    // 4.1 DECSTBM scrolling margins (must precede DECOM & CUP because DECSTBM homes cursor).
    if let Some((top, bottom)) = sidecar.scroll_region {
        buf.clear();
        let _ = write!(buf, "\x1b[{top};{bottom}r");
        out.extend_from_slice(buf.as_bytes());
    }

    // 4.2 DECOM Origin Mode (must precede CUP so CUP uses scroll-region-relative row).
    let origin_mode = mode.contains(TermMode::ORIGIN);
    if origin_mode {
        out.extend_from_slice(b"\x1b[?6h");
    }

    // 4.3 DECAWM Auto-Wrap.
    if mode.contains(TermMode::LINE_WRAP) {
        out.extend_from_slice(b"\x1b[?7h");
    } else {
        out.extend_from_slice(b"\x1b[?7l");
    }

    // 4.4 DECSCUSR cursor shape & blinking.
    let decscusr = if sidecar.cursor_style_explicit {
        cursor_style_to_decscusr(term.cursor_style())
    } else {
        0
    };
    buf.clear();
    let _ = write!(buf, "\x1b[{decscusr} q");
    out.extend_from_slice(buf.as_bytes());

    // 4.5 Final CUP cursor positioning + deferred pending-wrap (`input_needs_wrap`) restoration.
    //     None of the subsequent sequences (visibility, modes, charsets, SGR, OSC 8) clear
    //     `input_needs_wrap`, and no further `CUP` is emitted after this point.
    let scroll_top_0 = sidecar
        .scroll_region
        .map_or(0, |(top, _)| top.saturating_sub(1));
    emit_cursor_and_pending_wrap(
        term.grid(),
        &term.grid().cursor,
        origin_mode,
        scroll_top_0,
        &mut out,
    );

    // 4.6 Cursor visibility (?25). Header hid cursor with `?25l`.
    if mode.contains(TermMode::SHOW_CURSOR) {
        out.extend_from_slice(b"\x1b[?25h");
    }

    // 4.7 Public modes (IRM / LNM).
    if mode.contains(TermMode::INSERT) {
        out.extend_from_slice(b"\x1b[4h");
    }
    if mode.contains(TermMode::LINE_FEED_NEW_LINE) {
        out.extend_from_slice(b"\x1b[20h");
    }

    // 4.8 Keyboard, mouse, paste, focus, Kitty keyboard, modifyOtherKeys, window title.
    if mode.contains(TermMode::APP_CURSOR) {
        out.extend_from_slice(b"\x1b[?1h");
    }
    if mode.contains(TermMode::APP_KEYPAD) {
        out.extend_from_slice(b"\x1b=");
    }

    // Mouse tracking protocol (mutually exclusive).
    if sidecar.mouse_x10 {
        out.extend_from_slice(b"\x1b[?9h");
    } else if mode.contains(TermMode::MOUSE_REPORT_CLICK) {
        out.extend_from_slice(b"\x1b[?1000h");
    } else if mode.contains(TermMode::MOUSE_DRAG) {
        out.extend_from_slice(b"\x1b[?1002h");
    } else if mode.contains(TermMode::MOUSE_MOTION) {
        out.extend_from_slice(b"\x1b[?1003h");
    }

    // Mouse coordinate encoding (mutually exclusive).
    match sidecar.ext_mouse_encoding {
        Some(ExtMouseEncoding::Urxvt) => out.extend_from_slice(b"\x1b[?1015h"),
        Some(ExtMouseEncoding::SgrPixels) => out.extend_from_slice(b"\x1b[?1016h"),
        None => {
            if mode.contains(TermMode::UTF8_MOUSE) {
                out.extend_from_slice(b"\x1b[?1005h");
            } else if mode.contains(TermMode::SGR_MOUSE) {
                out.extend_from_slice(b"\x1b[?1006h");
            }
        }
    }

    if mode.contains(TermMode::BRACKETED_PASTE) {
        out.extend_from_slice(b"\x1b[?2004h");
    }
    if mode.contains(TermMode::FOCUS_IN_OUT) {
        out.extend_from_slice(b"\x1b[?1004h");
    }

    // Active screen Kitty Keyboard Protocol stack.
    emit_kitty_keyboard_state(sidecar.active_kitty(in_alt), &mut out);

    match sidecar.modify_other_keys {
        ModifyOtherKeys::Reset => {}
        ModifyOtherKeys::EnableExceptWellDefined => out.extend_from_slice(b"\x1b[>4;1m"),
        ModifyOtherKeys::EnableAll => out.extend_from_slice(b"\x1b[>4;2m"),
    }

    // #77: Restore window title stack (bottom -> top via CSI 22 t) followed by active title.
    let mut emitted_any_title = false;
    for entry in &sidecar.title_stack {
        match entry {
            Some(t) => {
                out.extend_from_slice(b"\x1b]2;");
                out.extend_from_slice(t.as_bytes());
                out.extend_from_slice(b"\x07\x1b[22t");
                emitted_any_title = true;
            }
            None => {
                if emitted_any_title {
                    out.extend_from_slice(b"\x1b]2;\x07\x1b[22t");
                } else {
                    out.extend_from_slice(b"\x1b[22t");
                }
            }
        }
    }
    if let Some(ref title) = sidecar.title {
        out.extend_from_slice(b"\x1b]2;");
        out.extend_from_slice(title.as_bytes());
        out.push(0x07);
    } else if emitted_any_title {
        out.extend_from_slice(b"\x1b]2;\x07");
    }

    // 4.9 Restore active screen's G0..G3 graphic charsets and active charset slot (SI / SO).
    emit_charset_designations(&term.grid().cursor.charsets, &mut out);
    emit_active_charset(sidecar.active_charset, &mut out);

    // 4.10 Restore active cursor.template brush (SGR + OSC 8) for subsequent live passthrough bytes.
    emit_template_brush(&term.grid().cursor.template, &mut out);

    // 4.11 Commit synchronized snapshot frame, then append live cutover continuation bytes:
    //      - If inside an unclosed unexpired `?2026h` frame: re-open `\x1b[?2026h` and replay the
    //        raw buffered bytes received inside that sync frame (never duplicating parser tail).
    //      - Otherwise, if the committed byte stream ended mid-sequence (incomplete UTF-8 / ESC /
    //        CSI / OSC / DCS / APC / PM / SOS): append those raw trailing bytes verbatim so the
    //        very next live byte completes the sequence seamlessly.
    out.extend_from_slice(b"\x1b[?2026l");
    if sync_output {
        out.extend_from_slice(b"\x1b[?2026h");
        out.extend_from_slice(sync_buffer);
    } else if !pending_parser_tail.is_empty() {
        out.extend_from_slice(pending_parser_tail);
    }

    out
}
