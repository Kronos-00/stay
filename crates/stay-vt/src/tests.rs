use std::thread;
use std::time::Duration;

use alacritty_terminal::grid::Dimensions;
use alacritty_terminal::index::{Column, Line};
use alacritty_terminal::term::cell::{Cell, Flags};
use alacritty_terminal::term::TermMode;
use alacritty_terminal::vte::ansi::{Color, CursorShape, CursorStyle, ModifyOtherKeys, NamedColor, Rgb};

use crate::handler::{ExtMouseEncoding, MAX_HYPERLINK_BYTES, MAX_TITLE_BYTES, MAX_ZEROWIDTH_PER_CELL};
use crate::{
    DetachCleanupState, ScrollbackLimit, ShadowTerminal, TermSize, MAX_TERM_CELLS, MAX_TERM_COLS,
    MAX_TERM_ROWS,
};

/// Extract trimmed text of a given grid line (can be negative for scrollback).
fn line_text(st: &ShadowTerminal, line: i32) -> String {
    let grid = st.term.grid();
    let cols = grid.columns();
    let row = &grid[Line(line)];
    let mut s = String::new();
    for col in 0..cols {
        let cell = &row[Column(col)];
        if cell.flags.contains(Flags::WIDE_CHAR_SPACER) {
            continue;
        }
        s.push(cell.c);
        if let Some(zw) = cell.zerowidth() {
            for &c in zw {
                s.push(c);
            }
        }
    }
    s.trim_end().to_owned()
}

/// Assert two cells are visually & semantically equivalent (character, zerowidth, fg, bg,
/// style/wrap/wide flags, underline color, and hyperlink URI+ID).
fn assert_cell_eq(a: &Cell, b: &Cell, ctx: &str) {
    assert_eq!(a.c, b.c, "char mismatch at {ctx}");
    assert_eq!(
        a.zerowidth().unwrap_or(&[]),
        b.zerowidth().unwrap_or(&[]),
        "zerowidth mismatch at {ctx}"
    );
    assert_eq!(a.fg, b.fg, "fg mismatch at {ctx}");
    assert_eq!(a.bg, b.bg, "bg mismatch at {ctx}");
    assert_eq!(a.flags, b.flags, "flags mismatch at {ctx}");
    assert_eq!(
        a.underline_color(),
        b.underline_color(),
        "underline_color mismatch at {ctx}"
    );
    assert_eq!(
        a.hyperlink().as_ref().map(|h| (h.id(), h.uri())),
        b.hyperlink().as_ref().map(|h| (h.id(), h.uri())),
        "hyperlink mismatch at {ctx}"
    );
}

/// Assert two terminals have identical active grid (including every scrollback row & visible row),
/// cursor position, cursor style, cursor template brush, TermMode, and SidecarState.
fn assert_grids_equal(a: &ShadowTerminal, b: &ShadowTerminal, label: &str) {
    let ga = a.term.grid();
    let gb = b.term.grid();
    assert_eq!(ga.columns(), gb.columns(), "{label}: cols mismatch");
    assert_eq!(ga.screen_lines(), gb.screen_lines(), "{label}: rows mismatch");
    assert_eq!(
        ga.history_size(),
        gb.history_size(),
        "{label}: history_size mismatch"
    );

    let history = ga.history_size() as i32;
    let rows = ga.screen_lines() as i32;
    let cols = ga.columns();

    for line in -history..rows {
        let ra = &ga[Line(line)];
        let rb = &gb[Line(line)];
        for col in 0..cols {
            let ca = &ra[Column(col)];
            let cb = &rb[Column(col)];
            let ctx = format!("{label} line={line} col={col}");
            assert_cell_eq(ca, cb, &ctx);
        }
    }

    assert_eq!(
        ga.cursor.point, gb.cursor.point,
        "{label}: cursor point mismatch"
    );
    assert_eq!(
        ga.cursor.input_needs_wrap, gb.cursor.input_needs_wrap,
        "{label}: cursor input_needs_wrap mismatch"
    );
    assert_eq!(
        ga.cursor.charsets, gb.cursor.charsets,
        "{label}: cursor charsets mismatch"
    );
    assert_cell_eq(
        &ga.cursor.template,
        &gb.cursor.template,
        &format!("{label} cursor.template"),
    );
}

fn assert_modes_equal(a: &ShadowTerminal, b: &ShadowTerminal, label: &str) {
    assert_eq!(a.term.mode(), b.term.mode(), "{label}: TermMode mismatch");
    assert_eq!(
        a.term.cursor_style(),
        b.term.cursor_style(),
        "{label}: cursor_style mismatch"
    );
    assert_eq!(
        a.sidecar.mouse_x10, b.sidecar.mouse_x10,
        "{label}: mouse_x10 mismatch"
    );
    assert_eq!(
        a.sidecar.ext_mouse_encoding, b.sidecar.ext_mouse_encoding,
        "{label}: ext_mouse_encoding mismatch"
    );
    assert_eq!(
        a.sidecar.scroll_region, b.sidecar.scroll_region,
        "{label}: scroll_region mismatch"
    );
    assert_eq!(
        a.sidecar.sync_output, b.sidecar.sync_output,
        "{label}: sync_output mismatch"
    );
    assert_eq!(
        a.sidecar.kitty_primary, b.sidecar.kitty_primary,
        "{label}: kitty_primary mismatch"
    );
    assert_eq!(
        a.sidecar.kitty_alt, b.sidecar.kitty_alt,
        "{label}: kitty_alt mismatch"
    );
    assert_eq!(
        a.sidecar.modify_other_keys, b.sidecar.modify_other_keys,
        "{label}: modify_other_keys mismatch"
    );
    assert_eq!(
        a.sidecar.active_charset, b.sidecar.active_charset,
        "{label}: active_charset mismatch"
    );
    assert_eq!(a.sidecar.title, b.sidecar.title, "{label}: title mismatch");
    assert_eq!(
        a.sidecar.title_stack, b.sidecar.title_stack,
        "{label}: title_stack mismatch"
    );
    assert_eq!(
        a.cleanup_state(),
        b.cleanup_state(),
        "{label}: cleanup_state mismatch"
    );
}

/// QA-signoff cutover equivalence harness:
/// origin processes `prefix` -> snapshot replayed into fresh `replay` -> both process `suffix` ->
/// verify 100% grid, cursor, pending-wrap, template brush, charsets, and mode equivalence.
fn assert_cutover_equiv(
    cols: u16,
    rows: u16,
    prefix: &[u8],
    suffix: &[u8],
    label: &str,
) -> (ShadowTerminal, ShadowTerminal) {
    let mut origin = ShadowTerminal::new(cols, rows, ScrollbackLimit::Lines(100));
    origin.process_output(prefix);

    let snap1 = origin.serialize_snapshot();
    let snap2 = origin.serialize_snapshot();
    assert_eq!(snap1, snap2, "{label}: serialize_snapshot must be idempotent");
    assert!(
        !snap1.windows(4).any(|w| w == b"\x1b[3J"),
        "{label}: snapshot must never emit \\x1b[3J"
    );

    let mut replay = ShadowTerminal::new(cols, rows, ScrollbackLimit::Lines(100));
    replay.process_output(&snap1);

    origin.process_output(suffix);
    replay.process_output(suffix);

    assert_grids_equal(&origin, &replay, label);
    assert_modes_equal(&origin, &replay, label);
    (origin, replay)
}

/// Replay `src`'s snapshot into a brand-new `ShadowTerminal` of the same dimensions and scrollback.
fn round_trip(src: &mut ShadowTerminal) -> ShadowTerminal {
    let snap = src.serialize_snapshot();
    // Never emit ED 3 (`\x1b[3J`) which destroys unrelated outer terminal scrollback.
    assert!(
        !snap.windows(4).any(|w| w == b"\x1b[3J"),
        "snapshot must never emit \\x1b[3J"
    );
    let mut dst = ShadowTerminal::new(src.cols, src.rows, src.scrollback);
    dst.process_output(&snap);
    dst
}

#[test]
fn test_cell_size_and_send_bound() {
    fn assert_send<T: Send>() {}
    assert_send::<ShadowTerminal>();
    assert_eq!(std::mem::size_of::<Cell>(), 24);
    let sz = TermSize { cols: 80, rows: 24 };
    assert_eq!(sz, TermSize { cols: 80, rows: 24 });
}

// ---------------------------------------------------------------------------
// 1. Primary scrollback injection math + round-trip cell-by-cell equivalence
// ---------------------------------------------------------------------------
#[test]
fn test_primary_scrollback_math_and_round_trip() {
    let mut src = ShadowTerminal::new(40, 5, ScrollbackLimit::Lines(100));
    // Write 12 lines (0..12): 0..7 land in scrollback (H = 7), 7..12 on viewport?
    // Actually line 11 ends with \r\n -> cursor sits on row 4 (empty), so:
    // lines 0..8 -> scrollback (H = 8), lines 8,9,10,11,"" -> visible rows 0..5.
    let mut input = String::new();
    for i in 0..12 {
        input.push_str(&format!("row-{i:02}\r\n"));
    }
    input.push_str("prompt$ ");
    src.process_output(input.as_bytes());

    let stats = src.stats();
    assert_eq!(stats.cols, 40);
    assert_eq!(stats.rows, 5);
    assert_eq!(stats.history_lines, 8);
    assert_eq!(stats.max_history_lines, 100);
    assert!(!stats.alt_screen);

    assert_eq!(line_text(&src, -8), "row-00");
    assert_eq!(line_text(&src, -1), "row-07");
    assert_eq!(line_text(&src, 0), "row-08");
    assert_eq!(line_text(&src, 3), "row-11");
    assert_eq!(line_text(&src, 4), "prompt$");

    let dst = round_trip(&mut src);
    assert_grids_equal(&src, &dst, "primary_scrollback_h_gt_0");
    assert_modes_equal(&src, &dst, "primary_scrollback_h_gt_0");
    assert_eq!(dst.stats().history_lines, 8);
}

#[test]
fn test_primary_zero_history_and_bottom_right_no_extra_scroll() {
    // H == 0, sparse lines
    let mut src = ShadowTerminal::new(20, 6, ScrollbackLimit::Lines(50));
    src.process_output(b"\x1b[3;1Hline-3\x1b[5;4Hxy");
    assert_eq!(src.stats().history_lines, 0);
    let dst = round_trip(&mut src);
    assert_grids_equal(&src, &dst, "h_eq_0_sparse");
    assert_eq!(dst.stats().history_lines, 0);

    // Bottom-right cell (R-1, C-1) occupied without wrapping/scrolling
    let mut br = ShadowTerminal::new(10, 4, ScrollbackLimit::Lines(50));
    br.process_output(b"1111111111\r\n2222222222\r\n3333333333\r\n4444444444");
    assert_eq!(br.stats().history_lines, 0);
    assert_eq!(line_text(&br, 3), "4444444444");
    let br_dst = round_trip(&mut br);
    assert_grids_equal(&br, &br_dst, "bottom_right_primary");
    assert_eq!(br_dst.stats().history_lines, 0);
}

// ---------------------------------------------------------------------------
// 2. \r in-place progress bar (1000 updates -> 1 line, exact content)
// ---------------------------------------------------------------------------
#[test]
fn test_cr_progress_bar_1000_updates() {
    let mut src = ShadowTerminal::new(60, 10, ScrollbackLimit::Lines(100));
    src.process_output(b"Downloading package...\r\n");
    for i in 0..=1000 {
        let pct = i / 10;
        let line = format!("\rProgress: [{i:04}/1000] {pct:3}%   ");
        src.process_output(line.as_bytes());
    }

    assert_eq!(src.stats().history_lines, 0);
    assert_eq!(line_text(&src, 0), "Downloading package...");
    assert_eq!(line_text(&src, 1), "Progress: [1000/1000] 100%");
    assert_eq!(line_text(&src, 2), "");
    assert_eq!(src.term.grid().cursor.point.line, Line(1));

    let dst = round_trip(&mut src);
    assert_grids_equal(&src, &dst, "cr_progress_bar");
}

// ---------------------------------------------------------------------------
// 3. Wide chars (CJK, Emoji, LEADING_WIDE_CHAR_SPACER) & zero-width combining
// ---------------------------------------------------------------------------
#[test]
fn test_wide_chars_leading_spacer_and_zerowidth_combining() {
    // Odd column width (9) so a wide char at col 8 forces LEADING_WIDE_CHAR_SPACER + WRAPLINE!
    let mut src = ShadowTerminal::new(9, 6, ScrollbackLimit::Lines(50));
    // 8 ASCII chars fill cols 0..8, then '中' doesn't fit at col 8 -> spacer at (0,8), '中' at (1,0..2)
    src.process_output("12345678中文🚀\r\n".as_bytes());
    // Combining acute accent + Emoji ZWJ family
    src.process_output("caf\u{0065}\u{0301} \u{1f468}\u{200d}\u{1f469}\u{200d}\u{1f467}".as_bytes());

    // Verify LEADING_WIDE_CHAR_SPACER + WRAPLINE was indeed produced at (0, 8)
    let spacer_cell = &src.term.grid()[Line(0)][Column(8)];
    assert!(spacer_cell.flags.contains(Flags::LEADING_WIDE_CHAR_SPACER));
    assert!(spacer_cell.flags.contains(Flags::WRAPLINE));
    assert_eq!(src.term.grid()[Line(1)][Column(0)].c, '中');
    assert!(src.term.grid()[Line(1)][Column(0)]
        .flags
        .contains(Flags::WIDE_CHAR));
    assert!(src.term.grid()[Line(1)][Column(1)]
        .flags
        .contains(Flags::WIDE_CHAR_SPACER));

    // Verify combining mark on 'e'
    assert_eq!(src.term.grid()[Line(2)][Column(3)].c, 'e');
    assert_eq!(
        src.term.grid()[Line(2)][Column(3)].zerowidth(),
        Some(&['\u{0301}'][..])
    );

    // Verify Emoji ZWJ stored in zerowidth of first emoji cell
    assert_eq!(src.term.grid()[Line(2)][Column(5)].c, '\u{1f468}');
    assert_eq!(
        src.term.grid()[Line(2)][Column(5)].zerowidth(),
        Some(&['\u{200d}'][..])
    );

    let dst = round_trip(&mut src);
    assert_grids_equal(&src, &dst, "wide_and_combining");
}

// ---------------------------------------------------------------------------
// 4. Colors (RGB/256/16), all SGR styles, SGR 58, BCE spaces, OSC 8, active brush
// ---------------------------------------------------------------------------
#[test]
fn test_colors_all_sgr_styles_bce_and_osc8() {
    let mut src = ShadowTerminal::new(80, 12, ScrollbackLimit::Lines(50));

    // Row 0: TrueColor fg + 256 bg + Bold + Italic + Undercurl + RGB underline color (SGR 58)
    src.process_output(
        b"\x1b[1;3;4:3;38;2;12;34;56;48;5;208;58:2::255:0:128mStyled\x1b[0m\r\n",
    );
    // Row 1: Dim, DoubleUnderline, Dotted, Dashed, Inverse, Hidden, Strikeout, 16 colors
    src.process_output(
        b"\x1b[2;31;42mDim\x1b[22;1;91;102mBrightBold\x1b[4:2;58:5:196mDbl\x1b[4:4mDot\x1b[4:5mDash\x1b[24;7;8;9mInvHidStr\x1b[0m\r\n",
    );
    // Row 2: BCE boundary - trailing spaces with colored background, then newline; Row 3 must have default bg!
    src.process_output(b"\x1b[44mBlueText   \r\n");
    src.process_output(b"\x1b[0mCleanNextLine\r\n");
    // Row 4: Trailing colored/inverse/underlined/strikeout spaces preserved
    src.process_output(b"A\x1b[41m   \x1b[0m\x1b[7m  \x1b[0m\x1b[4m  \x1b[0m\x1b[9m  \x1b[0m\r\n");
    // Row 5: OSC 8 hyperlinks (explicit id + implicit id)
    src.process_output(
        b"\x1b]8;id=doc1;https://example.com/a\x1b\\LinkA\x1b]8;;\x1b\\ plain \x1b]8;;https://example.com/b\x1b\\LinkB\x1b]8;;\x1b\\\r\n",
    );
    // Row 6: Leave active cursor.template pen non-default (fg RGB + bold + OSC 8 open!)
    src.process_output(b"\x1b[1;38;2;99;88;77m\x1b]8;id=open;https://open.example\x1b\\tail");

    let dst = round_trip(&mut src);
    assert_grids_equal(&src, &dst, "colors_sgr_bce_osc8");

    // Verify Row 3 (CleanNextLine) did NOT get polluted by Row 2's blue background (BCE)
    assert_eq!(
        dst.term.grid()[Line(3)][Column(0)].bg,
        Color::Named(NamedColor::Background)
    );
    // Verify Row 2 trailing blue spaces survived
    assert_eq!(
        dst.term.grid()[Line(2)][Column(10)].bg,
        Color::Named(NamedColor::Blue)
    );
    // Verify SGR 58 RGB underline color survived
    assert_eq!(
        dst.term.grid()[Line(0)][Column(0)].underline_color(),
        Some(Color::Spec(Rgb { r: 255, g: 0, b: 128 }))
    );
    // Verify OSC 8 explicit id & URI survived
    let link = dst.term.grid()[Line(5)][Column(0)]
        .hyperlink()
        .expect("OSC 8 link must survive");
    assert_eq!(link.id(), "doc1");
    assert_eq!(link.uri(), "https://example.com/a");

    // Verify active cursor.template brush (SGR + OSC 8) survived for subsequent live bytes!
    let mut dst = dst;
    src.process_output(b"LIVE");
    dst.process_output(b"LIVE");
    assert_grids_equal(&src, &dst, "post_snapshot_live_brush_continuation");
}

// ---------------------------------------------------------------------------
// 5. WRAPLINE soft-wrap preservation + Resize Reflow (narrow->wide & wide->narrow)
// ---------------------------------------------------------------------------
#[test]
fn test_wrapline_preservation_and_resize_reflow() {
    let mut src = ShadowTerminal::new(10, 6, ScrollbackLimit::Lines(50));
    // 25 chars wrap across 3 rows: [0..10] (WRAPLINE), [10..20] (WRAPLINE), [20..25]
    src.process_output(b"abcdefghijKLMNOPQRST12345\r\n");
    // Also test a WRAPLINE row followed by an empty-looking wrapped row (10 chars + space)
    src.process_output(b"0123456789 ");

    assert!(src.term.grid()[Line(0)][Column(9)]
        .flags
        .contains(Flags::WRAPLINE));
    assert!(src.term.grid()[Line(1)][Column(9)]
        .flags
        .contains(Flags::WRAPLINE));
    assert!(!src.term.grid()[Line(2)][Column(9)]
        .flags
        .contains(Flags::WRAPLINE));
    assert!(src.term.grid()[Line(3)][Column(9)]
        .flags
        .contains(Flags::WRAPLINE));

    // Round-trip BEFORE resize
    let mut dst = round_trip(&mut src);
    assert_grids_equal(&src, &dst, "wrapline_before_resize");

    // Narrow -> Wide reflow (10 -> 30): wrapped 3 rows merge back into 1 logical row!
    assert!(src.resize(30, 6));
    assert!(dst.resize(30, 6));
    assert_eq!(line_text(&src, 0), "abcdefghijKLMNOPQRST12345");
    assert_eq!(line_text(&dst, 0), "abcdefghijKLMNOPQRST12345");
    assert_grids_equal(&src, &dst, "reflow_narrow_to_wide");

    // Wide -> Narrow reflow (30 -> 8)
    assert!(src.resize(8, 10));
    let dst_narrow = round_trip(&mut src);
    assert_grids_equal(&src, &dst_narrow, "reflow_wide_to_narrow");
}

// ---------------------------------------------------------------------------
// 6. Alt Screen (?1049 / ?1047 / ?47) + idempotency + resize in Alt + round-trip
// ---------------------------------------------------------------------------
#[test]
fn test_alt_screen_1049_double_buffer_resize_and_return_to_primary() {
    let mut src = ShadowTerminal::new(30, 6, ScrollbackLimit::Lines(100));
    // Populate Primary scrollback + Primary viewport
    for i in 0..10 {
        src.process_output(format!("prim-{i:02}\r\n").as_bytes());
    }
    src.process_output(b"PRIMARY_PROMPT> ");
    // Push Kitty keyboard mode 1 on Primary before entering Alt
    src.process_output(b"\x1b[>1u");

    let prim_hist_before = src.stats().history_lines;
    assert!(prim_hist_before > 0);

    // Enter Alt Screen (?1049h) + duplicate ?1049h/?1047h/?47h must be idempotent!
    src.process_output(b"\x1b[?1049h");
    src.process_output(b"\x1b[?1049h\x1b[?1047h\x1b[?47h");
    assert!(src.stats().alt_screen);

    // Paint Alt screen including bottom-right cell (R-1, C-1) and modes
    src.process_output(b"\x1b[1;1H\x1b[32mVIM_TOP\x1b[0m");
    src.process_output(b"\x1b[6;25HBOTTOM"); // reaches col 30 (R-1, C-1)!
    src.process_output(b"\x1b[3;5H");
    src.process_output(b"\x1b[>5u\x1b[?1002h\x1b[?1006h\x1b]2;nvim foo.rs\x07");

    // Resize while in Alt Screen (30x6 -> 36x8)
    assert!(src.resize(36, 8));
    assert!(src.stats().alt_screen);
    // Write bottom-right wide char at (7, 34..36) on the resized Alt Screen
    src.process_output(b"\x1b[8;35H\xe4\xb8\xad");
    src.process_output(b"\x1b[2;4H");

    // Round-trip while in Alt Screen
    let mut dst = round_trip(&mut src);
    assert_grids_equal(&src, &dst, "alt_screen_active");
    assert_modes_equal(&src, &dst, "alt_screen_active");
    assert!(dst.stats().alt_screen);
    assert_eq!(dst.stats().title.as_deref(), Some("nvim foo.rs"));

    // Now exit Alt Screen on BOTH src and dst -> Primary screen, cursor, Kitty stack,
    // and full Primary scrollback must be 100% lossless!
    src.process_output(b"\x1b[?1049l");
    dst.process_output(b"\x1b[?1049l");
    assert!(!src.stats().alt_screen);
    assert!(!dst.stats().alt_screen);

    assert_grids_equal(&src, &dst, "after_alt_screen_exit_primary");
    assert_modes_equal(&src, &dst, "after_alt_screen_exit_primary");
    assert_eq!(line_text(&dst, -(dst.stats().history_lines as i32)), "prim-00");
    assert!(dst.kitty_keyboard_active()); // Primary's Kitty mode 1 survived!
}

#[test]
fn test_alt_screen_47_vs_1047_and_idempotency() {
    let mut st = ShadowTerminal::new(20, 4, ScrollbackLimit::Lines(20));
    st.process_output(b"primary-line");

    // Leaving alt while on primary is idempotent no-op
    st.process_output(b"\x1b[?1049l\x1b[?1047l\x1b[?47l");
    assert!(!st.stats().alt_screen);
    assert_eq!(line_text(&st, 0), "primary-line");

    // ?47h enters alt, writes content; ?47l leaves alt while PRESERVING alt contents
    st.process_output(b"\x1b[?47h\x1b[1;1Halt-47-saved");
    assert!(st.stats().alt_screen);
    assert_eq!(line_text(&st, 0), "alt-47-saved");
    st.process_output(b"\x1b[?47h"); // idempotent!
    assert!(st.stats().alt_screen);
    st.process_output(b"\x1b[?47l");
    assert!(!st.stats().alt_screen);
    assert_eq!(line_text(&st, 0), "primary-line");

    // Re-enter via ?47h -> previous alt screen content is preserved!
    st.process_output(b"\x1b[?47h");
    assert!(st.stats().alt_screen);
    assert_eq!(line_text(&st, 0), "alt-47-saved");

    // Exit via ?1047l -> clears alt screen; re-entering ?47h starts clean!
    st.process_output(b"\x1b[?1047l");
    assert!(!st.stats().alt_screen);
    st.process_output(b"\x1b[?47h");
    assert!(st.stats().alt_screen);
    assert_eq!(line_text(&st, 0), "");
}

// ---------------------------------------------------------------------------
// 7. All terminal modes, DECSTBM+DECOM, Kitty stacks, modifyOtherKeys, RIS, ?2026
// ---------------------------------------------------------------------------
#[test]
fn test_decstbm_and_decom_relative_cursor_round_trip() {
    let mut src = ShadowTerminal::new(30, 10, ScrollbackLimit::Lines(20));
    src.process_output(b"L1\r\nL2\r\nL3\r\nL4\r\nL5\r\nL6\r\nL7");
    // Set scroll region rows 3..=8 (1-based) and enable DECOM (?6h), then CUP 2;5 (relative -> abs row 4, col 5)
    src.process_output(b"\x1b[3;8r\x1b[?6h\x1b[2;5H");

    assert_eq!(src.sidecar.scroll_region, Some((3, 8)));
    assert!(src.term.mode().contains(TermMode::ORIGIN));
    // 0-based absolute line = (3 - 1) + (2 - 1) = 3, col = 4
    assert_eq!(src.term.grid().cursor.point.line, Line(3));
    assert_eq!(src.term.grid().cursor.point.column, Column(4));
    assert!(src.cleanup_state().has_scroll_region);

    let dst = round_trip(&mut src);
    assert_grids_equal(&src, &dst, "decstbm_decom");
    assert_modes_equal(&src, &dst, "decstbm_decom");
    assert_eq!(dst.term.grid().cursor.point.line, Line(3));
    assert_eq!(dst.term.grid().cursor.point.column, Column(4));
}

#[test]
fn test_all_input_mouse_cursor_title_kitty_modify_other_keys_and_ris() {
    let mut src = ShadowTerminal::new(40, 8, ScrollbackLimit::Lines(20));

    // Set DECAWM off (?7l), DECCKM (?1h), DECKPAM (ESC =), hidden cursor (?25l),
    // DECSCUSR steady beam (6 q), mouse ?1003 + ?1016 (SGR-Pixels), bracketed paste ?2004,
    // focus ?1004, modifyOtherKeys level 2, title push/set, Kitty stack multi-push + CSI = union
    src.process_output(
        b"\x1b[?7l\x1b[?1h\x1b=\x1b[?25l\x1b[6 q\x1b[?1000h\x1b[?1003h\x1b[?1006h\x1b[?1016h\
          \x1b[?2004h\x1b[?1004h\x1b[>4;2m\x1b]0;first-title\x07\x1b[22t\x1b]2;second-title\x07\
          \x1b[>1u\x1b[>3u\x1b[=4;2u",
    );

    assert!(!src.term.mode().contains(TermMode::LINE_WRAP));
    assert!(src.term.mode().contains(TermMode::APP_CURSOR));
    assert!(src.term.mode().contains(TermMode::APP_KEYPAD));
    assert!(!src.term.mode().contains(TermMode::SHOW_CURSOR));
    assert_eq!(
        src.term.cursor_style(),
        CursorStyle {
            shape: CursorShape::Beam,
            blinking: false
        }
    );
    assert!(src.term.mode().contains(TermMode::MOUSE_MOTION));
    assert!(!src.term.mode().contains(TermMode::MOUSE_REPORT_CLICK));
    assert_eq!(src.sidecar.ext_mouse_encoding, Some(ExtMouseEncoding::SgrPixels));
    assert!(!src.term.mode().contains(TermMode::SGR_MOUSE));
    assert!(src.kitty_keyboard_active());
    assert_eq!(src.cleanup_state().kitty_keyboard_depth, 2);
    assert_eq!(src.stats().title.as_deref(), Some("second-title"));
    assert_eq!(src.sidecar.modify_other_keys, ModifyOtherKeys::EnableAll);

    // Round-trip all of these modes!
    let mut dst = round_trip(&mut src);
    assert_grids_equal(&src, &dst, "all_modes_round_trip");
    assert_modes_equal(&src, &dst, "all_modes_round_trip");

    // Verify popping 1 Kitty layer on dst falls back to layer 0 (flags = 1)
    dst.process_output(b"\x1b[<1u");
    assert!(dst.kitty_keyboard_active());
    assert_eq!(dst.cleanup_state().kitty_keyboard_depth, 1);
    dst.process_output(b"\x1b[<1u");
    assert!(!dst.kitty_keyboard_active());
    assert_eq!(dst.cleanup_state().kitty_keyboard_depth, 0);

    // Test title pop (CSI 23 t) on src
    src.process_output(b"\x1b[23t");
    assert_eq!(src.stats().title.as_deref(), Some("first-title"));

    // Test X10 (?9) and URXVT (?1015) mutual exclusion
    src.process_output(b"\x1b[?9h\x1b[?1015h");
    assert!(src.sidecar.mouse_x10);
    assert!(!src.term.mode().intersects(TermMode::MOUSE_MODE));
    assert_eq!(src.sidecar.ext_mouse_encoding, Some(ExtMouseEncoding::Urxvt));
    let dst_x10 = round_trip(&mut src);
    assert_modes_equal(&src, &dst_x10, "x10_urxvt_round_trip");

    // Test ESC c (RIS) completely resets Term + SidecarState!
    src.process_output(b"\x1bc");
    let clean = src.cleanup_state();
    assert!(!clean.alt_screen);
    assert!(!clean.has_scroll_region);
    assert_eq!(clean.kitty_keyboard_depth, 0);
    assert!(!clean.mouse_active);
    assert!(!clean.bracketed_paste);
    assert!(!clean.focus_events);
    assert!(!clean.app_cursor);
    assert!(!clean.app_keypad);
    assert!(!clean.modify_other_keys);
    assert!(!clean.sync_output);
    assert_eq!(src.stats().title, None);
    assert!(!src.kitty_keyboard_active());
}

#[test]
fn test_kitty_stack_overflow_bounded_no_upstream_panic() {
    // Upstream alacritty_terminal 0.26.0 panics if > 4096 Kitty pushes occur with empty title_stack!
    let mut st = ShadowTerminal::new(40, 10, ScrollbackLimit::Lines(10));
    let mut burst = Vec::new();
    for i in 0..5000u32 {
        let flags = (i % 31) + 1;
        burst.extend_from_slice(format!("\x1b[>{flags}u").as_bytes());
    }
    st.process_output(&burst);

    assert!(st.kitty_keyboard_active());
    assert_eq!(st.cleanup_state().kitty_keyboard_depth, 64);
    let dst = round_trip(&mut st);
    assert_modes_equal(&st, &dst, "kitty_bounded_64");
}

#[test]
fn test_synchronized_output_2026_closed_open_and_expired() {
    let mut st = ShadowTerminal::new(30, 5, ScrollbackLimit::Lines(10));

    // Normal closed ?2026h..l frame
    st.process_output(b"\x1b[?2026hHello Sync\x1b[?2026l");
    assert!(!st.cleanup_state().sync_output);
    assert_eq!(line_text(&st, 0), "Hello Sync");
    let snap = st.serialize_snapshot();
    assert!(snap.ends_with(b"\x1b[?2026l"));

    // Fresh unclosed ?2026h frame: snapshot commits current frame, re-opens ?2026h, and
    // replays the buffered bytes ("Buffered") so subsequent live bytes complete losslessly.
    st.process_output(b"\x1b[?2026hBuffered");
    assert!(st.cleanup_state().sync_output);
    let snap_open = st.serialize_snapshot();
    assert!(snap_open.ends_with(b"\x1b[?2026l\x1b[?2026hBuffered"));

    // Round-trip applies "Hello Sync" immediately AND preserves sync_output == true + buffered bytes
    let mut dst = ShadowTerminal::new(30, 5, ScrollbackLimit::Lines(10));
    dst.process_output(&snap_open);
    assert_eq!(line_text(&dst, 0), "Hello Sync");
    assert!(dst.cleanup_state().sync_output);
    dst.process_output(b"End\x1b[?2026l");
    assert_eq!(line_text(&dst, 0), "Hello SyncBufferedEnd");
    assert!(!dst.cleanup_state().sync_output);

    // Wait past vte's 150ms SYNC_UPDATE_TIMEOUT: serialize_snapshot must flush expired sync buffer!
    thread::sleep(Duration::from_millis(180));
    let snap_after_expire = st.serialize_snapshot();
    assert!(!st.cleanup_state().sync_output);
    assert!(snap_after_expire.ends_with(b"\x1b[?2026l"));
    assert_eq!(line_text(&st, 0), "Hello SyncBuffered");
}

// ---------------------------------------------------------------------------
// 8. 0x0 / 1x1 safety + ScrollbackLimit::Lines / Bytes / 0 bounded capacity (100k lines)
// ---------------------------------------------------------------------------
#[test]
fn test_zero_and_tiny_dimensions_safety() {
    let mut s00 = ShadowTerminal::new(0, 0, ScrollbackLimit::Lines(10));
    assert_eq!(s00.stats().cols, 2);
    assert_eq!(s00.stats().rows, 1);

    let s10 = ShadowTerminal::new(1, 0, ScrollbackLimit::Lines(10));
    assert_eq!(s10.stats().cols, 2);
    assert_eq!(s10.stats().rows, 1);

    let s11 = ShadowTerminal::new(1, 1, ScrollbackLimit::Lines(10));
    assert_eq!(s11.stats().cols, 2);
    assert_eq!(s11.stats().rows, 1);

    // Set a scroll region on a 20x10 terminal, then attempt 0x0 / 0xN / Nx0 resizes
    let mut st = ShadowTerminal::new(20, 10, ScrollbackLimit::Lines(20));
    st.process_output(b"\x1b[2;8rhello");
    assert!(!st.resize(0, 0));
    assert!(!st.resize(0, 10));
    assert!(!st.resize(20, 0));
    assert!(!st.resize(20, 10)); // unchanged -> false, preserves scroll_region
    assert_eq!(st.stats().cols, 20);
    assert_eq!(st.stats().rows, 10);
    assert_eq!(st.sidecar.scroll_region, Some((2, 8)));

    // cols == 1 clamps to 2
    assert!(st.resize(1, 5));
    assert_eq!(st.stats().cols, 2);
    assert_eq!(st.stats().rows, 5);
    assert_eq!(st.sidecar.scroll_region, None);

    // Works safely with output & snapshot at 2x1
    s00.process_output(b"ab\r\ncd");
    let dst = round_trip(&mut s00);
    assert_grids_equal(&s00, &dst, "tiny_2x1_round_trip");
}

#[test]
fn test_scrollback_limits_100k_lines_and_bytes_resize_in_alt() {
    // 8a. ScrollbackLimit::Lines(500) with 100,000 lines fed
    let mut st = ShadowTerminal::new(40, 10, ScrollbackLimit::Lines(500));
    let mut chunk = String::with_capacity(16 * 1024);
    for i in 0..100_000usize {
        use std::fmt::Write;
        let _ = writeln!(chunk, "L{i:06}\r");
        if chunk.len() >= 16 * 1024 {
            st.process_output(chunk.as_bytes());
            chunk.clear();
        }
    }
    if !chunk.is_empty() {
        st.process_output(chunk.as_bytes());
    }
    assert_eq!(st.stats().history_lines, 500);
    assert_eq!(st.stats().max_history_lines, 500);
    assert_eq!(line_text(&st, 8), "L099999");

    // 8b. ScrollbackLimit::Lines(0) & Bytes(0) disable history cleanly without panic
    let mut zero_lines = ShadowTerminal::new(40, 5, ScrollbackLimit::Lines(0));
    for i in 0..50 {
        zero_lines.process_output(format!("z-{i}\r\n").as_bytes());
    }
    assert_eq!(zero_lines.stats().history_lines, 0);
    assert_eq!(zero_lines.stats().max_history_lines, 0);
    let zero_dst = round_trip(&mut zero_lines);
    assert_grids_equal(&zero_lines, &zero_dst, "zero_lines_scrollback");

    let mut zero_bytes = ShadowTerminal::new(40, 5, ScrollbackLimit::Bytes(0));
    zero_bytes.process_output(b"a\r\nb\r\nc\r\nd\r\ne\r\nf\r\n");
    assert_eq!(zero_bytes.stats().history_lines, 0);
    assert_eq!(zero_bytes.stats().max_history_lines, 0);

    // 8c. ScrollbackLimit::Bytes(B) formula: bytes_per_row = cols * 24 + 32
    // At cols=40: bytes_per_row = 40*24 + 32 = 992 -> 20_000 / 992 = 20 lines
    let mut by = ShadowTerminal::new(40, 5, ScrollbackLimit::Bytes(20_000));
    assert_eq!(by.stats().max_history_lines, 20);
    for i in 0..100 {
        by.process_output(format!("b-{i:03}\r\n").as_bytes());
    }
    assert_eq!(by.stats().history_lines, 20);

    // Enter Alt Screen and widen to cols=80 -> bytes_per_row = 80*24 + 32 = 1952 -> 20_000 / 1952 = 10 lines!
    // Primary grid's history limit MUST be updated even while in Alt Screen!
    by.process_output(b"\x1b[?1049hALT");
    assert!(by.resize(80, 5));
    assert_eq!(by.stats().max_history_lines, 10);
    assert!(by.stats().history_lines <= 10);

    // Exit Alt Screen and verify Primary history is actually capped at 10!
    by.process_output(b"\x1b[?1049l");
    assert_eq!(by.term.grid().history_size(), 10);
    assert_eq!(by.stats().history_lines, 10);

    // Tiny non-zero byte budget clamps to at least 1 line
    let tiny = ShadowTerminal::new(80, 5, ScrollbackLimit::Bytes(1));
    assert_eq!(tiny.stats().max_history_lines, 1);
}

// ---------------------------------------------------------------------------
// 9. Offline terminal queries (CSI 5n, CSI 6n, CSI c, DECRQM, Kitty, modifyOtherKeys)
// ---------------------------------------------------------------------------
#[test]
fn test_offline_pty_write_queries() {
    let mut st = ShadowTerminal::new(80, 24, ScrollbackLimit::Lines(10));
    st.process_output(b"\x1b[4;7H\x1b[>3u\x1b[>4;2m\x1b[?1016h");

    let replies = st.process_output(
        b"\x1b[5n\x1b[6n\x1b[c\x1b[?u\x1b[?4m\x1b[?1016$p\x1b[18t",
    );

    assert_eq!(replies.len(), 7);
    assert_eq!(replies[0], b"\x1b[0n");
    assert_eq!(replies[1], b"\x1b[4;7R");
    assert_eq!(replies[2], b"\x1b[?6c");
    assert_eq!(replies[3], b"\x1b[?3u");
    assert_eq!(replies[4], b"\x1b[>4;2m");
    assert_eq!(replies[5], b"\x1b[?1016;1$y");
    assert_eq!(replies[6], b"\x1b[8;24;80t");

    // Subsequent call with plain text produces no stale replies
    assert!(st.process_output(b"plain text").is_empty());
}

// ---------------------------------------------------------------------------
// 10. serialize_snapshot idempotency & render_detach_cleanup verification
// ---------------------------------------------------------------------------
#[test]
fn test_serialize_snapshot_idempotency_primary_and_alt() {
    let mut st = ShadowTerminal::new(30, 6, ScrollbackLimit::Lines(50));
    for i in 0..10 {
        st.process_output(format!("hist-{i:02}\r\n").as_bytes());
    }
    st.process_output(b"\x1b[31mPrimary\x1b[0m");

    let snap1 = st.serialize_snapshot();
    let snap2 = st.serialize_snapshot();
    assert_eq!(snap1, snap2, "Primary serialize_snapshot must be idempotent");

    // Now enter Alt Screen with Kitty CSI= override + modes + scroll region
    st.process_output(b"\x1b[?1049h\x1b[1;1HAltContent\x1b[2;5r\x1b[>1u\x1b[=5;1u\x1b[?1002h");
    let alt_snap1 = st.serialize_snapshot();
    let alt_snap2 = st.serialize_snapshot();
    assert_eq!(alt_snap1, alt_snap2, "Alt serialize_snapshot must be idempotent");
}

#[test]
fn test_render_detach_cleanup_known_and_unknown_and_replay() {
    // Minimal clean state -> must NOT emit ?1049l, ?1047l, \x1b[r, or Kitty pop
    let idle = DetachCleanupState {
        alt_screen: false,
        has_scroll_region: false,
        kitty_keyboard_depth: 0,
        primary_kitty_keyboard_depth: 0,
        mouse_active: false,
        bracketed_paste: false,
        focus_events: false,
        app_cursor: false,
        app_keypad: false,
        modify_other_keys: false,
        sync_output: false,
    };
    let idle_seq = String::from_utf8(ShadowTerminal::render_detach_cleanup(Some(idle))).unwrap();
    assert!(!idle_seq.contains("\x1b[?1049l"));
    assert!(!idle_seq.contains("\x1b[?1047l"));
    assert!(!idle_seq.contains("\x1b[r"));
    assert!(!idle_seq.contains("\x1b[<"));
    assert!(idle_seq.contains("\x1b[0m\x1b[?6l\x1b[?7h\x1b[0 q\x1b[?25h"));

    // Dirty non-sync state -> emits targeted cleanup including ?1049l, \x1b[r, \x1b[<3u, mouse/paste/focus/etc.
    let mut dirty = ShadowTerminal::new(40, 10, ScrollbackLimit::Lines(20));
    dirty.process_output(
        b"primary\r\n\x1b[?1049hALT\x1b[2;8r\x1b[?6h\x1b[?7l\x1b[?25l\x1b[6 q\
          \x1b[>1u\x1b[>2u\x1b[>3u\x1b[?1003h\x1b[?1006h\x1b[?2004h\x1b[?1004h\
          \x1b[?1h\x1b=\x1b[>4;2m",
    );
    let state = dirty.cleanup_state();
    assert!(state.alt_screen);
    assert!(state.has_scroll_region);
    assert_eq!(state.kitty_keyboard_depth, 3);
    assert!(state.mouse_active);
    assert!(state.bracketed_paste);
    assert!(state.focus_events);
    assert!(state.app_cursor);
    assert!(state.app_keypad);
    assert!(state.modify_other_keys);
    assert!(!state.sync_output);

    let cleanup = ShadowTerminal::render_detach_cleanup(Some(state));
    let cleanup_str = String::from_utf8(cleanup.clone()).unwrap();
    assert!(cleanup_str.starts_with("\x1b[?2026l"));
    assert!(cleanup_str.contains("\x1b[<3u"));
    assert!(cleanup_str.contains("\x1b[?1049l"));
    assert!(cleanup_str.contains("\x1b[r"));

    // Feed cleanup directly back into `dirty` and verify ALL dirty modes are reset!
    dirty.process_output(&cleanup);
    let after = dirty.cleanup_state();
    assert_eq!(after, idle);
    assert!(dirty.term.mode().contains(TermMode::SHOW_CURSOR));
    assert!(dirty.term.mode().contains(TermMode::LINE_WRAP));
    assert!(!dirty.term.mode().contains(TermMode::ORIGIN));

    // None (unknown/crash fallback) emits ?1049l + ?1047l so both native alacritty_terminal
    // (which ignores ?1047l) and ?1047-only terminals exit Alt Screen cleanly.
    let fallback = ShadowTerminal::render_detach_cleanup(None);
    let fallback_str = String::from_utf8(fallback.clone()).unwrap();
    assert!(fallback_str.contains("\x1b[?1049l"));
    assert!(fallback_str.contains("\x1b[?1047l"));
    assert!(fallback_str.contains("\x1b[<99u"));
    assert!(fallback_str.contains("\x1b[?2026l"));
    assert!(fallback_str.contains("\x1b[0m\x1b[?6l\x1b[?7h\x1b[0 q\x1b[?25h"));

    // Feeding fallback into another dirty terminal also clears everything cleanly
    let mut crashed = ShadowTerminal::new(40, 10, ScrollbackLimit::Lines(20));
    crashed.process_output(
        b"\x1b[?1049h\x1b[2;6r\x1b[>5u\x1b[?9h\x1b[?1015h\x1b[?2004h\x1b[?1004h\x1b[?1h\x1b=\x1b[>4;1m\x1b[?25l",
    );
    crashed.process_output(&fallback);
    assert_eq!(crashed.cleanup_state(), idle);
    assert!(crashed.term.mode().contains(TermMode::SHOW_CURSOR));
}

// ---------------------------------------------------------------------------
// 11. Adversarial edge-case tests
// ---------------------------------------------------------------------------
#[test]
fn test_adversarial_one_byte_at_a_time_chunking() {
    let stream = concat!(
        "\x1b]2;开发;终端 🚀\x07",
        "\x1b[?2026h",
        "\x1b[38;2;10;20;30;48;5;200;1;2;3;4:3;58:2::1:2:3m你好世界\x1b[0m\r\n",
        "\x1b]8;id=wraplink;https://stay.dev/docs\x1b\\1234567890ABCDEFGHIJ\x1b]8;;\x1b\\\r\n",
        "\x1b[?2026l",
        "\x1b[?1049h\x1b[2;4r\x1b[?6h\x1b[2;3HALT_CHUNK\x1b[>3u\x1b[?1002h\x1b[?1006h"
    )
    .as_bytes();

    let mut bulk = ShadowTerminal::new(15, 6, ScrollbackLimit::Lines(50));
    bulk.process_output(stream);

    let mut bytewise = ShadowTerminal::new(15, 6, ScrollbackLimit::Lines(50));
    for b in stream {
        bytewise.process_output(std::slice::from_ref(b));
    }

    assert_grids_equal(&bulk, &bytewise, "bytewise_vs_bulk");
    assert_modes_equal(&bulk, &bytewise, "bytewise_vs_bulk");

    let mut dst = round_trip(&mut bytewise);
    assert_grids_equal(&bytewise, &dst, "bytewise_round_trip_alt");
    assert_modes_equal(&bytewise, &dst, "bytewise_round_trip_alt");

    // Exit Alt and verify Primary (including soft-wrapped OSC 8 link) matches 100%
    bytewise.process_output(b"\x1b[?1049l");
    dst.process_output(b"\x1b[?1049l");
    assert_grids_equal(&bytewise, &dst, "bytewise_round_trip_primary");
    assert_modes_equal(&bytewise, &dst, "bytewise_round_trip_primary");
}

#[test]
fn test_adversarial_bold_dim_transitions_and_all_decscusr_styles() {
    let mut src = ShadowTerminal::new(60, 4, ScrollbackLimit::Lines(20));
    // Exercise every Bold/Dim state transition: none -> bold -> bold+dim -> dim -> bold -> none
    src.process_output(
        b"N\x1b[1mB\x1b[2mBD\x1b[22;2mD\x1b[22;1mB2\x1b[22mN2\r\n",
    );
    // Colored WRAPLINE followed by blank wrapped row (verifies no color bleed into forced wrap cell)
    src.process_output(format!("\x1b[44m{}\x1b[0m ", "X".repeat(60)).as_bytes());
    let dst = round_trip(&mut src);
    assert_grids_equal(&src, &dst, "bold_dim_and_colored_wrap");

    // Test all DECSCUSR values 0..=6 round-trip
    for ps in 0u8..=6 {
        let mut t = ShadowTerminal::new(20, 4, ScrollbackLimit::Lines(10));
        t.process_output(format!("\x1b[{ps} qhello").as_bytes());
        let d = round_trip(&mut t);
        assert_modes_equal(&t, &d, &format!("decscusr_{ps}"));
    }
}

#[test]
fn test_adversarial_scrollback_usize_max_and_alt_primary_bottom_right() {
    let huge_lines = ShadowTerminal::new(80, 24, ScrollbackLimit::Lines(usize::MAX));
    assert_eq!(huge_lines.stats().max_history_lines, 500_000);

    let huge_bytes = ShadowTerminal::new(80, 24, ScrollbackLimit::Bytes(usize::MAX));
    assert_eq!(huge_bytes.stats().max_history_lines, 500_000);

    // Primary with H > 0 AND bottom-right cell (R-1, C-1) filled with colored wide char,
    // plus Alt Screen with DECSTBM + DECOM + relative cursor
    let mut src = ShadowTerminal::new(10, 4, ScrollbackLimit::Lines(50));
    for i in 0..8 {
        src.process_output(format!("h-{i:02}\r\n").as_bytes());
    }
    // Fill bottom visible row (row 3) up to col 10 with colored wide char at (3, 8..10)
    src.process_output(b"\x1b[4;1H12345678\x1b[42m\xe4\xb8\xad\x1b[0m");
    src.process_output(b"\x1b[2;6H"); // Primary cursor at (1, 5)
    assert_eq!(src.stats().history_lines, 5);

    // Enter Alt Screen, set DECSTBM(2, 4), enable DECOM, move to relative (2, 3) -> abs (2, 2)
    src.process_output(b"\x1b[?1049h\x1b[1;1HALT_TOP\x1b[2;4r\x1b[?6h\x1b[2;3H");
    let mut dst = round_trip(&mut src);
    assert_grids_equal(&src, &dst, "alt_decstbm_decom_with_primary_br");
    assert_modes_equal(&src, &dst, "alt_decstbm_decom_with_primary_br");

    // Exit Alt and verify Primary scrollback, bottom-right colored wide char, and Primary cursor
    src.process_output(b"\x1b[?1049l");
    dst.process_output(b"\x1b[?1049l");
    assert_grids_equal(&src, &dst, "primary_after_alt_decstbm_decom");
    assert_eq!(dst.term.grid().cursor.point.line, Line(1));
    assert_eq!(dst.term.grid().cursor.point.column, Column(5));
    assert_eq!(dst.term.grid()[Line(3)][Column(8)].c, '中');
}

#[test]
fn test_adversarial_empty_title_and_csi_2j_scrollback_preservation() {
    let mut src = ShadowTerminal::new(20, 4, ScrollbackLimit::Lines(20));
    src.process_output(b"\x1b]2;\x07before-clear\r\n\x1b[2J\x1b[Hafter-clear");
    assert_eq!(src.stats().title.as_deref(), Some(""));
    assert!(src.stats().history_lines > 0);
    let dst = round_trip(&mut src);
    assert_grids_equal(&src, &dst, "empty_title_and_ed2");
    assert_modes_equal(&src, &dst, "empty_title_and_ed2");
}

// ---------------------------------------------------------------------------
// 12. Codex QA Sign-Off Objection Remediations (#11, #15, #16, #17, #18, #19,
//     #20, #21, #22, #24, #35)
// ---------------------------------------------------------------------------

// #11 (fatal): Incomplete parser mid-sequence continuation (CSI, ESC, UTF-8, OSC, DCS, APC, PM, SOS)
#[test]
fn test_qa11_incomplete_parser_state_continuation() {
    // 11a. Split CSI SGR: `\x1b[31` | `mRED`
    let (_, replay) = assert_cutover_equiv(20, 4, b"ok \x1b[31", b"mRED", "qa11_split_csi");
    assert_eq!(line_text(&replay, 0), "ok RED");
    assert_eq!(
        replay.term.grid()[Line(0)][Column(3)].fg,
        Color::Named(NamedColor::Red)
    );

    // 11b. Split multi-byte UTF-8 ('中' = E4 B8 AD, '🚀' = F0 9F 9A 80)
    let (_, replay_cjk) =
        assert_cutover_equiv(20, 4, b"hi\xe4\xb8", b"\xad!", "qa11_split_utf8_3byte");
    assert_eq!(line_text(&replay_cjk, 0), "hi中!");

    let (_, replay_emoji) =
        assert_cutover_equiv(20, 4, b"go\xf0\x9f\x9a", b"\x80!", "qa11_split_utf8_4byte");
    assert_eq!(line_text(&replay_emoji, 0), "go🚀!");

    // 11c. Split ESC sequence (`\x1b` | `(0qq`)
    let (_, replay_esc) =
        assert_cutover_equiv(20, 4, b"A\x1b", b"(0qq", "qa11_split_esc");
    assert_eq!(line_text(&replay_esc, 0), "A──");

    // 11d. Split OSC 2 title (including split ST `\x1b` | `\\`)
    let (_, replay_osc) = assert_cutover_equiv(
        20,
        4,
        b"X\x1b]2;split-ti",
        b"tle\x07Y",
        "qa11_split_osc_bel",
    );
    assert_eq!(replay_osc.stats().title.as_deref(), Some("split-title"));
    assert_eq!(line_text(&replay_osc, 0), "XY");

    let (_, replay_osc_st) = assert_cutover_equiv(
        20,
        4,
        b"X\x1b]2;st-title\x1b",
        b"\\Z",
        "qa11_split_osc_st",
    );
    assert_eq!(replay_osc_st.stats().title.as_deref(), Some("st-title"));
    assert_eq!(line_text(&replay_osc_st, 0), "XZ");

    // 11e. Split DCS / APC / PM / SOS strings (must swallow payload until ST, not print it!)
    for (name, intro) in [
        ("dcs", b"\x1bPpayload".as_slice()),
        ("apc", b"\x1b_payload".as_slice()),
        ("pm", b"\x1b^payload".as_slice()),
        ("sos", b"\x1bXpayload".as_slice()),
    ] {
        let (_, r) = assert_cutover_equiv(
            20,
            4,
            intro,
            b"-more\x1b\\AFTER",
            &format!("qa11_split_{name}"),
        );
        assert_eq!(line_text(&r, 0), "AFTER");
    }

    // 11f. Bounded cap: > 64 KiB unclosed OSC stays bounded and resets cleanly on ESC c
    let mut big = ShadowTerminal::new(20, 4, ScrollbackLimit::Lines(10));
    let mut flood = b"\x1b]2;".to_vec();
    flood.resize(128 * 1024, b'a');
    big.process_output(&flood);
    assert!(big.pending_parser.as_bytes().len() <= 64 * 1024);
    big.process_output(b"\x18\x1bc"); // CAN cancels OSC, then RIS resets
    assert!(big.pending_parser.is_empty());
}

// #16 (fatal): Snapshot mid-?2026h sync frame must NOT drop buffered bytes
#[test]
fn test_qa16_sync_output_mid_frame_snapshot_zero_loss() {
    // Exact QA counterexample: 8x4, prefix `A\x1b[?2026hB`, suffix `C\x1b[?2026l` -> `ABC`
    let (_, replay) = assert_cutover_equiv(
        8,
        4,
        b"A\x1b[?2026hB",
        b"C\x1b[?2026l",
        "qa16_exact_counterexample",
    );
    assert_eq!(line_text(&replay, 0), "ABC");
    assert!(!replay.cleanup_state().sync_output);

    // Combined #16 + #11: unclosed ?2026h containing a split CSI sequence `\x1b[31`
    let (_, replay_combo) = assert_cutover_equiv(
        12,
        4,
        b"A\x1b[?2026h\x1b[31",
        b"mRED\x1b[?2026l",
        "qa16_plus_qa11_split_csi_inside_sync",
    );
    assert_eq!(line_text(&replay_combo, 0), "ARED");
    assert_eq!(
        replay_combo.term.grid()[Line(0)][Column(1)].fg,
        Color::Named(NamedColor::Red)
    );

    // Unclosed ?2026h containing Alt Screen + text + cursor moves
    let (_, replay_alt) = assert_cutover_equiv(
        10,
        4,
        b"prim\x1b[?2026h\x1b[?1049h\x1b[2;3HHI",
        b"!\x1b[?2026l",
        "qa16_alt_inside_sync",
    );
    assert!(replay_alt.stats().alt_screen);
    assert_eq!(line_text(&replay_alt, 1), "  HI!");
}

// #15 (fatal): Pending wrap (`input_needs_wrap`) preservation on Primary & Alt (incl. bottom-right & wide)
#[test]
fn test_qa15_pending_wrap_primary_and_alt_and_bottom_right() {
    // Exact QA counterexample (Primary): 8x4, prefix `12345678`, suffix `Z`
    let (_, replay_p) =
        assert_cutover_equiv(8, 4, b"12345678", b"Z", "qa15_primary_row0");
    assert_eq!(line_text(&replay_p, 0), "12345678");
    assert_eq!(line_text(&replay_p, 1), "Z");
    assert_eq!(replay_p.term.grid().cursor.point.line, Line(1));
    assert_eq!(replay_p.term.grid().cursor.point.column, Column(1));
    assert!(replay_p.term.grid()[Line(0)][Column(7)]
        .flags
        .contains(Flags::WRAPLINE));

    // Exact QA counterexample (Alt Screen): 8x4, prefix `\x1b[?1049h\x1b[1;1H12345678`, suffix `Z`
    let (_, replay_a) = assert_cutover_equiv(
        8,
        4,
        b"prim\x1b[?1049h\x1b[1;1H12345678",
        b"Z",
        "qa15_alt_row0",
    );
    assert!(replay_a.stats().alt_screen);
    assert_eq!(line_text(&replay_a, 0), "12345678");
    assert_eq!(line_text(&replay_a, 1), "Z");
    assert_eq!(replay_a.term.grid().cursor.point.line, Line(1));
    assert_eq!(replay_a.term.grid().cursor.point.column, Column(1));

    // Also verify Alt Screen soft-wrap preservation when entering Alt mid-row (without CUP 1;1)
    let (_, replay_awrap) = assert_cutover_equiv(
        8,
        4,
        b"prim\x1b[?1049h12345678",
        b"Z",
        "qa15_alt_midrow_wrap",
    );
    assert_eq!(line_text(&replay_awrap, 0), "    1234");
    assert_eq!(line_text(&replay_awrap, 1), "5678Z");

    // Bottom-right corner (R-1, C-1) on Primary AND Alt Screen: must NOT scroll on snapshot,
    // and MUST scroll + wrap on suffix `Z`!
    let (_, replay_pbr) = assert_cutover_equiv(
        8,
        4,
        b"r0\r\nr1\r\nr2\r\n12345678",
        b"Z",
        "qa15_primary_bottom_right",
    );
    assert_eq!(replay_pbr.stats().history_lines, 1);
    assert_eq!(line_text(&replay_pbr, -1), "r0");
    assert_eq!(line_text(&replay_pbr, 2), "12345678");
    assert_eq!(line_text(&replay_pbr, 3), "Z");

    let (_, replay_abr) = assert_cutover_equiv(
        8,
        4,
        b"\x1b[?1049h\x1b[4;1H12345678",
        b"Z",
        "qa15_alt_bottom_right",
    );
    assert_eq!(line_text(&replay_abr, 2), "12345678");
    assert_eq!(line_text(&replay_abr, 3), "Z");

    // Wide char occupying cols 6..8 (`123456中`) with active green brush different from cell's red fg!
    let (_, replay_wide) = assert_cutover_equiv(
        8,
        4,
        "123456\x1b[31m中\x1b[32m".as_bytes(),
        b"Z",
        "qa15_wide_char_pending_wrap_and_brush",
    );
    assert_eq!(line_text(&replay_wide, 0), "123456中");
    assert_eq!(line_text(&replay_wide, 1), "Z");
    assert_eq!(
        replay_wide.term.grid()[Line(0)][Column(6)].fg,
        Color::Named(NamedColor::Red)
    );
    assert_eq!(
        replay_wide.term.grid()[Line(1)][Column(0)].fg,
        Color::Named(NamedColor::Green)
    );
}

// #17 (limiting): DECSC / DECRC (`ESC 7` / `ESC 8` / `CSI s` / `CSI u`) saved cursor slot
#[test]
fn test_qa17_decsc_decrc_saved_cursor_slot() {
    // Exact QA counterexample: prefix `abc\x1b7\r\nDEF`, suffix `\x1b8!` -> row 0 `abc!`
    let (_, replay) =
        assert_cutover_equiv(16, 4, b"abc\x1b7\r\nDEF", b"\x1b8!", "qa17_primary_decsc");
    assert_eq!(line_text(&replay, 0), "abc!");
    assert_eq!(line_text(&replay, 1), "DEF");

    // Saved cursor also preserves SGR color + DEC charset (`\x1b[31m\x1b(0\x1b7` -> `\x1b[0m\x1b(B` -> `\x1b8q`)
    let (_, replay_attr) = assert_cutover_equiv(
        16,
        4,
        b"ab\x1b[31m\x1b(0\x1b7\r\n\x1b[0m\x1b(Bcd",
        b"\x1b8q",
        "qa17_decsc_with_sgr_and_charset",
    );
    assert_eq!(line_text(&replay_attr, 0), "ab─");
    assert_eq!(
        replay_attr.term.grid()[Line(0)][Column(2)].fg,
        Color::Named(NamedColor::Red)
    );

    // Saved cursor on Alt Screen (`CSI s` / `CSI u`)
    let (_, replay_alt) = assert_cutover_equiv(
        16,
        4,
        b"prim\x1b[?1049h\x1b[1;1HXYZ\x1b[s\r\n123",
        b"\x1b[u?",
        "qa17_alt_decsc",
    );
    assert_eq!(line_text(&replay_alt, 0), "XYZ?");
    assert_eq!(line_text(&replay_alt, 1), "123");
}

// #18 (limiting): Primary cursor.template brush preserved across Alt Screen exit
#[test]
fn test_qa18_primary_brush_preserved_across_alt_exit() {
    // Exact QA counterexample: prefix `\x1b[31mA\x1b[?1049h\x1b[32mB`, suffix `\x1b[?1049l!`
    let (_, replay) = assert_cutover_equiv(
        16,
        4,
        b"\x1b[31mA\x1b[?1049h\x1b[32mB",
        b"\x1b[?1049l!",
        "qa18_primary_brush_after_alt_exit",
    );
    assert!(!replay.stats().alt_screen);
    assert_eq!(line_text(&replay, 0), "A!");
    assert_eq!(
        replay.term.grid()[Line(0)][Column(0)].fg,
        Color::Named(NamedColor::Red)
    );
    assert_eq!(
        replay.term.grid()[Line(0)][Column(1)].fg,
        Color::Named(NamedColor::Red)
    );
}

// #19 (limiting): DEC Special Graphics character sets (G0-G3, ESC ( 0, ESC ) 0, SO, SI)
#[test]
fn test_qa19_dec_special_graphics_charsets_and_cleanup() {
    // Exact QA counterexample: prefix `\x1b(0qq`, suffix `x` -> `──│`
    let (_, replay) =
        assert_cutover_equiv(16, 4, b"\x1b(0qq", b"x", "qa19_g0_line_drawing");
    assert_eq!(line_text(&replay, 0), "──│");

    // G1 designated as Special Graphics and invoked via SO (`\x0e`)
    let (_, replay_g1) =
        assert_cutover_equiv(16, 4, b"\x1b)0\x0elq", b"k", "qa19_g1_so_line_drawing");
    assert_eq!(line_text(&replay_g1, 0), "┌─┐");

    // Primary G0 Special Graphics preserved across Alt Screen exit
    let (_, replay_alt) = assert_cutover_equiv(
        16,
        4,
        b"\x1b(0q\x1b[?1049h\x1b(BALT",
        b"\x1b[?1049lx",
        "qa19_primary_charset_after_alt_exit",
    );
    assert_eq!(line_text(&replay_alt, 0), "─│");

    // render_detach_cleanup must reset G0 back to ASCII (`\x1b(B\x0f`)
    let mut dirty = ShadowTerminal::new(16, 4, ScrollbackLimit::Lines(10));
    dirty.process_output(b"\x1b(0\x1b)0\x0eqq");
    let cleanup = ShadowTerminal::render_detach_cleanup(Some(dirty.cleanup_state()));
    dirty.process_output(&cleanup);
    dirty.process_output(b"\r\nx");
    assert_eq!(line_text(&dirty, 0), "──");
    assert_eq!(line_text(&dirty, 1), "x");
}

// #20 (fatal): Unclosed `?2026h` containing `?1049h` and `?1002h` cleaned up with zero residual
#[test]
fn test_qa20_cleanup_during_unclosed_sync_output_with_alt_and_mouse() {
    let mut v = ShadowTerminal::new(20, 6, ScrollbackLimit::Lines(20));
    v.process_output(b"shell$ \x1b[?2026h\x1b[?1049h\x1b[?1002h\x1b[>2u\x1b[2;5r");
    let st = v.cleanup_state();
    assert!(st.sync_output);

    let cleanup = ShadowTerminal::render_detach_cleanup(Some(st));
    v.process_output(&cleanup);

    let after = v.cleanup_state();
    assert!(!after.sync_output);
    assert!(!after.alt_screen);
    assert!(!after.mouse_active);
    assert!(!after.has_scroll_region);
    assert_eq!(after.kitty_keyboard_depth, 0);
    assert_eq!(after.primary_kitty_keyboard_depth, 0);
    assert!(!v.kitty_keyboard_active());
    assert!(!v.stats().alt_screen);
}

// #21 (fatal): Primary Kitty keyboard stack popped when detaching from Alt Screen
#[test]
fn test_qa21_primary_kitty_stack_cleaned_on_detach_from_alt() {
    // Exact QA counterexample: `\x1b[>1u\x1b[?1049h` -> cleanup -> Primary Kitty must be inactive!
    let mut v = ShadowTerminal::new(20, 6, ScrollbackLimit::Lines(20));
    v.process_output(b"\x1b[>1u\x1b[?1049h");
    let st = v.cleanup_state();
    assert!(st.alt_screen);
    assert_eq!(st.kitty_keyboard_depth, 0);
    assert_eq!(st.primary_kitty_keyboard_depth, 1);

    let cleanup = ShadowTerminal::render_detach_cleanup(Some(st));
    v.process_output(&cleanup);
    assert!(!v.stats().alt_screen);
    assert!(!v.kitty_keyboard_active());
    assert_eq!(v.cleanup_state().kitty_keyboard_depth, 0);
    assert_eq!(v.cleanup_state().primary_kitty_keyboard_depth, 0);

    // Also test BOTH Primary (depth 2) AND Alt (depth 3) having Kitty stacks simultaneously
    let mut v2 = ShadowTerminal::new(20, 6, ScrollbackLimit::Lines(20));
    v2.process_output(b"\x1b[>1u\x1b[>3u\x1b[?1049h\x1b[>1u\x1b[>2u\x1b[>5u");
    let st2 = v2.cleanup_state();
    assert_eq!(st2.kitty_keyboard_depth, 3);
    assert_eq!(st2.primary_kitty_keyboard_depth, 2);

    let cleanup2 = ShadowTerminal::render_detach_cleanup(Some(st2));
    v2.process_output(&cleanup2);
    assert!(!v2.stats().alt_screen);
    assert!(!v2.kitty_keyboard_active());
    assert_eq!(v2.cleanup_state().kitty_keyboard_depth, 0);
    assert_eq!(v2.cleanup_state().primary_kitty_keyboard_depth, 0);
}

// #22 (limiting): render_detach_cleanup resets IRM (`ESC[4h`) and LNM (`ESC[20h`)
#[test]
fn test_qa22_cleanup_resets_irm_and_lnm() {
    for use_known in [true, false] {
        let mut v = ShadowTerminal::new(20, 4, ScrollbackLimit::Lines(10));
        v.process_output(b"\x1b[4h\x1b[20h");
        assert!(v.term.mode().contains(TermMode::INSERT));
        assert!(v.term.mode().contains(TermMode::LINE_FEED_NEW_LINE));

        let cleanup = if use_known {
            ShadowTerminal::render_detach_cleanup(Some(v.cleanup_state()))
        } else {
            ShadowTerminal::render_detach_cleanup(None)
        };
        v.process_output(&cleanup);

        assert!(!v.term.mode().contains(TermMode::INSERT));
        assert!(!v.term.mode().contains(TermMode::LINE_FEED_NEW_LINE));
        let snap = String::from_utf8(v.serialize_snapshot()).unwrap();
        assert!(!snap.contains("\x1b[4h"));
        assert!(!snap.contains("\x1b[20h"));
    }
}

// #24 (fatal) & #35 (limiting): Per-cell zerowidth cap, bounded OSC 8/title, and window area cap
#[test]
fn test_qa24_and_qa35_bounded_zerowidth_osc_and_dimensions() {
    // #24a: 32,768 combining acute marks after 'Z' must be capped at MAX_ZEROWIDTH_PER_CELL (16)
    let mut v = ShadowTerminal::new(8, 4, ScrollbackLimit::Lines(10));
    let mut flood = String::with_capacity(1 + 32_768 * 2);
    flood.push('Z');
    for _ in 0..32_768 {
        flood.push('\u{0301}');
    }
    v.process_output(flood.as_bytes());
    let zw = v.term.grid()[Line(0)][Column(0)].zerowidth().unwrap();
    assert_eq!(zw.len(), MAX_ZEROWIDTH_PER_CELL);
    let snap = v.serialize_snapshot();
    assert!(snap.len() < 1024, "snapshot must stay compact, got {} B", snap.len());

    // #24b: Bounded OSC 0/2 title (<= 4096 B) and OSC 8 hyperlink (<= 2048 B)
    let huge_title = format!("\x1b]2;{}\x07", "标".repeat(5000));
    v.process_output(huge_title.as_bytes());
    let title = v.stats().title.unwrap();
    assert!(title.len() <= MAX_TITLE_BYTES);

    let huge_link = format!("\x1b]8;id={};https://example.com/{}\x1b\\X\x1b]8;;\x1b\\", "i".repeat(1000), "p".repeat(5000));
    v.process_output(huge_link.as_bytes());
    let link = v.term.grid()[Line(0)][Column(1)].hyperlink().unwrap();
    assert!(link.id().len() + link.uri().len() <= MAX_HYPERLINK_BYTES);

    // #35: Dimension & cell area upper bounds (65535x65535 must NOT OOM)
    assert_eq!(MAX_TERM_COLS, 1024);
    assert_eq!(MAX_TERM_ROWS, 512);
    assert_eq!(MAX_TERM_CELLS, 262_144);

    let huge_new = ShadowTerminal::new(u16::MAX, u16::MAX, ScrollbackLimit::Lines(10));
    let hs = huge_new.stats();
    assert!(hs.cols <= MAX_TERM_COLS);
    assert!(hs.rows <= MAX_TERM_ROWS);
    assert!((hs.cols as usize) * (hs.rows as usize) <= MAX_TERM_CELLS);

    let mut st = ShadowTerminal::new(80, 24, ScrollbackLimit::Lines(20));
    st.process_output(b"keep-me\x1b[2;10r");
    // Hostile resizes rejected with `false` and ZERO state mutation
    assert!(!st.resize(u16::MAX, u16::MAX));
    assert!(!st.resize(MAX_TERM_COLS + 1, 24));
    assert!(!st.resize(80, MAX_TERM_ROWS + 1));
    assert!(!st.resize(MAX_TERM_COLS, MAX_TERM_ROWS)); // 1024 * 512 = 524,288 > 262,144!
    assert_eq!(st.stats().cols, 80);
    assert_eq!(st.stats().rows, 24);
    assert_eq!(st.sidecar.scroll_region, Some((2, 10)));
    assert_eq!(line_text(&st, 0), "keep-me");

    // Max valid area (1024 * 256 = 262,144) succeeds!
    assert!(st.resize(1024, 256));
    assert_eq!(st.stats().cols, 1024);
    assert_eq!(st.stats().rows, 256);
}

// ---------------------------------------------------------------------------
// 13. Codex QA v2 Re-Verification Remaining 5 Objections (#73, #77, #78, #79, #80)
// ---------------------------------------------------------------------------

// #73 (fatal): UTF-8 trailing byte 0x9c (e.g. '东' = E4 B8 9C) inside unclosed OSC/DCS/APC/PM/SOS
// must NEVER be misclassified as 8-bit C1 ST.
#[test]
fn test_qa73_utf8_0x9c_inside_unclosed_osc_and_strings() {
    // Exact QA counterexample: prefix `\x1b]2;东` (ends in 0x9c), suffix `abc\x07Z`
    assert_eq!("东".as_bytes(), &[0xe4, 0xb8, 0x9c]);
    let (_, replay) = assert_cutover_equiv(
        20,
        4,
        "\x1b]2;东".as_bytes(),
        b"abc\x07Z",
        "qa73_osc2_utf8_0x9c",
    );
    assert_eq!(replay.stats().title.as_deref(), Some("东abc"));
    assert_eq!(line_text(&replay, 0), "Z");

    // OSC 8 hyperlink URI containing '东' (0x9c) split right after '东'
    let (_, replay_osc8) = assert_cutover_equiv(
        20,
        4,
        "\x1b]8;id=l1;https://ex.com/东".as_bytes(),
        b"/p\x1b\\LINK\x1b]8;;\x1b\\",
        "qa73_osc8_utf8_0x9c",
    );
    assert_eq!(line_text(&replay_osc8, 0), "LINK");
    let link = replay_osc8.term.grid()[Line(0)][Column(0)]
        .hyperlink()
        .expect("OSC 8 link with 0x9c byte must survive");
    assert_eq!(link.uri(), "https://ex.com/东/p");

    // DCS / APC / PM / SOS containing '东' (0x9c) must not prematurely terminate on 0x9c
    for (name, prefix) in [
        ("dcs", "\x1bP东".as_bytes()),
        ("apc", "\x1b_东".as_bytes()),
        ("pm", "\x1b^东".as_bytes()),
        ("sos", "\x1bX东".as_bytes()),
    ] {
        let (_, r) = assert_cutover_equiv(
            20,
            4,
            prefix,
            b"tail\x1b\\OK",
            &format!("qa73_{name}_utf8_0x9c"),
        );
        assert_eq!(line_text(&r, 0), "OK");
    }
}

// #79 (fatal): Native unwrapped `alacritty_terminal::Term<VoidListener> + Processor<StdSyncHandler>`
// must cleanly exit Alt Screen and disable mouse/paste/focus when fed `render_detach_cleanup`
// during an unclosed `?2026h` sync frame (and for `None` fallback).
#[test]
fn test_qa79_native_alacritty_term_cleanup_during_sync_and_unknown() {
    use alacritty_terminal::event::VoidListener;
    use alacritty_terminal::term::{Config, Term};
    use alacritty_terminal::vte::ansi::{Processor, StdSyncHandler};

    #[derive(Clone, Copy)]
    struct Dims(usize, usize);
    impl Dimensions for Dims {
        fn total_lines(&self) -> usize {
            self.1
        }
        fn screen_lines(&self) -> usize {
            self.1
        }
        fn columns(&self) -> usize {
            self.0
        }
    }

    let payload = b"shell$ \x1b[?2026h\x1b[?1049h\x1b[?1002h\x1b[?1006h\x1b[?2004h\x1b[?1004h\x1b[?1h\x1b[>2u";

    // Case A: Some(v.cleanup_state()) with sync_output == true
    let mut shadow = ShadowTerminal::new(40, 10, ScrollbackLimit::Lines(20));
    shadow.process_output(payload);
    assert!(shadow.cleanup_state().sync_output);
    let cleanup_some = ShadowTerminal::render_detach_cleanup(Some(shadow.cleanup_state()));

    let mut native = Term::new(
        Config {
            kitty_keyboard: true,
            ..Config::default()
        },
        &Dims(40, 10),
        VoidListener,
    );
    let mut proc = Processor::<StdSyncHandler>::new();
    proc.advance(&mut native, payload);
    proc.advance(&mut native, &cleanup_some);

    let m = *native.mode();
    assert!(!m.contains(TermMode::ALT_SCREEN), "native Term stuck in ALT_SCREEN");
    assert!(!m.intersects(TermMode::MOUSE_MODE | TermMode::SGR_MOUSE | TermMode::UTF8_MOUSE));
    assert!(!m.contains(TermMode::BRACKETED_PASTE));
    assert!(!m.contains(TermMode::FOCUS_IN_OUT));
    assert!(!m.contains(TermMode::APP_CURSOR));
    assert!(!m.intersects(TermMode::KITTY_KEYBOARD_PROTOCOL));
    assert!(m.contains(TermMode::SHOW_CURSOR));

    // Case B: None fallback on native Term
    let mut native2 = Term::new(
        Config {
            kitty_keyboard: true,
            ..Config::default()
        },
        &Dims(40, 10),
        VoidListener,
    );
    let mut proc2 = Processor::<StdSyncHandler>::new();
    proc2.advance(&mut native2, payload);
    proc2.advance(&mut native2, &ShadowTerminal::render_detach_cleanup(None));

    let m2 = *native2.mode();
    assert!(!m2.contains(TermMode::ALT_SCREEN), "native Term2 stuck in ALT_SCREEN");
    assert!(!m2.intersects(TermMode::MOUSE_MODE | TermMode::SGR_MOUSE | TermMode::UTF8_MOUSE));
    assert!(!m2.contains(TermMode::BRACKETED_PASTE));
    assert!(!m2.contains(TermMode::FOCUS_IN_OUT));
    assert!(!m2.intersects(TermMode::KITTY_KEYBOARD_PROTOCOL));
    assert!(m2.contains(TermMode::SHOW_CURSOR));
}

// #80 (fatal): Unclosed 12 MiB OSC flood must NOT grow vte's `osc_raw` unboundedly and must
// recover cleanly once terminated (both normal and inside `?2026h`).
// Note: isolated-process VmRSS verification lives in `tests/rss_overlong_osc.rs`.
#[test]
fn test_qa80_overlong_unclosed_osc_12mb_bounded_memory_and_recovery() {
    let mut st = ShadowTerminal::new(80, 24, ScrollbackLimit::Lines(0));
    let chunk = vec![b'x'; 64 * 1024];

    // Feed 12 MiB unclosed OSC 2 without BEL
    st.process_output(b"\x1b]2;");
    for _ in 0..192 {
        st.process_output(&chunk);
    }
    assert!(st.pending_parser.is_discarding());
    assert!(st.pending_parser.as_bytes().is_empty());

    // Snapshot stays small (aborted overlong OSC is not buffered into snapshot)
    let snap = st.serialize_snapshot();
    assert!(
        snap.len() < 1024,
        "snapshot after 12 MiB unclosed OSC must stay compact, got {} B",
        snap.len()
    );

    // Terminate with BEL + normal output + new valid OSC 2 title
    st.process_output(b"\x07HELLO\x1b]2;clean-title\x07");
    assert!(!st.pending_parser.is_discarding());
    assert_eq!(line_text(&st, 0), "HELLO");
    assert_eq!(st.stats().title.as_deref(), Some("clean-title"));

    // 12 MiB unclosed OSC inside `?2026h` sync frame stays bounded and recovers cleanly
    st.process_output(b"\x1b[?2026h\x1b]2;");
    for _ in 0..192 {
        st.process_output(&chunk);
    }
    assert!(st.pending_parser.is_discarding());
    assert!(st.sync_buffer.is_empty());
    st.process_output(b"\x07\x1b[?2026l\r\nWORLD");
    assert_eq!(line_text(&st, 1), "WORLD");

    // Overlong OSC aborted by `ESC [` starts a new valid CSI sequence cleanly
    st.process_output(b"\x1b]2;");
    for _ in 0..4 {
        st.process_output(&chunk);
    }
    st.process_output(b"\x1b[31mRED");
    assert_eq!(line_text(&st, 1), "WORLDRED");
    assert_eq!(
        st.term.grid()[Line(1)][Column(5)].fg,
        Color::Named(NamedColor::Red)
    );
}

// #77 (limiting): Window title stack (`CSI 22 t` / `CSI 23 t`) survives snapshot round-trip
#[test]
fn test_qa77_title_stack_push_pop_round_trip() {
    // Exact QA counterexample: `\x1b]2;A\x07\x1b[22t\x1b]2;B\x07` -> snapshot -> `\x1b[23t` -> `A`
    let (_, replay) = assert_cutover_equiv(
        20,
        4,
        b"\x1b]2;A\x07\x1b[22t\x1b]2;B\x07",
        b"\x1b[23t",
        "qa77_title_stack_single_pop",
    );
    assert_eq!(replay.stats().title.as_deref(), Some("A"));

    // Multi-level title stack: push A, push B, set C -> pop -> B -> pop -> A
    let (mut origin, mut replay2) = assert_cutover_equiv(
        20,
        4,
        b"\x1b]2;A\x07\x1b[22t\x1b]2;B\x07\x1b[22t\x1b]2;C\x07",
        b"\x1b[23t",
        "qa77_title_stack_multi_pop1",
    );
    assert_eq!(replay2.stats().title.as_deref(), Some("B"));
    origin.process_output(b"\x1b[23t");
    replay2.process_output(b"\x1b[23t");
    assert_modes_equal(&origin, &replay2, "qa77_title_stack_multi_pop2");
    assert_eq!(replay2.stats().title.as_deref(), Some("A"));
}

// #78 (limiting): `?47`-preserved inactive alt screen survives reconnect while on Primary
#[test]
fn test_qa78_preserved_alt47_grid_survives_primary_reconnect() {
    // Exact QA counterexample: `\x1b[?47h\x1b[HKEEP\x1b[?47l` -> reconnect on Primary -> `\x1b[?47h`
    let (_, replay) = assert_cutover_equiv(
        20,
        4,
        b"\x1b[?47h\x1b[HKEEP\x1b[?47l",
        b"\x1b[?47h",
        "qa78_preserved_alt47_minimal",
    );
    assert!(replay.stats().alt_screen);
    assert_eq!(line_text(&replay, 0), "KEEP");

    // Combined with Primary scrollback + Primary content: reconnect on Primary -> enter ?47h -> exit ?47l
    let mut prefix = String::new();
    for i in 0..8 {
        prefix.push_str(&format!("p-{i:02}\r\n"));
    }
    prefix.push_str("PRIM_CUR\x1b[?47h\x1b[1;1HALT_KEEP_47\x1b[3;2HLINE3\x1b[?47l");

    let (mut origin, mut replay2) = assert_cutover_equiv(
        20,
        4,
        prefix.as_bytes(),
        b"\x1b[?47h",
        "qa78_preserved_alt47_with_primary_scrollback_enter",
    );
    assert!(replay2.stats().alt_screen);
    assert_eq!(line_text(&replay2, 0), "ALT_KEEP_47");
    assert_eq!(line_text(&replay2, 2), " LINE3");

    origin.process_output(b"\x1b[?47l");
    replay2.process_output(b"\x1b[?47l");
    assert_grids_equal(&origin, &replay2, "qa78_preserved_alt47_back_to_primary");
    assert_modes_equal(&origin, &replay2, "qa78_preserved_alt47_back_to_primary");
    assert_eq!(replay2.stats().history_lines, 5);
    assert_eq!(line_text(&replay2, -5), "p-00");
    assert_eq!(line_text(&replay2, 3), "PRIM_CUR");
}

// ---------------------------------------------------------------------------
// 14. Codex QA v3 Final 3 Objections (#112, #113, #114) vs Native alacritty_terminal
// ---------------------------------------------------------------------------

/// Helper running an identical byte stream through an unwrapped native
/// `alacritty_terminal::Term<TitleRecorder> + vte::ansi::Processor<StdSyncHandler>`.
fn run_native_alacritty(
    cols: usize,
    rows: usize,
    chunks: &[&[u8]],
) -> (alacritty_terminal::Term<NativeTitleListener>, Option<String>) {
    let listener = NativeTitleListener::default();
    let dims = NativeDims(cols, rows);
    let mut term = alacritty_terminal::Term::new(
        alacritty_terminal::term::Config {
            kitty_keyboard: true,
            ..Default::default()
        },
        &dims,
        listener.clone(),
    );
    let mut proc = alacritty_terminal::vte::ansi::Processor::<
        alacritty_terminal::vte::ansi::StdSyncHandler,
    >::new();
    for chunk in chunks {
        proc.advance(&mut term, chunk);
    }
    let title = listener.title();
    (term, title)
}

#[derive(Clone, Copy)]
struct NativeDims(usize, usize);
impl Dimensions for NativeDims {
    fn total_lines(&self) -> usize {
        self.1
    }
    fn screen_lines(&self) -> usize {
        self.1
    }
    fn columns(&self) -> usize {
        self.0
    }
}

#[derive(Clone, Default)]
struct NativeTitleListener {
    title: std::sync::Arc<std::sync::Mutex<Option<String>>>,
}

impl NativeTitleListener {
    fn title(&self) -> Option<String> {
        self.title.lock().unwrap().clone()
    }
}

impl alacritty_terminal::event::EventListener for NativeTitleListener {
    fn send_event(&self, event: alacritty_terminal::event::Event) {
        match event {
            alacritty_terminal::event::Event::Title(t) => {
                *self.title.lock().unwrap() = Some(t);
            }
            alacritty_terminal::event::Event::ResetTitle => {
                *self.title.lock().unwrap() = None;
            }
            _ => {}
        }
    }
}

/// Assert `ShadowTerminal` active screen cells + cursor match native `alacritty_terminal::Term` cell-for-cell.
fn assert_matches_native(
    shadow: &ShadowTerminal,
    native: &alacritty_terminal::Term<NativeTitleListener>,
    label: &str,
) {
    let gs = shadow.term.grid();
    let gn = native.grid();
    assert_eq!(gs.columns(), gn.columns(), "{label}: cols mismatch vs native");
    assert_eq!(gs.screen_lines(), gn.screen_lines(), "{label}: rows mismatch vs native");
    for r in 0..gs.screen_lines() as i32 {
        for c in 0..gs.columns() {
            assert_cell_eq(
                &gs[Line(r)][Column(c)],
                &gn[Line(r)][Column(c)],
                &format!("{label} vs native r={r} c={c}"),
            );
        }
    }
    assert_eq!(
        gs.cursor.point, gn.cursor.point,
        "{label}: cursor mismatch vs native"
    );
}

// #112 (fatal): ESU (`\x1b[?2026l`) must be forwarded to cancel/terminate truncated sequences
// inside a sync frame, matching native `alacritty_terminal 0.26.0` cell-for-cell.
#[test]
fn test_qa112_esu_cancels_truncated_sequences_matching_native_alacritty() {
    let cases: &[(&str, &[u8], &[u8], &str, Option<&str>)] = &[
        (
            "truncated_csi",
            b"A\x1b[?2026hB\x1b[31\x1b[?2026l",
            b"OK",
            "ABOK",
            None,
        ),
        (
            "truncated_osc",
            b"A\x1b[?2026hB\x1b]2;title\x1b[?2026l",
            b"OK",
            "ABOK",
            Some("title"),
        ),
        (
            "truncated_utf8",
            b"A\x1b[?2026hB\xe4\xb8\x1b[?2026l",
            b"OK",
            "AB\u{fffd}OK",
            None,
        ),
        (
            "truncated_esc_charset",
            b"A\x1b[?2026hB\x1b(\x1b[?2026l",
            b"OK",
            "ABOK",
            None,
        ),
        (
            "truncated_dcs",
            b"A\x1b[?2026hB\x1bPignored\x1b[?2026l",
            b"OK",
            "ABOK",
            None,
        ),
        (
            "nested_bsu_then_esu",
            b"A\x1b[?2026hB\x1b[?2026hC\x1b[?2026l",
            b"OK",
            "ABCOK",
            None,
        ),
    ];

    for &(name, prefix, suffix, expected_row0, expected_title) in cases {
        let (origin, mut replay) =
            assert_cutover_equiv(20, 4, prefix, suffix, &format!("qa112_{name}"));
        let (native, native_title) = run_native_alacritty(20, 4, &[prefix, suffix]);

        assert_eq!(line_text(&origin, 0), expected_row0, "qa112_{name} origin text");
        assert_eq!(line_text(&replay, 0), expected_row0, "qa112_{name} replay text");
        assert_eq!(origin.stats().title.as_deref(), expected_title, "qa112_{name} origin title");
        assert_eq!(replay.stats().title.as_deref(), expected_title, "qa112_{name} replay title");
        assert_eq!(native_title.as_deref(), expected_title, "qa112_{name} native title");

        assert_matches_native(&origin, &native, &format!("qa112_{name}_origin"));
        assert_matches_native(&replay, &native, &format!("qa112_{name}_replay"));

        // Second snapshot after suffix must also produce identical state
        let snap2 = replay.serialize_snapshot();
        let mut replay2 = ShadowTerminal::new(20, 4, ScrollbackLimit::Lines(100));
        replay2.process_output(&snap2);
        assert_grids_equal(&origin, &replay2, &format!("qa112_{name}_second_snap"));
        assert_modes_equal(&origin, &replay2, &format!("qa112_{name}_second_snap"));
    }

    // Also verify cross-chunk split ESU (`\x1b[?20` | `26l`) cancelling a truncated CSI
    let mut origin = ShadowTerminal::new(20, 4, ScrollbackLimit::Lines(10));
    origin.process_output(b"A\x1b[?2026hB\x1b[31\x1b[?20");
    origin.process_output(b"26l");
    let snap = origin.serialize_snapshot();
    let mut replay = ShadowTerminal::new(20, 4, ScrollbackLimit::Lines(10));
    replay.process_output(&snap);
    origin.process_output(b"OK");
    replay.process_output(b"OK");
    let (native, _) =
        run_native_alacritty(20, 4, &[b"A\x1b[?2026hB\x1b[31\x1b[?20", b"26l", b"OK"]);
    assert_eq!(line_text(&replay, 0), "ABOK");
    assert_matches_native(&replay, &native, "qa112_split_esu");
}

// #113 (fatal): Overlong OSC/DCS/APC/PM/SOS in DiscardOsc/DiscardString/Discard*Esc must emit
// compact harmless parser tail in snapshot so reconnecting clients ignore remaining payload
// identically to native `alacritty_terminal 0.26.0` without touching existing title/hyperlinks.
#[test]
fn test_qa113_overlong_discard_snapshot_tail_matches_native_alacritty() {
    let flood_66k = vec![b'x'; 66_000];

    // Helper: set existing title "keep-title", emit `prefix_head + flood_66k + prefix_tail`,
    // snapshot into fresh `ShadowTerminal` AND fresh native `Term`, feed `suffix` to all three.
    let check_case = |label: &str,
                      prefix_head: &[u8],
                      prefix_tail: &[u8],
                      suffix: &[u8],
                      expect_text: &str,
                      expect_title_preserved: bool| {
        let mut full_prefix = Vec::with_capacity(64 + flood_66k.len() + prefix_tail.len());
        full_prefix.extend_from_slice(b"\x1b]2;keep-title\x07");
        full_prefix.extend_from_slice(prefix_head);
        full_prefix.extend_from_slice(&flood_66k);
        full_prefix.extend_from_slice(prefix_tail);

        let mut origin = ShadowTerminal::new(20, 4, ScrollbackLimit::Lines(10));
        origin.process_output(&full_prefix);

        let snap = origin.serialize_snapshot();
        assert!(
            snap.len() < 1024,
            "{label}: snapshot during overlong discard must stay compact, got {} B",
            snap.len()
        );
        assert_eq!(snap, origin.serialize_snapshot(), "{label}: snapshot idempotency");

        // Replay into fresh ShadowTerminal
        let mut replay = ShadowTerminal::new(20, 4, ScrollbackLimit::Lines(10));
        replay.process_output(&snap);

        // Replay into fresh native alacritty_terminal::Term
        let (native_replayed, native_replayed_title) =
            run_native_alacritty(20, 4, &[&snap, suffix]);

        // Direct native alacritty_terminal::Term baseline
        let (native_direct, _) = run_native_alacritty(20, 4, &[&full_prefix, suffix]);

        origin.process_output(suffix);
        replay.process_output(suffix);

        assert_eq!(line_text(&origin, 0), expect_text, "{label} origin text");
        assert_eq!(line_text(&replay, 0), expect_text, "{label} replay text");
        assert_matches_native(&origin, &native_direct, &format!("{label}_origin_vs_direct"));
        assert_matches_native(&replay, &native_direct, &format!("{label}_replay_vs_direct"));
        assert_matches_native(&replay, &native_replayed, &format!("{label}_replay_vs_native_replayed"));

        if expect_title_preserved {
            assert_eq!(origin.stats().title.as_deref(), Some("keep-title"), "{label} origin title");
            assert_eq!(replay.stats().title.as_deref(), Some("keep-title"), "{label} replay title");
            assert_eq!(
                native_replayed_title.as_deref(),
                Some("keep-title"),
                "{label} native_replayed title"
            );
        }

        // Second snapshot matches too
        let snap2 = replay.serialize_snapshot();
        let mut replay2 = ShadowTerminal::new(20, 4, ScrollbackLimit::Lines(10));
        replay2.process_output(&snap2);
        assert_grids_equal(&origin, &replay2, &format!("{label}_second_snap"));
    };

    // 1. DiscardOsc + BEL termination
    check_case("qa113_osc_bel", b"A\x1b]2;", b"", b"TAIL\x07OK", "AOK", true);

    // 2. DiscardOsc + ST (`ESC \`) termination
    check_case("qa113_osc_st", b"A\x1b]2;", b"", b"TAIL\x1b\\OK", "AOK", true);

    // 3. DiscardOscEsc (cut right after lone ESC) + `\\OK`
    check_case("qa113_osc_esc_st", b"A\x1b]2;", b"\x1b", b"\\OK", "AOK", true);

    // 4. DiscardOscEsc (cut right after lone ESC) + `[31mOK` -> red OK!
    check_case("qa113_osc_esc_csi", b"A\x1b]2;", b"\x1b", b"[31mOK", "AOK", true);

    // 5. DiscardString (overlong DCS) + `TAIL\x07MORE\x1b\\OK` (BEL must NOT terminate DiscardString!)
    check_case(
        "qa113_dcs_bel_ignored",
        b"A\x1bP",
        b"",
        b"TAIL\x07MORE\x1b\\OK",
        "AOK",
        true,
    );

    // 6. DiscardString (overlong APC) + `TAIL\x07MORE\x1b\\OK`
    check_case(
        "qa113_apc_bel_ignored",
        b"A\x1b_",
        b"",
        b"TAIL\x07MORE\x1b\\OK",
        "AOK",
        true,
    );

    // 7. DiscardStringEsc (cut right after lone ESC) + `\\OK` and `[31mOK`
    check_case("qa113_dcs_esc_st", b"A\x1bP", b"\x1b", b"\\OK", "AOK", true);
    check_case("qa113_dcs_esc_csi", b"A\x1bP", b"\x1b", b"[31mOK", "AOK", true);
}

// #114 (limiting): Iterative `process_stream` handles 2048 & 16384 consecutive empty sync frames
// with zero recursion and zero suffix cloning. (Isolated VmRSS/VmHWM test in tests/rss_overlong_osc.rs.)
#[test]
fn test_qa114_many_consecutive_sync_frames_iterative_no_stack_overflow() {
    for count in [2048usize, 16_384] {
        let mut payload = Vec::with_capacity(count * 16 + 8);
        payload.extend_from_slice(b"START:");
        for _ in 0..count {
            payload.extend_from_slice(b"\x1b[?2026h\x1b[?2026l");
        }
        payload.extend_from_slice(b"END");

        let mut st = ShadowTerminal::new(80, 24, ScrollbackLimit::Lines(0));
        st.process_output(&payload);

        assert!(!st.cleanup_state().sync_output);
        assert!(st.sync_buffer.is_empty());
        assert_eq!(line_text(&st, 0), "START:END");
    }
}

// #135 (fatal, closes #11): Exact 64 KiB (`MAX_PENDING_PARSER_BYTES == 65536`) boundary when
// `0x1b` arrives in `ParserState::String` (DCS/APC/SOS/PM) or `ParserState::Osc` must never drop
// `0x1b` from `snapshot_tail()`. Verifies 4-way equality across:
//   native alacritty_terminal == snapshot + live == origin 2nd snapshot == replay 2nd snapshot.
#[test]
fn test_qa135_exact_64kib_boundary_string_esc_all_introducers() {
    let introducers: &[(&str, &[u8])] = &[
        ("dcs", b"\x1bP"),
        ("apc", b"\x1b_"),
        ("sos", b"\x1bX"),
        ("pm", b"\x1b^"),
    ];
    let lengths: &[usize] = &[65_533, 65_534, 65_535, 66_000];
    let suffixes: &[(&str, &[u8], Color)] = &[
        ("st_ok", b"\\OK", Color::Named(NamedColor::Foreground)),
        ("csi_red_ok", b"[31mOK", Color::Named(NamedColor::Red)),
        ("double_esc_red_ok", b"\x1b[31mOK", Color::Named(NamedColor::Red)),
    ];

    for &(intro_name, intro) in introducers {
        for &len in lengths {
            let mut prefix = Vec::with_capacity(1 + intro.len() + len + 1);
            prefix.push(b'A');
            prefix.extend_from_slice(intro);
            prefix.resize(1 + intro.len() + len, b'x');
            prefix.push(0x1b);

            for &(suf_name, suffix, expected_ok_fg) in suffixes {
                let label = format!("qa135_{intro_name}_len{len}_{suf_name}");

                let mut origin = ShadowTerminal::new(20, 4, ScrollbackLimit::Lines(10));
                origin.process_output(&prefix);
                let snap1 = origin.serialize_snapshot();
                assert_eq!(snap1, origin.serialize_snapshot(), "{label}: snap1 idempotency");

                let mut replay = ShadowTerminal::new(20, 4, ScrollbackLimit::Lines(10));
                replay.process_output(&snap1);

                origin.process_output(suffix);
                replay.process_output(suffix);

                let (native, _) = run_native_alacritty(20, 4, &[&prefix, suffix]);

                assert_eq!(line_text(&origin, 0), "AOK", "{label}: origin text");
                assert_eq!(line_text(&replay, 0), "AOK", "{label}: replay text");
                assert_eq!(
                    replay.term.grid()[Line(0)][Column(1)].fg,
                    expected_ok_fg,
                    "{label}: OK fg color"
                );
                assert_matches_native(&origin, &native, &format!("{label}_origin"));
                assert_matches_native(&replay, &native, &format!("{label}_replay"));

                // Verify origin 2nd snapshot == replay 2nd snapshot == native
                let origin_snap2 = origin.serialize_snapshot();
                let replay_snap2 = replay.serialize_snapshot();
                let mut origin_r2 = ShadowTerminal::new(20, 4, ScrollbackLimit::Lines(10));
                origin_r2.process_output(&origin_snap2);
                let mut replay_r2 = ShadowTerminal::new(20, 4, ScrollbackLimit::Lines(10));
                replay_r2.process_output(&replay_snap2);

                assert_grids_equal(&origin_r2, &replay_r2, &format!("{label}_second_snaps"));
                assert_modes_equal(&origin_r2, &replay_r2, &format!("{label}_second_snaps"));
                assert_matches_native(&origin_r2, &native, &format!("{label}_origin_r2"));
                assert_matches_native(&replay_r2, &native, &format!("{label}_replay_r2"));
            }
        }
    }

    // Also verify OSC (`\x1b]2;`, 4-byte introducer) around exact 64 KiB boundary:
    // 65531 (buf=65535), 65532 (buf=65536 exact full), 65533 (DiscardOsc), 65534 (DiscardOsc).
    for &len in &[65_531usize, 65_532, 65_533, 65_534] {
        let mut prefix = Vec::with_capacity(5 + len + 1);
        prefix.extend_from_slice(b"A\x1b]2;");
        prefix.resize(5 + len, b'x');
        prefix.push(0x1b);

        for &(suf_name, suffix, expected_ok_fg) in suffixes {
            let label = format!("qa135_osc_len{len}_{suf_name}");

            let mut origin = ShadowTerminal::new(20, 4, ScrollbackLimit::Lines(10));
            origin.process_output(&prefix);
            let snap1 = origin.serialize_snapshot();
            assert_eq!(snap1, origin.serialize_snapshot(), "{label}: snap1 idempotency");

            let mut replay = ShadowTerminal::new(20, 4, ScrollbackLimit::Lines(10));
            replay.process_output(&snap1);

            origin.process_output(suffix);
            replay.process_output(suffix);

            let (native, _) = run_native_alacritty(20, 4, &[&prefix, suffix]);

            assert_eq!(line_text(&origin, 0), "AOK", "{label}: origin text");
            assert_eq!(line_text(&replay, 0), "AOK", "{label}: replay text");
            assert_eq!(
                replay.term.grid()[Line(0)][Column(1)].fg,
                expected_ok_fg,
                "{label}: OK fg color"
            );
            assert_matches_native(&origin, &native, &format!("{label}_origin"));
            assert_matches_native(&replay, &native, &format!("{label}_replay"));

            let mut origin_r2 = ShadowTerminal::new(20, 4, ScrollbackLimit::Lines(10));
            origin_r2.process_output(&origin.serialize_snapshot());
            let mut replay_r2 = ShadowTerminal::new(20, 4, ScrollbackLimit::Lines(10));
            replay_r2.process_output(&replay.serialize_snapshot());
            assert_grids_equal(&origin_r2, &replay_r2, &format!("{label}_second_snaps"));
            assert_matches_native(&replay_r2, &native, &format!("{label}_replay_r2"));
        }
    }
}

