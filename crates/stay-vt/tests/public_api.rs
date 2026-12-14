//! Black-box integration test verifying the exact locked Architecture Blueprint v3 §3 & §5.1 public API.

use stay_vt::{
    DetachCleanupState, ScrollbackLimit, ShadowStats, ShadowTerminal, TermSize, MAX_TERM_CELLS,
    MAX_TERM_COLS, MAX_TERM_ROWS,
};

#[test]
fn public_api_contract_smoke() {
    assert_eq!(MAX_TERM_COLS, 1024);
    assert_eq!(MAX_TERM_ROWS, 512);
    assert_eq!(MAX_TERM_CELLS, 262_144);

    let size = TermSize { cols: 80, rows: 24 };
    assert_eq!(size.cols, 80);
    assert_eq!(size.rows, 24);

    let mut term = ShadowTerminal::new(size.cols, size.rows, ScrollbackLimit::Lines(1000));
    let replies = term.process_output(b"hello \x1b[32mstay\x1b[0m\r\n\x1b[5n");
    assert_eq!(replies, vec![b"\x1b[0n".to_vec()]);

    assert!(!term.kitty_keyboard_active());
    assert!(!term.resize(0, 0));
    assert!(!term.resize(u16::MAX, u16::MAX));
    assert!(term.resize(100, 30));

    let stats: ShadowStats = term.stats();
    assert_eq!(stats.cols, 100);
    assert_eq!(stats.rows, 30);
    assert_eq!(stats.max_history_lines, 1000);
    assert!(!stats.alt_screen);
    assert_eq!(stats.title, None);

    let snap = term.serialize_snapshot();
    assert!(snap.starts_with(b"\x1b[?2026h\x1b[?25l\x1b[0m\x1b[r\x1b[?6l\x1b[?7h\x1b[H\x1b[J"));
    assert!(snap.ends_with(b"\x1b[?2026l"));

    let state: DetachCleanupState = term.cleanup_state();
    assert!(!state.alt_screen);
    assert!(!state.mouse_active);
    assert_eq!(state.primary_kitty_keyboard_depth, 0);

    let cleanup_known = ShadowTerminal::render_detach_cleanup(Some(state));
    let cleanup_unknown = ShadowTerminal::render_detach_cleanup(None);
    assert!(!cleanup_known.is_empty());
    assert!(!cleanup_unknown.is_empty());
}
