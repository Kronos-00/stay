use std::fmt::Write as _;

/// Snapshot of active outer-terminal modes needed to emit a minimal, lossless detach cleanup sequence.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct DetachCleanupState {
    pub alt_screen: bool,
    pub has_scroll_region: bool,
    /// Active screen's Kitty Keyboard Protocol pop depth (Alt stack depth when in Alt Screen,
    /// Primary stack depth when on Primary Screen).
    pub kitty_keyboard_depth: usize,
    /// Primary screen's Kitty Keyboard Protocol pop depth, used to clean up Primary after
    /// exiting Alternate Screen via `\x1b[?1049l`.
    pub primary_kitty_keyboard_depth: usize,
    pub mouse_active: bool,
    pub bracketed_paste: bool,
    pub focus_events: bool,
    pub app_cursor: bool,
    pub app_keypad: bool,
    pub modify_other_keys: bool,
    pub sync_output: bool,
}

/// Complete disable sequence for all mouse, paste, focus, cursor/keypad, modifyOtherKeys,
/// IRM/LNM, G0 ASCII charset, SGR, origin, auto-wrap, cursor style, and cursor visibility modes.
const FULL_MODE_RESET_TAIL: &str = "\
    \x1b[?9l\x1b[?1000l\x1b[?1002l\x1b[?1003l\x1b[?1005l\x1b[?1006l\x1b[?1015l\x1b[?1016l\
    \x1b[?2004l\x1b[?1004l\x1b[?1l\x1b>\x1b[>4;0m\
    \x1b[4l\x1b[20l\x1b(B\x0f\x1b[0m\x1b[?6l\x1b[?7h\x1b[0 q\x1b[?25h";

/// Render an outer-terminal cleanup sequence that safely restores normal shell ergonomics
/// without destroying the outer terminal's scrollback buffer or visible primary screen.
///
/// - Always emits `\x1b[?2026l` first to flush any unclosed synchronized update frame on the
///   outer terminal.
/// - When `state` is `Some(s)` and `s.sync_output` is `true`, escalates to conservative
///   dual-screen cleanup after `\x1b[?2026l` because the flushed sync frame may have contained
///   arbitrary uncommitted alt-screen, mouse, Kitty, or scroll-region transitions.
/// - When `state` is `Some(s)` and `s.sync_output` is `false`, performs targeted cleanup:
///   pops Alt Kitty stack -> exits Alt Screen (`\x1b[?1049l`) -> pops Primary Kitty stack ->
///   resets active scroll region/mouse/input modes + IRM/LNM/G0 charset/SGR/cursor.
/// - When `state` is `None` (unknown/crash fallback), uses `\x1b[?1047l` instead of `?1049l`
///   to exit alternate screen without risking a stale `DECRC` cursor jump, and unconditionally
///   resets both screens' Kitty stacks and all terminal modes.
pub(crate) fn render_detach_cleanup(state: Option<DetachCleanupState>) -> Vec<u8> {
    let mut out = String::with_capacity(224);

    match state {
        Some(s) if s.sync_output => {
            // Flush any buffered synchronized update frame FIRST, then conservatively clean up
            // both Alt and Primary screens because the flushed frame may have entered Alt,
            // enabled mouse/Kitty/DECSTBM, etc.
            out.push_str("\x1b[?2026l\x1b]8;;\x1b\\\x1b[<99u");
            if s.alt_screen {
                out.push_str("\x1b[?1049l");
            } else {
                out.push_str("\x1b[?1047l");
            }
            out.push_str("\x1b[<99u\x1b[r");
            out.push_str(FULL_MODE_RESET_TAIL);
        }
        Some(s) => {
            // Always emit ?2026l first (harmless no-op if not synced) and close OSC 8.
            out.push_str("\x1b[?2026l\x1b]8;;\x1b\\");

            if s.alt_screen {
                // Pop Alt screen's Kitty stack before exiting Alt Screen.
                if s.kitty_keyboard_depth > 0 {
                    let _ = write!(out, "\x1b[<{}u", s.kitty_keyboard_depth);
                }
                out.push_str("\x1b[?1049l");
                // Now on Primary screen: pop Primary screen's Kitty stack if non-empty.
                if s.primary_kitty_keyboard_depth > 0 {
                    let _ = write!(out, "\x1b[<{}u", s.primary_kitty_keyboard_depth);
                }
            } else {
                let primary_depth = s.primary_kitty_keyboard_depth.max(s.kitty_keyboard_depth);
                if primary_depth > 0 {
                    let _ = write!(out, "\x1b[<{primary_depth}u");
                }
            }

            if s.has_scroll_region {
                out.push_str("\x1b[r");
            }

            if s.mouse_active {
                out.push_str(
                    "\x1b[?9l\x1b[?1000l\x1b[?1002l\x1b[?1003l\x1b[?1005l\x1b[?1006l\x1b[?1015l\x1b[?1016l",
                );
            }

            if s.bracketed_paste {
                out.push_str("\x1b[?2004l");
            }

            if s.focus_events {
                out.push_str("\x1b[?1004l");
            }

            if s.app_cursor {
                out.push_str("\x1b[?1l");
            }

            if s.app_keypad {
                out.push_str("\x1b>");
            }

            if s.modify_other_keys {
                out.push_str("\x1b[>4;0m");
            }

            // Always reset IRM (`4l`), LNM (`20l`), G0 ASCII charset (`\x1b(B\x0f`),
            // SGR, Origin mode, Auto-wrap, default cursor style, and cursor visibility.
            out.push_str("\x1b[4l\x1b[20l\x1b(B\x0f\x1b[0m\x1b[?6l\x1b[?7h\x1b[0 q\x1b[?25h");
        }
        None => {
            // Conservative crash/unknown recovery:
            // - Close sync output & OSC 8
            // - Pop Kitty stack both before and after ?1047l (harmless no-op if empty)
            // - Use ?1047l (NOT ?1049l) to avoid clobbering cursor with stale DECRC
            // - Reset scroll region and all terminal modes
            out.push_str("\x1b[?2026l\x1b]8;;\x1b\\\x1b[<99u\x1b[?1047l\x1b[<99u\x1b[r");
            out.push_str(FULL_MODE_RESET_TAIL);
        }
    }

    out.into_bytes()
}
