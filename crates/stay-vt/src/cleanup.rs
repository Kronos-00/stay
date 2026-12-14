use std::fmt::Write as _;

/// Snapshot of active outer-terminal modes needed to emit a minimal, lossless detach cleanup sequence.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct DetachCleanupState {
    pub alt_screen: bool,
    pub has_scroll_region: bool,
    pub kitty_keyboard_depth: usize,
    pub primary_kitty_keyboard_depth: usize,
    pub mouse_active: bool,
    pub bracketed_paste: bool,
    pub focus_events: bool,
    pub app_cursor: bool,
    pub app_keypad: bool,
    pub modify_other_keys: bool,
    pub sync_output: bool,
}

/// Render an outer-terminal cleanup sequence that safely restores normal shell ergonomics
/// without destroying the outer terminal's scrollback buffer or visible primary screen.
///
/// - When `state` is `Some(s)`, only active modes are undone (using `\x1b[?1049l` when `s.alt_screen`
///   is true so the outer terminal restores its saved primary screen & cursor cleanly).
/// - When `state` is `None` (unknown/crash fallback), uses `\x1b[?1047l` instead of `?1049l`
///   to exit alternate screen without risking a stale `DECRC` cursor jump, and unconditionally
///   resets all mouse, paste, focus, keyboard, sync, style, and cursor modes.
pub(crate) fn render_detach_cleanup(state: Option<DetachCleanupState>) -> Vec<u8> {
    let mut out = String::with_capacity(160);

    match state {
        Some(s) => {
            if s.sync_output {
                // Close synchronized output first so the outer terminal renders the cleanup.
                out.push_str("\x1b[?2026l");
            }
            // Always close any potentially open OSC 8 hyperlink.
            out.push_str("\x1b]8;;\x1b\\");

            if s.kitty_keyboard_depth > 0 {
                // Pop on the active screen before exiting alternate screen.
                let _ = write!(out, "\x1b[<{}u", s.kitty_keyboard_depth);
            }

            if s.alt_screen {
                out.push_str("\x1b[?1049l");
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

            // Restore baseline SGR, Origin mode off, Auto-wrap on, default cursor style, visible cursor.
            out.push_str("\x1b[0m\x1b[?6l\x1b[?7h\x1b[0 q\x1b[?25h");
        }
        None => {
            // Conservative crash/unknown recovery:
            // - Close sync output & OSC 8
            // - Pop Kitty stack both before and after ?1047l (harmless no-op if empty)
            // - Use ?1047l (NOT ?1049l) to avoid clobbering cursor with stale DECRC
            // - Reset scroll region, all mouse/input/keyboard modes, SGR, wrap, cursor
            out.push_str(
                "\x1b[?2026l\x1b]8;;\x1b\\\x1b[<99u\x1b[?1047l\x1b[<99u\x1b[r\
                 \x1b[?9l\x1b[?1000l\x1b[?1002l\x1b[?1003l\x1b[?1005l\x1b[?1006l\x1b[?1015l\x1b[?1016l\
                 \x1b[?2004l\x1b[?1004l\x1b[?1l\x1b>\x1b[>4;0m\
                 \x1b[0m\x1b[?6l\x1b[?7h\x1b[0 q\x1b[?25h",
            );
        }
    }

    out.into_bytes()
}
