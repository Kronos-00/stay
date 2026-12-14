//! Minimal stub implementation of `stay-vt` matching Architecture Blueprint v2 Section 3.
//!
//! This stub enables independent compilation, unit testing, and end-to-end infrastructure
//! validation of `stay` during Phase 2B parallel development. It will be replaced verbatim
//! by `vt-dev`'s full `alacritty_terminal`-backed `crates/stay-vt` crate in Phase 2 integration.

use std::collections::VecDeque;

const MIN_COLS: u16 = 2;
const MIN_ROWS: u16 = 1;
const DEFAULT_MAX_LINE_BYTES: usize = 4096;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct TermSize {
    pub cols: u16,
    pub rows: u16,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ScrollbackLimit {
    Lines(usize),
    Bytes(usize),
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub struct DetachCleanupState {
    pub alt_screen: bool,
    pub has_scroll_region: bool,
    pub kitty_keyboard_depth: usize,
    pub mouse_active: bool,
    pub bracketed_paste: bool,
    pub focus_events: bool,
    pub app_cursor: bool,
    pub app_keypad: bool,
    pub modify_other_keys: bool,
    pub sync_output: bool,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ShadowStats {
    pub cols: u16,
    pub rows: u16,
    pub history_lines: usize,
    pub max_history_lines: usize,
    pub alt_screen: bool,
    pub title: Option<String>,
}

pub struct ShadowTerminal {
    cols: u16,
    rows: u16,
    scrollback: ScrollbackLimit,
    max_history_lines: usize,
    cleanup: DetachCleanupState,
    title: Option<String>,
    lines: VecDeque<Vec<u8>>,
    current_line: Vec<u8>,
    tail_scan: Vec<u8>,
}

impl ShadowTerminal {
    pub fn new(cols: u16, rows: u16, scrollback: ScrollbackLimit) -> Self {
        let cols = cols.max(MIN_COLS);
        let rows = rows.max(MIN_ROWS);
        let max_history_lines = compute_max_history_lines(cols, scrollback);
        Self {
            cols,
            rows,
            scrollback,
            max_history_lines,
            cleanup: DetachCleanupState::default(),
            title: None,
            lines: VecDeque::new(),
            current_line: Vec::new(),
            tail_scan: Vec::new(),
        }
    }

    pub fn process_output(&mut self, bytes: &[u8]) -> Vec<Vec<u8>> {
        let mut replies = Vec::new();
        if bytes.is_empty() {
            return replies;
        }

        // Maintain a small rolling window for recognizing key CSI markers in stub mode
        // (DSR 5n/6n, Alt Screen ?1049h/l, Kitty keyboard >u/<u, mouse ?1000h/l).
        let mut scan = Vec::with_capacity(self.tail_scan.len() + bytes.len());
        scan.extend_from_slice(&self.tail_scan);
        scan.extend_from_slice(bytes);

        let mut i = 0;
        while i < scan.len() {
            if scan[i] == 0x1b && i + 1 < scan.len() && scan[i + 1] == b'[' {
                let rest = &scan[i + 2..];
                if rest.starts_with(b"5n") {
                    replies.push(b"\x1b[0n".to_vec());
                    i += 4;
                    continue;
                } else if rest.starts_with(b"6n") {
                    replies.push(b"\x1b[1;1R".to_vec());
                    i += 4;
                    continue;
                } else if rest.starts_with(b"?1049h") {
                    self.cleanup.alt_screen = true;
                    i += 8;
                    continue;
                } else if rest.starts_with(b"?1049l") {
                    self.cleanup.alt_screen = false;
                    i += 8;
                    continue;
                } else if rest.starts_with(b"?1000h") || rest.starts_with(b"?1006h") {
                    self.cleanup.mouse_active = true;
                    i += 8;
                    continue;
                } else if rest.starts_with(b"?1000l") || rest.starts_with(b"?1006l") {
                    self.cleanup.mouse_active = false;
                    i += 8;
                    continue;
                } else if rest.starts_with(b"?2004h") {
                    self.cleanup.bracketed_paste = true;
                    i += 8;
                    continue;
                } else if rest.starts_with(b"?2004l") {
                    self.cleanup.bracketed_paste = false;
                    i += 8;
                    continue;
                } else if rest.starts_with(b">1u") || rest.starts_with(b">3u") {
                    self.cleanup.kitty_keyboard_depth =
                        self.cleanup.kitty_keyboard_depth.saturating_add(1).min(64);
                    i += 5;
                    continue;
                } else if rest.starts_with(b"<u") || rest.starts_with(b"<1u") {
                    self.cleanup.kitty_keyboard_depth =
                        self.cleanup.kitty_keyboard_depth.saturating_sub(1);
                    i += if rest.starts_with(b"<1u") { 5 } else { 4 };
                    continue;
                }
            }
            i += 1;
        }

        // Keep up to 16 trailing bytes in case an escape sequence straddles chunks.
        let keep = scan.len().min(16);
        self.tail_scan.clear();
        self.tail_scan.extend_from_slice(&scan[scan.len() - keep..]);

        // Record bounded line history for stub snapshot replay.
        let max_total_lines = self.max_history_lines.saturating_add(self.rows as usize);
        for &b in bytes {
            if b == b'\n' {
                let finished = std::mem::take(&mut self.current_line);
                if max_total_lines > 0 {
                    while self.lines.len() >= max_total_lines {
                        self.lines.pop_front();
                    }
                    self.lines.push_back(finished);
                }
            } else if self.current_line.len() < DEFAULT_MAX_LINE_BYTES {
                self.current_line.push(b);
            }
        }

        replies
    }

    pub fn resize(&mut self, cols: u16, rows: u16) -> bool {
        if cols == 0 || rows == 0 {
            return false;
        }
        let cols = cols.max(MIN_COLS);
        let rows = rows.max(MIN_ROWS);
        self.cols = cols;
        self.rows = rows;
        self.max_history_lines = compute_max_history_lines(cols, self.scrollback);
        let max_total = self.max_history_lines.saturating_add(self.rows as usize);
        while self.lines.len() > max_total {
            self.lines.pop_front();
        }
        true
    }

    pub fn serialize_snapshot(&mut self) -> Vec<u8> {
        let mut out = Vec::new();
        out.extend_from_slice(b"\x1b[?2026h\x1b[?25l\x1b[0m\x1b[r\x1b[?6l\x1b[?7h\x1b[2J\x1b[H");
        for line in &self.lines {
            out.extend_from_slice(line);
            out.extend_from_slice(b"\r\n");
        }
        out.extend_from_slice(&self.current_line);
        if self.cleanup.alt_screen {
            out.extend_from_slice(b"\x1b[?1049h");
        }
        if self.cleanup.mouse_active {
            out.extend_from_slice(b"\x1b[?1000h");
        }
        if self.cleanup.bracketed_paste {
            out.extend_from_slice(b"\x1b[?2004h");
        }
        out.extend_from_slice(b"\x1b[?25h\x1b[?2026l");
        out
    }

    pub fn kitty_keyboard_active(&self) -> bool {
        self.cleanup.kitty_keyboard_depth > 0
    }

    pub fn cleanup_state(&self) -> DetachCleanupState {
        self.cleanup
    }

    pub fn render_detach_cleanup(state: Option<DetachCleanupState>) -> Vec<u8> {
        let mut out = Vec::with_capacity(128);
        match state {
            Some(s) if s.alt_screen => out.extend_from_slice(b"\x1b[?1049l"),
            None => out.extend_from_slice(b"\x1b[?1047l"),
            Some(_) => {}
        }
        out.extend_from_slice(
            b"\x1b[?2026l\x1b[?9l\x1b[?1000l\x1b[?1002l\x1b[?1003l\x1b[?1005l\x1b[?1006l\x1b[?1015l\x1b[?1016l\x1b[?2004l\x1b[?1004l\x1b[?1l\x1b>\x1b[<99u\x1b[>4;0m",
        );
        if state.map_or(true, |s| s.has_scroll_region) {
            out.extend_from_slice(b"\x1b[r");
        }
        out.extend_from_slice(b"\x1b[0m\x1b[?6l\x1b[?7h\x1b[0 q\x1b[?25h");
        out
    }

    pub fn stats(&self) -> ShadowStats {
        let screen_rows = self.rows as usize;
        let history_lines = self.lines.len().saturating_sub(screen_rows);
        ShadowStats {
            cols: self.cols,
            rows: self.rows,
            history_lines,
            max_history_lines: self.max_history_lines,
            alt_screen: self.cleanup.alt_screen,
            title: self.title.clone(),
        }
    }
}

fn compute_max_history_lines(cols: u16, limit: ScrollbackLimit) -> usize {
    match limit {
        ScrollbackLimit::Lines(n) => n,
        ScrollbackLimit::Bytes(bytes) => {
            let row_bytes = (cols as usize).saturating_mul(24).saturating_add(32);
            (bytes / row_bytes.max(1)).clamp(100, 100_000)
        }
    }
}
