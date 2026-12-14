//! Headless shadow terminal engine, mode sidecar, and lossless ANSI snapshot serializer for `stay`.
//!
//! Built directly on top of `alacritty_terminal 0.26.0` (`default-features = false`) with a thin
//! `vte::ansi::Handler` sidecar (`ShadowHandler`) so there is zero secondary byte-stream parser.

mod cleanup;
mod handler;
mod parser;
mod snapshot;

#[cfg(test)]
mod tests;

use std::time::Instant;

use alacritty_terminal::grid::Dimensions;
use alacritty_terminal::term::{Config, Term, TermMode, MIN_COLUMNS, MIN_SCREEN_LINES};
use alacritty_terminal::vte::ansi::{ModifyOtherKeys, Processor, StdSyncHandler};

pub use crate::cleanup::DetachCleanupState;
use crate::handler::{EventCollector, ShadowHandler, SidecarState};
use crate::parser::PendingParserBuffer;

/// Hard upper bound on terminal width (columns) to prevent OOM allocations from hostile resizes.
pub const MAX_TERM_COLS: u16 = 1024;

/// Hard upper bound on terminal height (visible rows) to prevent OOM allocations.
pub const MAX_TERM_ROWS: u16 = 512;

/// Hard upper bound on visible grid area (`cols * rows`) to bound per-session memory.
pub const MAX_TERM_CELLS: usize = 262_144;

/// Hard upper bound on scrollback line count to guarantee bounded memory even for huge budgets.
const MAX_SCROLLBACK_LINES: usize = 500_000;

/// Hard upper bound on raw bytes buffered inside a single unclosed `?2026h` sync frame (1 MiB).
const MAX_SYNC_BUFFER_BYTES: usize = 1024 * 1024;

/// Estimated bytes per scrollback row (`Cell` = 24 B + row metadata overhead).
const BYTES_PER_CELL: usize = 24;
const ROW_OVERHEAD_BYTES: usize = 32;

/// Terminal dimensions in columns and visible rows.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct TermSize {
    pub cols: u16,
    pub rows: u16,
}

/// Bounded scrollback capacity specification.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ScrollbackLimit {
    /// Maximum number of scrollback lines (`0` disables scrollback).
    Lines(usize),
    /// Approximate memory budget in bytes (`0` disables scrollback; non-zero converts dynamically
    /// using `bytes_per_row = cols * 24 + 32` clamped to `1..=500_000` lines).
    Bytes(usize),
}

/// Lightweight snapshot of current shadow terminal statistics.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ShadowStats {
    pub cols: u16,
    pub rows: u16,
    pub history_lines: usize,
    pub max_history_lines: usize,
    pub alt_screen: bool,
    pub title: Option<String>,
}

/// Internal `Dimensions` adapter passed to `alacritty_terminal::Term`.
#[derive(Debug, Clone, Copy)]
struct TermDimensions {
    cols: usize,
    rows: usize,
}

impl Dimensions for TermDimensions {
    #[inline]
    fn total_lines(&self) -> usize {
        self.rows
    }

    #[inline]
    fn screen_lines(&self) -> usize {
        self.rows
    }

    #[inline]
    fn columns(&self) -> usize {
        self.cols
    }
}

#[inline]
fn clamp_new_dimensions(cols: u16, rows: u16) -> (u16, u16) {
    let cols = cols.clamp(MIN_COLUMNS as u16, MAX_TERM_COLS);
    let mut rows = rows.clamp(MIN_SCREEN_LINES as u16, MAX_TERM_ROWS);
    if (cols as usize).saturating_mul(rows as usize) > MAX_TERM_CELLS {
        rows = (MAX_TERM_CELLS / (cols as usize))
            .clamp(MIN_SCREEN_LINES, MAX_TERM_ROWS as usize) as u16;
    }
    (cols, rows)
}

fn compute_scrollback_lines(limit: ScrollbackLimit, cols: u16) -> usize {
    match limit {
        ScrollbackLimit::Lines(lines) => lines.min(MAX_SCROLLBACK_LINES),
        ScrollbackLimit::Bytes(0) => 0,
        ScrollbackLimit::Bytes(bytes) => {
            let bytes_per_row = (cols as usize)
                .saturating_mul(BYTES_PER_CELL)
                .saturating_add(ROW_OVERHEAD_BYTES);
            (bytes / bytes_per_row).clamp(1, MAX_SCROLLBACK_LINES)
        }
    }
}

fn make_term_config(scrolling_history: usize) -> Config {
    Config {
        scrolling_history,
        kitty_keyboard: true,
        ..Config::default()
    }
}

/// Heuristic check: could `bytes` (possibly combined with `pending_parser` tail) trigger `?2026`?
fn might_touch_sync_update(bytes: &[u8], pending_parser: &PendingParserBuffer) -> bool {
    if !pending_parser.is_empty() {
        let tail = pending_parser.as_bytes();
        // Could be a partial `\x1b[?2026` CSI sequence waiting for remaining digits + `h`/`l`.
        if tail.starts_with(b"\x1b") || tail.starts_with(b"\x9b") {
            return true;
        }
    }
    bytes.windows(4).any(|w| w == b"2026")
}

/// Headless shadow terminal tracking full primary+alternate screen contents, bounded scrollback,
/// and all terminal modes for lossless ANSI snapshot serialization on client reconnect.
pub struct ShadowTerminal {
    term: Term<EventCollector>,
    processor: Processor<StdSyncHandler>,
    sidecar: SidecarState,
    collector: EventCollector,
    pending_parser: PendingParserBuffer,
    sync_buffer: Vec<u8>,
    scrollback: ScrollbackLimit,
    max_history_lines: usize,
    cols: u16,
    rows: u16,
}

impl ShadowTerminal {
    /// Create a new headless shadow terminal.
    ///
    /// Clamps `cols` into `2..=MAX_TERM_COLS`, `rows` into `1..=MAX_TERM_ROWS`, and ensures
    /// `cols * rows <= MAX_TERM_CELLS` so both degenerate `0x0`/`1x1` and hostile huge sizes
    /// are always safely bounded.
    pub fn new(cols: u16, rows: u16, scrollback: ScrollbackLimit) -> Self {
        let (cols, rows) = clamp_new_dimensions(cols, rows);
        let max_history_lines = compute_scrollback_lines(scrollback, cols);

        let collector = EventCollector::new();
        let dims = TermDimensions {
            cols: cols as usize,
            rows: rows as usize,
        };
        let term = Term::new(make_term_config(max_history_lines), &dims, collector.clone());

        Self {
            term,
            processor: Processor::new(),
            sidecar: SidecarState::default(),
            collector,
            pending_parser: PendingParserBuffer::default(),
            sync_buffer: Vec::new(),
            scrollback,
            max_history_lines,
            cols,
            rows,
        }
    }

    /// Flush the currently active `?2026` Synchronized Output buffer into `Term` and update
    /// `pending_parser` with the flushed bytes.
    fn force_stop_sync(&mut self) {
        {
            let mut handler =
                ShadowHandler::new(&mut self.term, &mut self.sidecar, &self.collector);
            self.processor.stop_sync(&mut handler);
        }
        let flushed = std::mem::take(&mut self.sync_buffer);
        self.pending_parser.feed_slice(&flushed);
        self.sidecar.sync_output = self.processor.sync_timeout().sync_timeout().is_some();
    }

    /// Flush any expired `?2026` Synchronized Output buffer so stale unclosed BSU frames never
    /// wedge snapshot serialization or subsequent output processing.
    fn flush_expired_sync(&mut self) {
        if let Some(deadline) = self.processor.sync_timeout().sync_timeout() {
            if Instant::now() >= deadline {
                self.force_stop_sync();
                return;
            }
        }
        self.sidecar.sync_output = self.processor.sync_timeout().sync_timeout().is_some();
    }

    /// Feed raw PTY output bytes into the shadow terminal.
    ///
    /// Returns any terminal query replies (`Event::PtyWrite`, e.g. `CSI 5n`, `CSI 6n`, `CSI c`,
    /// `DECRQM`, Kitty keyboard query) generated while processing `bytes`. Callers should write
    /// these back to the PTY **only** when no live client is attached.
    pub fn process_output(&mut self, bytes: &[u8]) -> Vec<Vec<u8>> {
        self.flush_expired_sync();

        let in_sync = self.processor.sync_timeout().sync_timeout().is_some();
        if !in_sync && !might_touch_sync_update(bytes, &self.pending_parser) {
            // Fast path: bulk advance without per-byte sync state inspection.
            {
                let mut handler =
                    ShadowHandler::new(&mut self.term, &mut self.sidecar, &self.collector);
                self.processor.advance(&mut handler, bytes);
            }
            self.pending_parser.feed_slice(bytes);
        } else {
            // Sync-aware byte-accurate path: keeps `sync_buffer` and `pending_parser` 100%
            // synchronized with `vte::ansi::Processor`'s exact BSU/ESU transitions.
            for &b in bytes {
                let was_sync = self.processor.sync_timeout().sync_timeout().is_some();
                {
                    let mut handler =
                        ShadowHandler::new(&mut self.term, &mut self.sidecar, &self.collector);
                    self.processor.advance(&mut handler, std::slice::from_ref(&b));
                }
                let now_sync = self.processor.sync_timeout().sync_timeout().is_some();

                match (was_sync, now_sync) {
                    (false, false) => {
                        self.pending_parser.push_byte(b);
                    }
                    (false, true) => {
                        // Byte `b` completed `\x1b[?2026h` -> CSI finished, parser is in Ground.
                        self.pending_parser.push_byte(b);
                        self.sync_buffer.clear();
                    }
                    (true, true) => {
                        // Byte buffered inside active `?2026h` frame.
                        self.sync_buffer.push(b);
                        if self.sync_buffer.len() >= MAX_SYNC_BUFFER_BYTES {
                            // Bound unclosed sync frame memory to 1 MiB by flushing cleanly.
                            self.force_stop_sync();
                        }
                    }
                    (true, false) => {
                        // Sync frame just terminated (`\x1b[?2026l` or vte buffer cap):
                        // replay flushed sync bytes + `b` through pending_parser.
                        let mut flushed = std::mem::take(&mut self.sync_buffer);
                        flushed.push(b);
                        self.pending_parser.feed_slice(&flushed);
                    }
                }
            }
        }

        // Re-check in case processing crossed an already-expired sync deadline.
        self.flush_expired_sync();

        if !self.term.mode().contains(TermMode::ALT_SCREEN) {
            self.sidecar.saved_primary_history_lines = self.term.grid().history_size();
        }

        self.collector.drain()
    }

    /// Resize the shadow terminal to `(cols, rows)`.
    ///
    /// - Returns `false` as a safe no-op without mutating state or allocating memory if
    ///   `cols == 0 || rows == 0 || cols > MAX_TERM_COLS || rows > MAX_TERM_ROWS || cols * rows > MAX_TERM_CELLS`,
    ///   or if the clamped dimensions equal the current dimensions.
    /// - Clamps `cols == 1 -> 2`.
    /// - Recalculates and updates Primary scrollback capacity when configured with
    ///   [`ScrollbackLimit::Bytes`], even if currently on Alternate Screen.
    pub fn resize(&mut self, cols: u16, rows: u16) -> bool {
        if cols == 0
            || rows == 0
            || cols > MAX_TERM_COLS
            || rows > MAX_TERM_ROWS
            || (cols as usize).saturating_mul(rows as usize) > MAX_TERM_CELLS
        {
            return false;
        }

        let cols = cols.max(MIN_COLUMNS as u16);

        if cols == self.cols && rows == self.rows {
            return false;
        }

        self.term.resize(TermDimensions {
            cols: cols as usize,
            rows: rows as usize,
        });
        // `Term::resize` resets its internal scroll region to full screen.
        self.sidecar.scroll_region = None;

        if let Some(ref mut preserved) = self.sidecar.preserved_alt_grid {
            preserved.resize(false, rows as usize, cols as usize);
        }

        self.cols = cols;
        self.rows = rows;

        let new_max = compute_scrollback_lines(self.scrollback, cols);
        if new_max != self.max_history_lines {
            self.max_history_lines = new_max;
            // `Term::set_options` updates `inactive_grid` when in Alt Screen and `grid` when on
            // Primary, ensuring Primary scrollback capacity is always updated accurately.
            self.term.set_options(make_term_config(new_max));
            let _ = self.collector.drain();
        }

        if self.term.mode().contains(TermMode::ALT_SCREEN) {
            self.sidecar.saved_primary_history_lines = self
                .sidecar
                .saved_primary_history_lines
                .min(self.max_history_lines);
        } else {
            self.sidecar.saved_primary_history_lines = self.term.grid().history_size();
        }

        true
    }

    /// Serialize complete terminal state (Primary scrollback + Primary screen + optional Alternate
    /// screen + saved DECSC slot + all tracked terminal modes, charsets, cursor, pending wrap,
    /// active brush, and live continuation tail) into a lossless ANSI stream.
    ///
    /// Flushes any expired `?2026` synchronized update before snapshotting and leaves internal
    /// terminal state completely unchanged.
    pub fn serialize_snapshot(&mut self) -> Vec<u8> {
        self.flush_expired_sync();
        snapshot::serialize_snapshot(
            &mut self.term,
            &mut self.sidecar,
            &self.sync_buffer,
            self.pending_parser.as_bytes(),
        )
    }

    /// Returns `true` if the Kitty Keyboard Protocol currently has non-zero flags active on the
    /// active screen.
    pub fn kitty_keyboard_active(&self) -> bool {
        let in_alt = self.term.mode().contains(TermMode::ALT_SCREEN);
        !self.sidecar.active_kitty(in_alt).current.is_empty()
    }

    /// Capture the current mode state required to emit a minimal outer-terminal detach cleanup
    /// sequence via [`ShadowTerminal::render_detach_cleanup`].
    pub fn cleanup_state(&self) -> DetachCleanupState {
        let mode = *self.term.mode();
        let in_alt = mode.contains(TermMode::ALT_SCREEN);
        let mouse_active = mode.intersects(
            TermMode::MOUSE_MODE | TermMode::UTF8_MOUSE | TermMode::SGR_MOUSE,
        ) || self.sidecar.mouse_x10
            || self.sidecar.ext_mouse_encoding.is_some();

        DetachCleanupState {
            alt_screen: in_alt,
            has_scroll_region: self.sidecar.scroll_region.is_some(),
            kitty_keyboard_depth: self.sidecar.active_kitty(in_alt).detach_pop_depth(),
            primary_kitty_keyboard_depth: self.sidecar.kitty_primary.detach_pop_depth(),
            mouse_active,
            bracketed_paste: mode.contains(TermMode::BRACKETED_PASTE),
            focus_events: mode.contains(TermMode::FOCUS_IN_OUT),
            app_cursor: mode.contains(TermMode::APP_CURSOR),
            app_keypad: mode.contains(TermMode::APP_KEYPAD),
            modify_other_keys: self.sidecar.modify_other_keys != ModifyOtherKeys::Reset,
            sync_output: self.sidecar.sync_output,
        }
    }

    /// Render the outer-terminal cleanup ANSI sequence for client detach, takeover, or crash.
    pub fn render_detach_cleanup(state: Option<DetachCleanupState>) -> Vec<u8> {
        cleanup::render_detach_cleanup(state)
    }

    /// Return current dimensions, scrollback usage, alternate-screen status, and window title.
    pub fn stats(&self) -> ShadowStats {
        let in_alt = self.term.mode().contains(TermMode::ALT_SCREEN);
        let history_lines = if in_alt {
            self.sidecar.saved_primary_history_lines
        } else {
            self.term.grid().history_size()
        };

        ShadowStats {
            cols: self.cols,
            rows: self.rows,
            history_lines,
            max_history_lines: self.max_history_lines,
            alt_screen: in_alt,
            title: self.sidecar.title.clone(),
        }
    }
}
