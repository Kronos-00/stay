//! Headless shadow terminal engine, mode sidecar, and lossless ANSI snapshot serializer for `stay`.
//!
//! Built directly on top of `alacritty_terminal 0.26.0` (`default-features = false`) with a thin
//! `vte::ansi::Handler` sidecar (`ShadowHandler`) for private/extended terminal modes and a
//! bounded byte-level `PendingParserBuffer` for mid-sequence cutover continuity and 64 KiB
//! overlong control-string memory protection.

mod cleanup;
mod handler;
mod parser;
mod snapshot;

#[cfg(test)]
mod tests;

use std::sync::atomic::{AtomicBool, Ordering};
use std::time::{Duration, Instant};

use alacritty_terminal::grid::Dimensions;
use alacritty_terminal::term::{Config, Term, TermMode, MIN_COLUMNS, MIN_SCREEN_LINES};
use alacritty_terminal::vte::ansi::{Handler, ModifyOtherKeys, Processor, Timeout};

pub use crate::cleanup::DetachCleanupState;
use crate::handler::{EventCollector, ShadowHandler, SidecarState};
use crate::parser::{GuardStep, PendingParserBuffer};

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

/// Maximum time before an unclosed `?2026h` synchronized update is aborted (matches `vte 0.15.0`).
const SYNC_UPDATE_TIMEOUT: Duration = Duration::from_millis(150);

const BSU_CSI: &[u8; 8] = b"\x1b[?2026h";
const ESU_CSI: &[u8; 8] = b"\x1b[?2026l";

/// Estimated bytes per scrollback row (`Cell` = 24 B + row metadata overhead).
const BYTES_PER_CELL: usize = 24;
const ROW_OVERHEAD_BYTES: usize = 32;

/// No-op `vte::ansi::Handler` used solely when feeding synthetic `CAN` (`0x18`) to abort an
/// overlong unclosed OSC / DCS / APC / PM / SOS sequence without mutating `Term` or `SidecarState`.
struct AbortHandler;
impl Handler for AbortHandler {}

/// Custom `vte::ansi::Timeout` that lets `ShadowTerminal` own `?2026` sync buffering so every
/// committed and flushed byte passes through our bounded 64 KiB overlong-string guard.
#[derive(Default)]
struct ManualSyncTimeout {
    bsu_triggered: AtomicBool,
}

impl ManualSyncTimeout {
    #[inline]
    fn take_bsu_triggered(&self) -> bool {
        self.bsu_triggered.swap(false, Ordering::Relaxed)
    }
}

impl Timeout for ManualSyncTimeout {
    #[inline]
    fn set_timeout(&mut self, _duration: Duration) {
        self.bsu_triggered.store(true, Ordering::Relaxed);
    }

    #[inline]
    fn clear_timeout(&mut self) {
        self.bsu_triggered.store(false, Ordering::Relaxed);
    }

    #[inline]
    fn pending_timeout(&self) -> bool {
        false
    }
}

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

/// Find the first occurrence of an 8-byte CSI marker (`BSU_CSI` / `ESU_CSI`) inside `haystack`.
#[inline]
fn find_marker(haystack: &[u8], marker: &[u8; 8]) -> Option<usize> {
    haystack.windows(8).position(|w| w == marker)
}

/// Check if an 8-byte `marker` crosses the boundary between the tail of `prefix` (last <= 7 bytes)
/// and the head of `suffix` (first <= 7 bytes) using a tiny 14-byte stack window.
///
/// Returns `Some(need)` where `need` (`1..=7`) is the exact number of leading bytes from `suffix`
/// required to complete the earliest boundary-crossing match.
fn find_boundary_marker(prefix: &[u8], suffix: &[u8], marker: &[u8; 8]) -> Option<usize> {
    if prefix.is_empty() || suffix.is_empty() {
        return None;
    }
    let tail_len = prefix.len().min(7);
    let head_len = suffix.len().min(7);
    let mut window = [0u8; 14];
    window[..tail_len].copy_from_slice(&prefix[prefix.len() - tail_len..]);
    window[tail_len..tail_len + head_len].copy_from_slice(&suffix[..head_len]);
    let total = tail_len + head_len;
    if total < 8 {
        return None;
    }
    for start in 0..tail_len {
        let end = start + 8;
        if end <= total && end > tail_len && &window[start..end] == marker {
            return Some(end - tail_len);
        }
    }
    None
}

/// Headless shadow terminal tracking full primary+alternate screen contents, bounded scrollback,
/// and all terminal modes for lossless ANSI snapshot serialization on client reconnect.
pub struct ShadowTerminal {
    term: Term<EventCollector>,
    processor: Processor<ManualSyncTimeout>,
    sidecar: SidecarState,
    collector: EventCollector,
    pending_parser: PendingParserBuffer,
    sync_deadline: Option<Instant>,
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
            sync_deadline: None,
            sync_buffer: Vec::new(),
            scrollback,
            max_history_lines,
            cols,
            rows,
        }
    }

    /// Flush the currently active `?2026` Synchronized Output buffer through the bounded committed
    /// byte feeder so overlong OSC/DCS/APC/PM/SOS strings inside sync frames are also guarded.
    fn force_stop_sync(&mut self) {
        self.sync_deadline = None;
        self.sidecar.sync_output = false;
        let flushed = std::mem::take(&mut self.sync_buffer);
        if !flushed.is_empty() {
            self.feed_committed_bytes(&flushed, false);
        }
        self.sidecar.sync_output = self.sync_deadline.is_some();
    }

    /// Flush any expired `?2026` Synchronized Output buffer so stale unclosed BSU frames never
    /// wedge snapshot serialization or subsequent output processing.
    fn flush_expired_sync(&mut self) {
        if let Some(deadline) = self.sync_deadline {
            if Instant::now() >= deadline {
                self.force_stop_sync();
                return;
            }
        }
        self.sidecar.sync_output = self.sync_deadline.is_some();
    }

    /// Feed committed bytes through our 64 KiB overlong-string guard and `vte::ansi::Processor`.
    ///
    /// When `allow_bsu` is `true` and `\x1b[?2026h` completes, stops immediately, enters sync
    /// buffering mode, and returns the index of the first unconsumed byte in `bytes`.
    fn feed_committed_bytes(&mut self, bytes: &[u8], allow_bsu: bool) -> usize {
        let mut i = 0;
        while i < bytes.len() {
            // 1. Fast-skip body of an already-aborted overlong OSC/DCS/APC/PM/SOS string.
            if self.pending_parser.is_discarding() {
                let skip = self.pending_parser.fast_discard_len(&bytes[i..]);
                if skip > 0 {
                    i += skip;
                    if i >= bytes.len() {
                        break;
                    }
                }
            } else if self.pending_parser.is_ground() {
                // 2. Fast path for pure 7-bit non-ESC ASCII runs in Ground: cannot enter ESC/CSI/
                //    OSC/DCS/UTF-8 or trigger `?2026h`, so pass straight to vte in bulk.
                let plain_len = bytes[i..]
                    .iter()
                    .position(|&b| b == 0x1b || b >= 0x80)
                    .unwrap_or(bytes.len() - i);
                if plain_len > 0 {
                    let mut handler =
                        ShadowHandler::new(&mut self.term, &mut self.sidecar, &self.collector);
                    self.processor
                        .advance(&mut handler, &bytes[i..i + plain_len]);
                    i += plain_len;
                    if i >= bytes.len() {
                        break;
                    }
                }
            }

            // 3. Single-byte guarded step for ESC/CSI/OSC/DCS/UTF-8 and discard terminators.
            let b = bytes[i];
            i += 1;

            match self.pending_parser.step_byte(b) {
                GuardStep::Forward => {
                    {
                        let mut handler =
                            ShadowHandler::new(&mut self.term, &mut self.sidecar, &self.collector);
                        self.processor
                            .advance(&mut handler, std::slice::from_ref(&b));
                    }
                    if self.processor.sync_timeout().take_bsu_triggered() && allow_bsu {
                        self.sync_deadline = Some(Instant::now() + SYNC_UPDATE_TIMEOUT);
                        self.sidecar.sync_output = true;
                        self.sync_buffer.clear();
                        return i;
                    }
                }
                GuardStep::AbortAndDiscard => {
                    // Feed CAN (0x18) with AbortHandler to immediately reset vte's `osc_raw` and
                    // parser state back to Ground without mutating Term/SidecarState.
                    self.processor.advance(&mut AbortHandler, &[0x18]);
                }
                GuardStep::Discard => {}
                GuardStep::ResumeWithEscAndByte => {
                    let mut handler =
                        ShadowHandler::new(&mut self.term, &mut self.sidecar, &self.collector);
                    self.processor.advance(&mut handler, &[0x1b, b]);
                    let _ = self.processor.sync_timeout().take_bsu_triggered();
                }
            }
        }

        if !allow_bsu {
            let _ = self.processor.sync_timeout().take_bsu_triggered();
            self.sidecar.sync_output = self.sync_deadline.is_some();
        }
        i
    }

    /// Process an incoming slice iteratively (zero recursion, zero suffix cloning), transitioning
    /// cleanly into and out of `?2026h` synchronized update frames.
    ///
    /// When `ESU_CSI` (`\x1b[?2026l`) closes a sync frame, `ESU_CSI` itself is forwarded at the
    /// end of the flushed frame so `vte::ansi::Processor` and `PendingParserBuffer` execute its
    /// `\x1b` cancellation/termination of any truncated CSI/OSC/UTF-8/DCS sequence inside the frame.
    fn process_stream(&mut self, mut remaining: &[u8]) {
        while !remaining.is_empty() {
            if self.sync_deadline.is_some() {
                // 1. Check whether `ESU_CSI` spans the boundary between `sync_buffer` and `remaining`.
                if let Some(need) = find_boundary_marker(&self.sync_buffer, remaining, ESU_CSI) {
                    self.sync_buffer.extend_from_slice(&remaining[..need]);
                    remaining = &remaining[need..];
                    let frame = std::mem::take(&mut self.sync_buffer);
                    self.sync_deadline = None;
                    self.sidecar.sync_output = false;
                    self.feed_committed_bytes(&frame, false);
                    continue;
                }

                // 2. Check within the remaining capacity budget for `ESU_CSI` directly on `remaining`.
                let avail = MAX_SYNC_BUFFER_BYTES.saturating_sub(self.sync_buffer.len());
                if avail == 0 {
                    self.force_stop_sync();
                    continue;
                }

                let scan_len = remaining.len().min(avail);
                let chunk = &remaining[..scan_len];

                if let Some(rel_esu) = find_marker(chunk, ESU_CSI) {
                    let end = rel_esu + ESU_CSI.len();
                    self.sync_deadline = None;
                    self.sidecar.sync_output = false;
                    if self.sync_buffer.is_empty() {
                        // Fast zero-allocation slice path when the entire sync frame is in `remaining`.
                        self.feed_committed_bytes(&remaining[..end], false);
                    } else {
                        self.sync_buffer.extend_from_slice(&remaining[..end]);
                        let frame = std::mem::take(&mut self.sync_buffer);
                        self.feed_committed_bytes(&frame, false);
                    }
                    remaining = &remaining[end..];
                    continue;
                }

                // 3. No `ESU_CSI` yet: refresh deadline if `BSU_CSI` appeared (including cross-boundary).
                if find_boundary_marker(&self.sync_buffer, chunk, BSU_CSI).is_some()
                    || find_marker(chunk, BSU_CSI).is_some()
                {
                    self.sync_deadline = Some(Instant::now() + SYNC_UPDATE_TIMEOUT);
                }

                self.sync_buffer.extend_from_slice(chunk);
                remaining = &remaining[scan_len..];

                if self.sync_buffer.len() >= MAX_SYNC_BUFFER_BYTES {
                    self.force_stop_sync();
                }
            } else {
                let consumed = self.feed_committed_bytes(remaining, true);
                remaining = &remaining[consumed..];
            }
        }
    }

    /// Feed raw PTY output bytes into the shadow terminal.
    ///
    /// Returns any terminal query replies (`Event::PtyWrite`, e.g. `CSI 5n`, `CSI 6n`, `CSI c`,
    /// `DECRQM`, Kitty keyboard query) generated while processing `bytes`. Callers should write
    /// these back to the PTY **only** when no live client is attached.
    pub fn process_output(&mut self, bytes: &[u8]) -> Vec<Vec<u8>> {
        self.flush_expired_sync();
        self.process_stream(bytes);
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
    /// screen + `?47`-preserved inactive Alternate screen + saved DECSC slot + title stack + all
    /// tracked terminal modes, charsets, cursor, pending wrap, active brush, and live continuation
    /// tail) into a lossless ANSI stream.
    ///
    /// Flushes any expired `?2026` synchronized update before snapshotting and leaves internal
    /// terminal state completely unchanged.
    pub fn serialize_snapshot(&mut self) -> Vec<u8> {
        self.flush_expired_sync();
        snapshot::serialize_snapshot(
            &mut self.term,
            &mut self.sidecar,
            &self.sync_buffer,
            self.pending_parser.snapshot_tail(),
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
