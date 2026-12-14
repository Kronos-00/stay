use std::sync::{Arc, Mutex};

use alacritty_terminal::event::{Event, EventListener};
use alacritty_terminal::grid::{Dimensions, Grid};
use alacritty_terminal::term::cell::{Cell, Flags};
use alacritty_terminal::term::{Term, TermMode};
use alacritty_terminal::vte::ansi::{
    Attr, CharsetIndex, ClearMode, Color, CursorShape, CursorStyle, Handler, Hyperlink,
    KeyboardModes, KeyboardModesApplyBehavior, LineClearMode, Mode, ModifyOtherKeys,
    NamedPrivateMode, PrivateMode, Rgb, ScpCharPath, ScpUpdateMode, StandardCharset,
    TabulationClearMode,
};
use unicode_width::UnicodeWidthChar;

/// Maximum depth for our per-screen Kitty keyboard mode stack.
///
/// Capped well below `alacritty_terminal`'s 4096 limit so we never trigger its
/// upstream overflow bug (`title_stack.remove(0)` on `keyboard_mode_stack` overflow).
pub(crate) const KITTY_STACK_MAX_DEPTH: usize = 64;

/// Maximum depth for the sidecar window title stack.
const TITLE_STACK_MAX_DEPTH: usize = 64;

/// Maximum zero-width/combining codepoints attached to any single terminal cell.
/// Prevents unbounded per-cell memory & snapshot inflation from adversarial combining floods.
pub(crate) const MAX_ZEROWIDTH_PER_CELL: usize = 16;

/// Maximum combined UTF-8 byte length of a single OSC 8 hyperlink (`id` + `uri`).
pub(crate) const MAX_HYPERLINK_BYTES: usize = 2048;

/// Maximum UTF-8 byte length of an OSC 8 hyperlink `id` parameter.
const MAX_HYPERLINK_ID_BYTES: usize = 256;

/// Maximum UTF-8 byte length of an OSC 0/2 window title.
pub(crate) const MAX_TITLE_BYTES: usize = 4096;

/// Truncate a string at a valid UTF-8 character boundary so its length is `<= max_bytes`.
fn truncate_utf8(mut s: String, max_bytes: usize) -> String {
    if s.len() <= max_bytes {
        return s;
    }
    let mut end = max_bytes;
    while end > 0 && !s.is_char_boundary(end) {
        end -= 1;
    }
    s.truncate(end);
    s
}

/// Thread-safe collector capturing `Event::PtyWrite` responses emitted by `Term`.
#[derive(Clone, Default)]
pub(crate) struct EventCollector {
    pty_writes: Arc<Mutex<Vec<Vec<u8>>>>,
}

impl EventCollector {
    pub(crate) fn new() -> Self {
        Self::default()
    }

    pub(crate) fn push_bytes(&self, bytes: Vec<u8>) {
        if let Ok(mut guard) = self.pty_writes.lock() {
            guard.push(bytes);
        }
    }

    pub(crate) fn drain(&self) -> Vec<Vec<u8>> {
        match self.pty_writes.lock() {
            Ok(mut guard) => std::mem::take(&mut *guard),
            Err(poisoned) => std::mem::take(&mut *poisoned.into_inner()),
        }
    }
}

impl EventListener for EventCollector {
    fn send_event(&self, event: Event) {
        if let Event::PtyWrite(text) = event {
            self.push_bytes(text.into_bytes());
        }
    }
}

/// Extended mouse coordinate encodings not natively mapped by `alacritty_terminal`.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum ExtMouseEncoding {
    /// `?1015` URXVT decimal mouse encoding.
    Urxvt,
    /// `?1016` SGR-Pixels mouse encoding.
    SgrPixels,
}

/// Bounded per-screen Kitty Keyboard Protocol state.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub(crate) struct KittyKeyboardState {
    /// Pushed stack entries (bottom -> top), bounded to [`KITTY_STACK_MAX_DEPTH`].
    pub(crate) stack: Vec<KeyboardModes>,
    /// Currently effective flags (may differ from `stack.last()` if modified via `CSI = flags ; mode u`).
    pub(crate) current: KeyboardModes,
}

impl KittyKeyboardState {
    /// Push a new mode onto the stack. Returns `true` if the oldest entry was evicted due to cap.
    pub(crate) fn push(&mut self, mode: KeyboardModes) -> bool {
        let evicted = if self.stack.len() >= KITTY_STACK_MAX_DEPTH {
            self.stack.remove(0);
            true
        } else {
            false
        };
        self.stack.push(mode);
        self.current = mode;
        evicted
    }

    pub(crate) fn pop(&mut self, to_pop: u16) {
        let new_len = self.stack.len().saturating_sub(to_pop as usize);
        self.stack.truncate(new_len);
        self.current = self.stack.last().copied().unwrap_or(KeyboardModes::NO_MODE);
    }

    pub(crate) fn set(&mut self, mode: KeyboardModes, behavior: KeyboardModesApplyBehavior) {
        self.current = match behavior {
            KeyboardModesApplyBehavior::Replace => mode,
            KeyboardModesApplyBehavior::Union => self.current.union(mode),
            KeyboardModesApplyBehavior::Difference => self.current.difference(mode),
        };
    }

    /// Number of pop operations required to undo this screen's Kitty keyboard state on detach.
    pub(crate) fn detach_pop_depth(&self) -> usize {
        if !self.stack.is_empty() {
            self.stack.len()
        } else if !self.current.is_empty() {
            // `CSI = flags ; mode u` without a push: a single `CSI < 1 u` resets flags to 0.
            1
        } else {
            0
        }
    }
}

/// Sidecar terminal state tracking modes/fields either private or unmapped in `alacritty_terminal`.
#[derive(Debug, Clone)]
pub(crate) struct SidecarState {
    /// `?9` X10 mouse click reporting (mutually exclusive with `?1000`/`?1002`/`?1003`).
    pub(crate) mouse_x10: bool,
    /// `?1015` / `?1016` mouse encoding (mutually exclusive with `?1005`/`?1006`).
    pub(crate) ext_mouse_encoding: Option<ExtMouseEncoding>,
    /// 1-based inclusive `(top, bottom)` `DECSTBM` scroll margins when non-full-screen.
    pub(crate) scroll_region: Option<(usize, usize)>,
    /// `?2026` Synchronized Output active flag.
    pub(crate) sync_output: bool,
    /// Primary screen Kitty Keyboard Protocol state.
    pub(crate) kitty_primary: KittyKeyboardState,
    /// Alternate screen Kitty Keyboard Protocol state.
    pub(crate) kitty_alt: KittyKeyboardState,
    /// XTerm `modifyOtherKeys` (`CSI > 4 ; m`) state.
    pub(crate) modify_other_keys: ModifyOtherKeys,
    /// Active graphic charset slot (`SI` -> `G0`, `SO` -> `G1`).
    pub(crate) active_charset: CharsetIndex,
    /// Current window title (`OSC 0` / `OSC 2`).
    pub(crate) title: Option<String>,
    /// Saved window title stack (`CSI 22 t` / `CSI 23 t`).
    pub(crate) title_stack: Vec<Option<String>>,
    /// Whether cursor style/blinking was explicitly set by `DECSCUSR` or `?12`.
    pub(crate) cursor_style_explicit: bool,
    /// Saved alternate screen grid when exiting via `?47l` (which preserves alt contents).
    pub(crate) preserved_alt_grid: Option<Grid<Cell>>,
    /// Cached Primary scrollback line count captured before entering Alt Screen (for `&self` stats).
    pub(crate) saved_primary_history_lines: usize,
}

impl Default for SidecarState {
    fn default() -> Self {
        Self {
            mouse_x10: false,
            ext_mouse_encoding: None,
            scroll_region: None,
            sync_output: false,
            kitty_primary: KittyKeyboardState::default(),
            kitty_alt: KittyKeyboardState::default(),
            modify_other_keys: ModifyOtherKeys::Reset,
            active_charset: CharsetIndex::G0,
            title: None,
            title_stack: Vec::new(),
            cursor_style_explicit: false,
            preserved_alt_grid: None,
            saved_primary_history_lines: 0,
        }
    }
}

impl SidecarState {
    pub(crate) fn reset(&mut self) {
        *self = Self::default();
    }

    pub(crate) fn active_kitty(&self, in_alt: bool) -> &KittyKeyboardState {
        if in_alt {
            &self.kitty_alt
        } else {
            &self.kitty_primary
        }
    }

    pub(crate) fn active_kitty_mut(&mut self, in_alt: bool) -> &mut KittyKeyboardState {
        if in_alt {
            &mut self.kitty_alt
        } else {
            &mut self.kitty_primary
        }
    }
}

/// Thin `vte::ansi::Handler` sidecar wrapping `alacritty_terminal::Term`.
///
/// Intercepts private/unmapped modes and sidecar metadata without introducing a second
/// byte-stream parser, forwarding every single `Handler` callback to the underlying `Term`.
pub(crate) struct ShadowHandler<'a> {
    term: &'a mut Term<EventCollector>,
    sidecar: &'a mut SidecarState,
    collector: &'a EventCollector,
}

impl<'a> ShadowHandler<'a> {
    pub(crate) fn new(
        term: &'a mut Term<EventCollector>,
        sidecar: &'a mut SidecarState,
        collector: &'a EventCollector,
    ) -> Self {
        Self {
            term,
            sidecar,
            collector,
        }
    }

    fn sync_term_kitty_after_swap(&mut self) {
        let in_alt = self.term.mode().contains(TermMode::ALT_SCREEN);
        let desired = self.sidecar.active_kitty(in_alt).current;
        Handler::set_keyboard_mode(self.term, desired, KeyboardModesApplyBehavior::Replace);
    }

    fn enter_alt_screen(&mut self, restore_preserved: bool) {
        if self.term.mode().contains(TermMode::ALT_SCREEN) {
            // Idempotent: never toggle back to Primary when already in Alt Screen.
            return;
        }
        self.sidecar.saved_primary_history_lines = self.term.grid().history_size();
        self.term.swap_alt();
        if restore_preserved {
            if let Some(saved) = self.sidecar.preserved_alt_grid.take() {
                if saved.columns() == self.term.columns()
                    && saved.screen_lines() == self.term.screen_lines()
                {
                    *self.term.grid_mut() = saved;
                }
            }
        } else {
            self.sidecar.preserved_alt_grid = None;
        }
        self.sync_term_kitty_after_swap();
    }

    fn leave_alt_screen(&mut self, preserve_alt: bool, clear_alt_before_leave: bool) {
        if !self.term.mode().contains(TermMode::ALT_SCREEN) {
            // Idempotent: never toggle into Alt Screen when already on Primary.
            return;
        }
        if preserve_alt {
            self.sidecar.preserved_alt_grid = Some(self.term.grid().clone());
        } else {
            self.sidecar.preserved_alt_grid = None;
            if clear_alt_before_leave {
                self.term.grid_mut().reset_region(..);
            }
        }
        self.term.swap_alt();
        self.sync_term_kitty_after_swap();
    }
}

impl Handler for ShadowHandler<'_> {
    #[inline]
    fn set_title(&mut self, title: Option<String>) {
        let bounded = title.map(|t| truncate_utf8(t, MAX_TITLE_BYTES));
        self.sidecar.title.clone_from(&bounded);
        Handler::set_title(self.term, bounded);
    }

    #[inline]
    fn set_cursor_style(&mut self, style: Option<CursorStyle>) {
        self.sidecar.cursor_style_explicit = style.is_some();
        Handler::set_cursor_style(self.term, style);
    }

    #[inline]
    fn set_cursor_shape(&mut self, shape: CursorShape) {
        self.sidecar.cursor_style_explicit = true;
        Handler::set_cursor_shape(self.term, shape);
    }

    #[inline]
    fn input(&mut self, c: char) {
        if c.width() == Some(0) {
            let grid = self.term.grid();
            let mut column = grid.cursor.point.column;
            if !grid.cursor.input_needs_wrap {
                column.0 = column.saturating_sub(1);
            }
            let line = grid.cursor.point.line;
            if grid[line][column].flags.contains(Flags::WIDE_CHAR_SPACER) {
                column.0 = column.saturating_sub(1);
            }
            if grid[line][column]
                .zerowidth()
                .map_or(0, <[char]>::len)
                >= MAX_ZEROWIDTH_PER_CELL
            {
                return;
            }
        }
        Handler::input(self.term, c);
    }

    #[inline]
    fn goto(&mut self, line: i32, col: usize) {
        Handler::goto(self.term, line, col);
    }

    #[inline]
    fn goto_line(&mut self, line: i32) {
        Handler::goto_line(self.term, line);
    }

    #[inline]
    fn goto_col(&mut self, col: usize) {
        Handler::goto_col(self.term, col);
    }

    #[inline]
    fn insert_blank(&mut self, count: usize) {
        Handler::insert_blank(self.term, count);
    }

    #[inline]
    fn move_up(&mut self, rows: usize) {
        Handler::move_up(self.term, rows);
    }

    #[inline]
    fn move_down(&mut self, rows: usize) {
        Handler::move_down(self.term, rows);
    }

    #[inline]
    fn identify_terminal(&mut self, intermediate: Option<char>) {
        Handler::identify_terminal(self.term, intermediate);
    }

    #[inline]
    fn device_status(&mut self, arg: usize) {
        Handler::device_status(self.term, arg);
    }

    #[inline]
    fn move_forward(&mut self, col: usize) {
        Handler::move_forward(self.term, col);
    }

    #[inline]
    fn move_backward(&mut self, col: usize) {
        Handler::move_backward(self.term, col);
    }

    #[inline]
    fn move_down_and_cr(&mut self, row: usize) {
        Handler::move_down_and_cr(self.term, row);
    }

    #[inline]
    fn move_up_and_cr(&mut self, row: usize) {
        Handler::move_up_and_cr(self.term, row);
    }

    #[inline]
    fn put_tab(&mut self, count: u16) {
        Handler::put_tab(self.term, count);
    }

    #[inline]
    fn backspace(&mut self) {
        Handler::backspace(self.term);
    }

    #[inline]
    fn carriage_return(&mut self) {
        Handler::carriage_return(self.term);
    }

    #[inline]
    fn linefeed(&mut self) {
        Handler::linefeed(self.term);
    }

    #[inline]
    fn bell(&mut self) {
        Handler::bell(self.term);
    }

    #[inline]
    fn substitute(&mut self) {
        Handler::substitute(self.term);
    }

    #[inline]
    fn newline(&mut self) {
        Handler::newline(self.term);
    }

    #[inline]
    fn set_horizontal_tabstop(&mut self) {
        Handler::set_horizontal_tabstop(self.term);
    }

    #[inline]
    fn scroll_up(&mut self, rows: usize) {
        Handler::scroll_up(self.term, rows);
    }

    #[inline]
    fn scroll_down(&mut self, rows: usize) {
        Handler::scroll_down(self.term, rows);
    }

    #[inline]
    fn insert_blank_lines(&mut self, count: usize) {
        Handler::insert_blank_lines(self.term, count);
    }

    #[inline]
    fn delete_lines(&mut self, count: usize) {
        Handler::delete_lines(self.term, count);
    }

    #[inline]
    fn erase_chars(&mut self, count: usize) {
        Handler::erase_chars(self.term, count);
    }

    #[inline]
    fn delete_chars(&mut self, count: usize) {
        Handler::delete_chars(self.term, count);
    }

    #[inline]
    fn move_backward_tabs(&mut self, count: u16) {
        Handler::move_backward_tabs(self.term, count);
    }

    #[inline]
    fn move_forward_tabs(&mut self, count: u16) {
        Handler::move_forward_tabs(self.term, count);
    }

    #[inline]
    fn save_cursor_position(&mut self) {
        Handler::save_cursor_position(self.term);
    }

    #[inline]
    fn restore_cursor_position(&mut self) {
        Handler::restore_cursor_position(self.term);
    }

    #[inline]
    fn clear_line(&mut self, mode: LineClearMode) {
        Handler::clear_line(self.term, mode);
    }

    #[inline]
    fn clear_screen(&mut self, mode: ClearMode) {
        Handler::clear_screen(self.term, mode);
    }

    #[inline]
    fn clear_tabs(&mut self, mode: TabulationClearMode) {
        Handler::clear_tabs(self.term, mode);
    }

    #[inline]
    fn set_tabs(&mut self, interval: u16) {
        Handler::set_tabs(self.term, interval);
    }

    #[inline]
    fn reset_state(&mut self) {
        Handler::reset_state(self.term);
        self.sidecar.reset();
    }

    #[inline]
    fn reverse_index(&mut self) {
        Handler::reverse_index(self.term);
    }

    #[inline]
    fn terminal_attribute(&mut self, attr: Attr) {
        Handler::terminal_attribute(self.term, attr);
    }

    #[inline]
    fn set_mode(&mut self, mode: Mode) {
        Handler::set_mode(self.term, mode);
    }

    #[inline]
    fn unset_mode(&mut self, mode: Mode) {
        Handler::unset_mode(self.term, mode);
    }

    #[inline]
    fn report_mode(&mut self, mode: Mode) {
        Handler::report_mode(self.term, mode);
    }

    fn set_private_mode(&mut self, mode: PrivateMode) {
        match mode {
            PrivateMode::Named(NamedPrivateMode::SwapScreenAndSetRestoreCursor) => {
                self.enter_alt_screen(false);
            }
            PrivateMode::Unknown(47) => {
                self.enter_alt_screen(true);
            }
            PrivateMode::Unknown(1047) => {
                self.enter_alt_screen(false);
            }
            PrivateMode::Unknown(9) => {
                // X10 mouse is mutually exclusive with ?1000/?1002/?1003.
                self.sidecar.mouse_x10 = true;
                Handler::unset_private_mode(
                    self.term,
                    PrivateMode::Named(NamedPrivateMode::ReportMouseClicks),
                );
                Handler::unset_private_mode(
                    self.term,
                    PrivateMode::Named(NamedPrivateMode::ReportCellMouseMotion),
                );
                Handler::unset_private_mode(
                    self.term,
                    PrivateMode::Named(NamedPrivateMode::ReportAllMouseMotion),
                );
            }
            PrivateMode::Named(
                NamedPrivateMode::ReportMouseClicks
                | NamedPrivateMode::ReportCellMouseMotion
                | NamedPrivateMode::ReportAllMouseMotion,
            ) => {
                self.sidecar.mouse_x10 = false;
                Handler::set_private_mode(self.term, mode);
            }
            PrivateMode::Unknown(1015) => {
                // URXVT mouse encoding is mutually exclusive with ?1005/?1006/?1016.
                self.sidecar.ext_mouse_encoding = Some(ExtMouseEncoding::Urxvt);
                Handler::unset_private_mode(
                    self.term,
                    PrivateMode::Named(NamedPrivateMode::Utf8Mouse),
                );
                Handler::unset_private_mode(
                    self.term,
                    PrivateMode::Named(NamedPrivateMode::SgrMouse),
                );
            }
            PrivateMode::Unknown(1016) => {
                // SGR-Pixels mouse encoding is mutually exclusive with ?1005/?1006/?1015.
                self.sidecar.ext_mouse_encoding = Some(ExtMouseEncoding::SgrPixels);
                Handler::unset_private_mode(
                    self.term,
                    PrivateMode::Named(NamedPrivateMode::Utf8Mouse),
                );
                Handler::unset_private_mode(
                    self.term,
                    PrivateMode::Named(NamedPrivateMode::SgrMouse),
                );
            }
            PrivateMode::Named(NamedPrivateMode::Utf8Mouse | NamedPrivateMode::SgrMouse) => {
                self.sidecar.ext_mouse_encoding = None;
                Handler::set_private_mode(self.term, mode);
            }
            PrivateMode::Named(NamedPrivateMode::SyncUpdate) => {
                self.sidecar.sync_output = true;
                Handler::set_private_mode(self.term, mode);
            }
            PrivateMode::Named(NamedPrivateMode::BlinkingCursor) => {
                self.sidecar.cursor_style_explicit = true;
                Handler::set_private_mode(self.term, mode);
            }
            PrivateMode::Named(NamedPrivateMode::ColumnMode) => {
                // DECCOLM resets scrolling region to full screen.
                self.sidecar.scroll_region = None;
                Handler::set_private_mode(self.term, mode);
            }
            _ => {
                Handler::set_private_mode(self.term, mode);
            }
        }
    }

    fn unset_private_mode(&mut self, mode: PrivateMode) {
        match mode {
            PrivateMode::Named(NamedPrivateMode::SwapScreenAndSetRestoreCursor) => {
                self.leave_alt_screen(false, false);
            }
            PrivateMode::Unknown(47) => {
                self.leave_alt_screen(true, false);
            }
            PrivateMode::Unknown(1047) => {
                self.leave_alt_screen(false, true);
            }
            PrivateMode::Unknown(9) => {
                self.sidecar.mouse_x10 = false;
            }
            PrivateMode::Unknown(1015) => {
                if self.sidecar.ext_mouse_encoding == Some(ExtMouseEncoding::Urxvt) {
                    self.sidecar.ext_mouse_encoding = None;
                }
            }
            PrivateMode::Unknown(1016) => {
                if self.sidecar.ext_mouse_encoding == Some(ExtMouseEncoding::SgrPixels) {
                    self.sidecar.ext_mouse_encoding = None;
                }
            }
            PrivateMode::Named(NamedPrivateMode::SyncUpdate) => {
                self.sidecar.sync_output = false;
                Handler::unset_private_mode(self.term, mode);
            }
            PrivateMode::Named(NamedPrivateMode::BlinkingCursor) => {
                self.sidecar.cursor_style_explicit = true;
                Handler::unset_private_mode(self.term, mode);
            }
            PrivateMode::Named(NamedPrivateMode::ColumnMode) => {
                self.sidecar.scroll_region = None;
                Handler::unset_private_mode(self.term, mode);
            }
            _ => {
                Handler::unset_private_mode(self.term, mode);
            }
        }
    }

    fn report_private_mode(&mut self, mode: PrivateMode) {
        let override_state: Option<bool> = match mode {
            PrivateMode::Unknown(9) => Some(self.sidecar.mouse_x10),
            PrivateMode::Unknown(47 | 1047) => Some(self.term.mode().contains(TermMode::ALT_SCREEN)),
            PrivateMode::Unknown(1015) => {
                Some(self.sidecar.ext_mouse_encoding == Some(ExtMouseEncoding::Urxvt))
            }
            PrivateMode::Unknown(1016) => {
                Some(self.sidecar.ext_mouse_encoding == Some(ExtMouseEncoding::SgrPixels))
            }
            PrivateMode::Named(NamedPrivateMode::SyncUpdate) => Some(self.sidecar.sync_output),
            _ => None,
        };

        if let Some(is_set) = override_state {
            let state = if is_set { 1u8 } else { 2u8 };
            let reply = format!("\x1b[?{};{state}$y", mode.raw());
            self.collector.push_bytes(reply.into_bytes());
        } else {
            Handler::report_private_mode(self.term, mode);
        }
    }

    fn set_scrolling_region(&mut self, top: usize, bottom: Option<usize>) {
        let screen_lines = self.term.screen_lines();
        let raw_bottom = bottom.unwrap_or(screen_lines);
        if top < raw_bottom {
            let clamped_top = top.min(screen_lines);
            let clamped_bottom = raw_bottom.min(screen_lines);
            if clamped_top == 1 && clamped_bottom == screen_lines {
                self.sidecar.scroll_region = None;
            } else if clamped_top < clamped_bottom {
                self.sidecar.scroll_region = Some((clamped_top, clamped_bottom));
            } else {
                self.sidecar.scroll_region = None;
            }
        }
        Handler::set_scrolling_region(self.term, top, bottom);
    }

    #[inline]
    fn set_keypad_application_mode(&mut self) {
        Handler::set_keypad_application_mode(self.term);
    }

    #[inline]
    fn unset_keypad_application_mode(&mut self) {
        Handler::unset_keypad_application_mode(self.term);
    }

    #[inline]
    fn set_active_charset(&mut self, index: CharsetIndex) {
        self.sidecar.active_charset = index;
        Handler::set_active_charset(self.term, index);
    }

    #[inline]
    fn configure_charset(&mut self, index: CharsetIndex, charset: StandardCharset) {
        Handler::configure_charset(self.term, index, charset);
    }

    #[inline]
    fn set_color(&mut self, index: usize, color: Rgb) {
        Handler::set_color(self.term, index, color);
    }

    #[inline]
    fn dynamic_color_sequence(&mut self, prefix: String, index: usize, terminator: &str) {
        Handler::dynamic_color_sequence(self.term, prefix, index, terminator);
    }

    #[inline]
    fn reset_color(&mut self, index: usize) {
        Handler::reset_color(self.term, index);
    }

    #[inline]
    fn clipboard_store(&mut self, clipboard: u8, base64: &[u8]) {
        Handler::clipboard_store(self.term, clipboard, base64);
    }

    #[inline]
    fn clipboard_load(&mut self, clipboard: u8, terminator: &str) {
        Handler::clipboard_load(self.term, clipboard, terminator);
    }

    #[inline]
    fn decaln(&mut self) {
        Handler::decaln(self.term);
    }

    fn push_title(&mut self) {
        if self.sidecar.title_stack.len() >= TITLE_STACK_MAX_DEPTH {
            self.sidecar.title_stack.remove(0);
        }
        self.sidecar.title_stack.push(self.sidecar.title.clone());
        Handler::push_title(self.term);
    }

    fn pop_title(&mut self) {
        if let Some(popped) = self.sidecar.title_stack.pop() {
            self.sidecar.title = popped;
        }
        Handler::pop_title(self.term);
    }

    #[inline]
    fn text_area_size_pixels(&mut self) {
        Handler::text_area_size_pixels(self.term);
    }

    #[inline]
    fn text_area_size_chars(&mut self) {
        Handler::text_area_size_chars(self.term);
    }

    #[inline]
    fn set_hyperlink(&mut self, hyperlink: Option<Hyperlink>) {
        let bounded = hyperlink.map(|link| {
            let id = link.id.map(|s| truncate_utf8(s, MAX_HYPERLINK_ID_BYTES));
            let id_len = id.as_ref().map_or(0, String::len);
            let max_uri = MAX_HYPERLINK_BYTES.saturating_sub(id_len);
            let uri = truncate_utf8(link.uri, max_uri);
            Hyperlink { id, uri }
        });
        Handler::set_hyperlink(self.term, bounded);
    }

    #[inline]
    fn set_mouse_cursor_icon(
        &mut self,
        icon: alacritty_terminal::vte::ansi::cursor_icon::CursorIcon,
    ) {
        Handler::set_mouse_cursor_icon(self.term, icon);
    }

    fn report_keyboard_mode(&mut self) {
        let in_alt = self.term.mode().contains(TermMode::ALT_SCREEN);
        let bits = self.sidecar.active_kitty(in_alt).current.bits();
        self.collector
            .push_bytes(format!("\x1b[?{bits}u").into_bytes());
    }

    fn push_keyboard_mode(&mut self, mode: KeyboardModes) {
        let in_alt = self.term.mode().contains(TermMode::ALT_SCREEN);
        let evicted = self.sidecar.active_kitty_mut(in_alt).push(mode);
        if evicted {
            // Keep Term's internal stack bounded at KITTY_STACK_MAX_DEPTH so it never hits
            // alacritty_terminal's 4096-depth overflow bug.
            Handler::pop_keyboard_modes(self.term, u16::MAX);
            for &entry in &self.sidecar.active_kitty(in_alt).stack {
                Handler::push_keyboard_mode(self.term, entry);
            }
        } else {
            Handler::push_keyboard_mode(self.term, mode);
        }
    }

    fn pop_keyboard_modes(&mut self, to_pop: u16) {
        let in_alt = self.term.mode().contains(TermMode::ALT_SCREEN);
        self.sidecar.active_kitty_mut(in_alt).pop(to_pop);
        Handler::pop_keyboard_modes(self.term, to_pop);
    }

    fn set_keyboard_mode(&mut self, mode: KeyboardModes, behavior: KeyboardModesApplyBehavior) {
        let in_alt = self.term.mode().contains(TermMode::ALT_SCREEN);
        self.sidecar.active_kitty_mut(in_alt).set(mode, behavior);
        Handler::set_keyboard_mode(self.term, mode, behavior);
    }

    fn set_modify_other_keys(&mut self, mode: ModifyOtherKeys) {
        self.sidecar.modify_other_keys = mode;
        Handler::set_modify_other_keys(self.term, mode);
    }

    fn report_modify_other_keys(&mut self) {
        let level = match self.sidecar.modify_other_keys {
            ModifyOtherKeys::Reset => 0u8,
            ModifyOtherKeys::EnableExceptWellDefined => 1u8,
            ModifyOtherKeys::EnableAll => 2u8,
        };
        self.collector
            .push_bytes(format!("\x1b[>4;{level}m").into_bytes());
    }

    #[inline]
    fn set_scp(&mut self, char_path: ScpCharPath, update_mode: ScpUpdateMode) {
        Handler::set_scp(self.term, char_path, update_mode);
    }
}

/// Helper to check whether a `Color` is the default background color.
#[inline]
pub(crate) fn is_default_bg(color: Color) -> bool {
    matches!(
        color,
        Color::Named(alacritty_terminal::vte::ansi::NamedColor::Background)
    )
}
