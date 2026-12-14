//! Bounded byte-level tracker for incomplete trailing UTF-8 / ESC / CSI / OSC / DCS / APC / PM / SOS
//! sequences in the committed PTY byte stream, plus overlong unclosed control-string guarding.
//!
//! Strictly follows `vte 0.15.0`'s UTF-8 parser semantics:
//! - `Ground` is only left via 7-bit `ESC` (`0x1b`) or UTF-8 multibyte lead bytes; single bytes in
//!   `0x80..=0x9f` (including `0x9c`, which appears as a UTF-8 continuation byte in e.g. `东` = `E4 B8 9C`)
//!   are NEVER treated as 8-bit C1 control characters or ST.
//! - Tracks overlong unclosed OSC / DCS / APC / PM / SOS strings exceeding `MAX_PENDING_PARSER_BYTES`
//!   (64 KiB) so the caller can abort `vte`'s internal `osc_raw: Vec<u8>` via `CAN` (`0x18`) and
//!   discard remaining bytes with zero memory growth until the string terminates.

/// Maximum number of raw trailing incomplete parser bytes retained (64 KiB), and maximum
/// byte length allowed for a single OSC / DCS / APC / PM / SOS control string before aborting
/// `vte`'s internal buffer.
pub(crate) const MAX_PENDING_PARSER_BYTES: usize = 64 * 1024;

/// Action returned when inspecting a committed byte against the parser/string-length tracker.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum GuardStep {
    /// Forward this byte normally to `vte::ansi::Processor`.
    Forward,
    /// Current unclosed OSC / DCS / APC / PM / SOS just exceeded `MAX_PENDING_PARSER_BYTES`:
    /// caller MUST feed `0x18` (`CAN`) with a no-op handler to abort `vte`'s internal buffer,
    /// discard this byte, and stay in discard mode until terminated.
    AbortAndDiscard,
    /// Currently discarding an overlong control string: drop this byte without calling `vte`.
    Discard,
    /// An `ESC` inside an overlong discarded control string was followed by a non-`\` byte `b`,
    /// terminating the discarded string and starting a fresh `ESC <b>` sequence that must be
    /// forwarded to `vte` now.
    ResumeWithEscAndByte,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
enum ParserState {
    #[default]
    Ground,
    Utf8 {
        needed: u8,
        min_next: u8,
        max_next: u8,
    },
    Escape,
    EscapeIntermediate,
    Csi,
    Osc,
    String, // DCS / SOS / PM / APC
    StringEsc,
    /// Discarding remaining bytes of an overlong (> 64 KiB) OSC string until BEL / ST / CAN / SUB / ESC.
    DiscardOsc,
    DiscardOscEsc,
    /// Discarding remaining bytes of an overlong (> 64 KiB) DCS / SOS / PM / APC string until ST / CAN / SUB / ESC.
    DiscardString,
    DiscardStringEsc,
}

/// Thin bounded state machine mirroring `vte 0.15.0`'s parser + UTF-8 framing to:
/// 1. Retain incomplete trailing sequence bytes (empty whenever in `Ground` or discarding).
/// 2. Detect and safely abort/discard overlong unclosed OSC / DCS / APC / PM / SOS strings.
#[derive(Debug, Clone, Default)]
pub(crate) struct PendingParserBuffer {
    state: ParserState,
    buf: Vec<u8>,
}

impl PendingParserBuffer {
    #[cfg(test)]
    #[inline]
    pub(crate) fn as_bytes(&self) -> &[u8] {
        &self.buf
    }

    /// Bytes to append at the end of `serialize_snapshot()` (after `\x1b[?2026l`) so the
    /// receiving terminal enters the exact same unfinished parser state as this terminal.
    ///
    /// - `Ground`: empty slice.
    /// - Normal unfinished sequence (`Utf8`/`Escape`/`EscapeIntermediate`/`Csi`/`Osc`/`String`/`StringEsc`):
    ///   exact buffered raw prefix `&self.buf`.
    /// - `DiscardOsc`: harmless unallocated OSC introducer `b"\x1b]99999;"` so the outer terminal
    ///   ignores remaining bytes until `BEL`/`ESC \`/`CAN`/`SUB`/`ESC <other>` without touching
    ///   window title or hyperlinks while keeping O(1) memory & compact snapshots.
    /// - `DiscardString`: harmless APC introducer `b"\x1b_"` so the outer terminal ignores `BEL`
    ///   and body bytes until `ESC \`/`CAN`/`SUB`/`ESC <other>`.
    /// - `DiscardOscEsc` / `DiscardStringEsc`: lone `b"\x1b"` so a following `\` closes cleanly
    ///   to `Ground` while a following `[31m` seamlessly starts a CSI sequence.
    #[inline]
    pub(crate) fn snapshot_tail(&self) -> &[u8] {
        match self.state {
            ParserState::Ground => &[],
            ParserState::DiscardOsc => b"\x1b]99999;",
            ParserState::DiscardString => b"\x1b_",
            ParserState::DiscardOscEsc | ParserState::DiscardStringEsc => b"\x1b",
            ParserState::Utf8 { .. }
            | ParserState::Escape
            | ParserState::EscapeIntermediate
            | ParserState::Csi
            | ParserState::Osc
            | ParserState::String
            | ParserState::StringEsc => &self.buf,
        }
    }

    #[cfg(test)]
    #[inline]
    pub(crate) fn is_empty(&self) -> bool {
        self.buf.is_empty()
    }

    #[inline]
    pub(crate) fn is_ground(&self) -> bool {
        self.state == ParserState::Ground
    }

    #[inline]
    pub(crate) fn is_discarding(&self) -> bool {
        matches!(
            self.state,
            ParserState::DiscardOsc
                | ParserState::DiscardOscEsc
                | ParserState::DiscardString
                | ParserState::DiscardStringEsc
        )
    }

    /// Fast-skip helper when already inside `DiscardOsc` or `DiscardString`:
    /// returns how many leading bytes of `slice` can be discarded immediately without state change.
    #[inline]
    pub(crate) fn fast_discard_len(&self, slice: &[u8]) -> usize {
        match self.state {
            ParserState::DiscardOsc => slice
                .iter()
                .position(|&b| matches!(b, 0x07 | 0x18 | 0x1a | 0x1b))
                .unwrap_or(slice.len()),
            ParserState::DiscardString => slice
                .iter()
                .position(|&b| matches!(b, 0x18 | 0x1a | 0x1b))
                .unwrap_or(slice.len()),
            _ => 0,
        }
    }

    #[inline]
    pub(crate) fn reset(&mut self) {
        self.state = ParserState::Ground;
        self.buf.clear();
    }

    #[inline]
    fn push_bounded(&mut self, byte: u8) {
        if self.buf.len() < MAX_PENDING_PARSER_BYTES {
            self.buf.push(byte);
        }
    }

    /// Advance the state machine by a single committed byte and report how the caller
    /// should route it to `vte::ansi::Processor`.
    pub(crate) fn step_byte(&mut self, b: u8) -> GuardStep {
        match self.state {
            ParserState::Ground => {
                self.handle_ground(b);
                GuardStep::Forward
            }
            ParserState::Utf8 {
                needed,
                min_next,
                max_next,
            } => {
                if b >= min_next && b <= max_next {
                    if needed <= 1 {
                        self.reset();
                    } else {
                        self.push_bounded(b);
                        self.state = ParserState::Utf8 {
                            needed: needed - 1,
                            min_next: 0x80,
                            max_next: 0xbf,
                        };
                    }
                } else {
                    // Invalid continuation byte aborts UTF-8 and re-dispatches `b` in Ground.
                    self.reset();
                    self.handle_ground(b);
                }
                GuardStep::Forward
            }
            ParserState::Escape => {
                self.handle_escape(b, false);
                GuardStep::Forward
            }
            ParserState::EscapeIntermediate => {
                self.handle_escape(b, true);
                GuardStep::Forward
            }
            ParserState::Csi => {
                match b {
                    0x18 | 0x1a => self.reset(),
                    0x1b => {
                        self.buf.clear();
                        self.push_bounded(0x1b);
                        self.state = ParserState::Escape;
                    }
                    // C0 controls execute immediately inside CSI without terminating it; DEL ignored.
                    0x00..=0x17 | 0x19 | 0x1c..=0x1f | 0x7f => {}
                    0x20..=0x3f => self.push_bounded(b),
                    // CSI final byte completes the sequence.
                    0x40..=0x7e => self.reset(),
                    // Bytes >= 0x80 are ignored by vte's `anywhere` inside CSI.
                    _ => {}
                }
                GuardStep::Forward
            }
            ParserState::Osc => match b {
                // BEL, CAN, SUB complete/cancel OSC and return to Ground in vte 0.15.0.
                0x07 | 0x18 | 0x1a => {
                    self.reset();
                    GuardStep::Forward
                }
                // In vte 0.15.0 (`advance_osc_string`), `0x1b` immediately dispatches OSC
                // (`osc_end`) and transitions straight into `State::Escape` (waiting for `\` of
                // ST, which is a no-op, or any other escape introducer).
                0x1b => {
                    self.buf.clear();
                    self.push_bounded(0x1b);
                    self.state = ParserState::Escape;
                    GuardStep::Forward
                }
                // C0 controls other than BEL/CAN/SUB/ESC are ignored inside OSC in vte 0.15.0.
                0x00..=0x06 | 0x08..=0x17 | 0x19 | 0x1c..=0x1f => GuardStep::Forward,
                // All other bytes (including UTF-8 continuation bytes like 0x9c!) are OSC payload.
                _ => {
                    if self.buf.len() >= MAX_PENDING_PARSER_BYTES {
                        self.buf.clear();
                        self.state = ParserState::DiscardOsc;
                        GuardStep::AbortAndDiscard
                    } else {
                        self.buf.push(b);
                        GuardStep::Forward
                    }
                }
            },
            ParserState::String => match b {
                0x18 | 0x1a => {
                    self.reset();
                    GuardStep::Forward
                }
                0x1b => {
                    if self.buf.len() < MAX_PENDING_PARSER_BYTES {
                        self.buf.push(0x1b);
                        self.state = ParserState::StringEsc;
                    } else {
                        // At exact 64 KiB boundary (`buf.len() == MAX_PENDING_PARSER_BYTES`),
                        // `vte 0.15.0`'s VT500 `anywhere` rule immediately exits DCS/APC/SOS/PM
                        // into `State::Escape` on `0x1b`. Keep the lone `0x1b` and transition to
                        // `Escape` so `snapshot_tail()` emits `b"\x1b"` in exact lockstep with `vte`.
                        self.buf.clear();
                        self.buf.push(0x1b);
                        self.state = ParserState::Escape;
                    }
                    GuardStep::Forward
                }
                // Never treat 0x9c or any byte >= 0x80 as ST; preserve full UTF-8 payload.
                _ => {
                    if self.buf.len() >= MAX_PENDING_PARSER_BYTES {
                        self.buf.clear();
                        self.state = ParserState::DiscardString;
                        GuardStep::AbortAndDiscard
                    } else {
                        self.buf.push(b);
                        GuardStep::Forward
                    }
                }
            },
            ParserState::StringEsc => {
                if b == b'\\' {
                    // ESC \ (ST) terminates DCS/SOS/PM/APC cleanly.
                    self.reset();
                } else {
                    // ESC aborted the string and started a new Escape sequence.
                    self.buf.clear();
                    self.push_bounded(0x1b);
                    self.state = ParserState::Escape;
                    self.handle_escape(b, false);
                }
                GuardStep::Forward
            }
            ParserState::DiscardOsc => match b {
                0x07 | 0x18 | 0x1a => {
                    self.reset();
                    GuardStep::Discard
                }
                0x1b => {
                    self.state = ParserState::DiscardOscEsc;
                    GuardStep::Discard
                }
                _ => GuardStep::Discard,
            },
            ParserState::DiscardOscEsc => {
                if b == b'\\' {
                    // ESC \ (ST) closed the discarded OSC.
                    self.reset();
                    GuardStep::Discard
                } else {
                    // ESC aborted the discarded OSC and starts a real new ESC sequence with `b`.
                    self.buf.clear();
                    self.push_bounded(0x1b);
                    self.state = ParserState::Escape;
                    self.handle_escape(b, false);
                    GuardStep::ResumeWithEscAndByte
                }
            }
            ParserState::DiscardString => match b {
                0x18 | 0x1a => {
                    self.reset();
                    GuardStep::Discard
                }
                0x1b => {
                    self.state = ParserState::DiscardStringEsc;
                    GuardStep::Discard
                }
                _ => GuardStep::Discard,
            },
            ParserState::DiscardStringEsc => {
                if b == b'\\' {
                    self.reset();
                    GuardStep::Discard
                } else {
                    self.buf.clear();
                    self.push_bounded(0x1b);
                    self.state = ParserState::Escape;
                    self.handle_escape(b, false);
                    GuardStep::ResumeWithEscAndByte
                }
            }
        }
    }

    fn handle_ground(&mut self, b: u8) {
        match b {
            0x00..=0x1a | 0x1c..=0x7f => {}
            0x1b => {
                self.push_bounded(0x1b);
                self.state = ParserState::Escape;
            }
            // UTF-8 multibyte lead bytes (RFC 3629 / utf8parse ranges).
            // Note: 0x80..=0x9f are NOT C1 controls in vte 0.15.0; invalid standalone bytes
            // immediately emit U+FFFD in Ground.
            0xc2..=0xdf => {
                self.push_bounded(b);
                self.state = ParserState::Utf8 {
                    needed: 1,
                    min_next: 0x80,
                    max_next: 0xbf,
                };
            }
            0xe0 => {
                self.push_bounded(b);
                self.state = ParserState::Utf8 {
                    needed: 2,
                    min_next: 0xa0,
                    max_next: 0xbf,
                };
            }
            0xe1..=0xec | 0xee..=0xef => {
                self.push_bounded(b);
                self.state = ParserState::Utf8 {
                    needed: 2,
                    min_next: 0x80,
                    max_next: 0xbf,
                };
            }
            0xed => {
                self.push_bounded(b);
                self.state = ParserState::Utf8 {
                    needed: 2,
                    min_next: 0x80,
                    max_next: 0x9f,
                };
            }
            0xf0 => {
                self.push_bounded(b);
                self.state = ParserState::Utf8 {
                    needed: 3,
                    min_next: 0x90,
                    max_next: 0xbf,
                };
            }
            0xf1..=0xf3 => {
                self.push_bounded(b);
                self.state = ParserState::Utf8 {
                    needed: 3,
                    min_next: 0x80,
                    max_next: 0xbf,
                };
            }
            0xf4 => {
                self.push_bounded(b);
                self.state = ParserState::Utf8 {
                    needed: 3,
                    min_next: 0x80,
                    max_next: 0x8f,
                };
            }
            _ => {}
        }
    }

    fn handle_escape(&mut self, b: u8, has_intermediate: bool) {
        match b {
            0x18 | 0x1a => self.reset(),
            0x1b => {
                self.buf.clear();
                self.push_bounded(0x1b);
                self.state = ParserState::Escape;
            }
            // C0 controls execute immediately inside Escape; DEL is ignored.
            0x00..=0x17 | 0x19 | 0x1c..=0x1f | 0x7f => {}
            0x20..=0x2f => {
                self.push_bounded(b);
                self.state = ParserState::EscapeIntermediate;
            }
            b'[' if !has_intermediate => {
                self.push_bounded(b);
                self.state = ParserState::Csi;
            }
            b']' if !has_intermediate => {
                self.push_bounded(b);
                self.state = ParserState::Osc;
            }
            b'P' | b'X' | b'^' | b'_' if !has_intermediate => {
                self.push_bounded(b);
                self.state = ParserState::String;
            }
            // Any other final byte 0x30..=0x7e completes the ESC sequence (ESC c, ESC 7, ESC ( 0, ESC \).
            0x30..=0x7e => self.reset(),
            // Bytes >= 0x80 are ignored inside Escape in vte 0.15.0.
            _ => {}
        }
    }
}
