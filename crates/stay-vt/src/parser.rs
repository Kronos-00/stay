//! Bounded byte-level tracker for incomplete trailing UTF-8 / ESC / CSI / OSC / DCS / APC / PM / SOS
//! sequences in the committed PTY byte stream.
//!
//! Used during snapshot cutover so a client attaching mid-sequence receives the exact trailing
//! unfinished bytes right after the snapshot's `\x1b[?2026l`, allowing subsequent live bytes to
//! complete the sequence identically to a direct passthrough terminal.

/// Maximum number of raw trailing incomplete parser bytes retained (64 KiB).
pub(crate) const MAX_PENDING_PARSER_BYTES: usize = 64 * 1024;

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
    OscEsc,
    String, // DCS / SOS / PM / APC
    StringEsc,
}

/// Thin bounded state machine mirroring `vte::Parser` + UTF-8 framing to retain only the
/// currently unclosed trailing sequence bytes (empty whenever the parser is in `Ground`).
#[derive(Debug, Clone, Default)]
pub(crate) struct PendingParserBuffer {
    state: ParserState,
    buf: Vec<u8>,
}

impl PendingParserBuffer {
    #[inline]
    pub(crate) fn as_bytes(&self) -> &[u8] {
        &self.buf
    }

    #[inline]
    pub(crate) fn is_empty(&self) -> bool {
        self.buf.is_empty()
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

    #[inline]
    pub(crate) fn feed_slice(&mut self, bytes: &[u8]) {
        for &b in bytes {
            self.push_byte(b);
        }
    }

    /// Advance the state machine by a single committed byte.
    pub(crate) fn push_byte(&mut self, b: u8) {
        match self.state {
            ParserState::Ground => self.handle_ground(b),
            ParserState::Utf8 {
                needed,
                min_next,
                max_next,
            } => {
                if b >= min_next && b <= max_next {
                    if needed <= 1 {
                        // Valid multi-byte UTF-8 character completed.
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
            }
            ParserState::Escape => self.handle_escape(b, false),
            ParserState::EscapeIntermediate => self.handle_escape(b, true),
            ParserState::Csi => match b {
                0x18 | 0x1a => self.reset(),
                0x1b => {
                    self.buf.clear();
                    self.push_bounded(0x1b);
                    self.state = ParserState::Escape;
                }
                // C0 controls execute immediately inside CSI without terminating it; DEL is ignored.
                0x00..=0x17 | 0x19 | 0x1c..=0x1f | 0x7f => {}
                0x20..=0x3f => self.push_bounded(b),
                // CSI final byte completes the sequence.
                0x40..=0x7e => self.reset(),
                _ => self.handle_c1_or_abort(b),
            },
            ParserState::Osc => match b {
                // BEL or 8-bit ST terminates OSC.
                0x07 | 0x9c => self.reset(),
                0x18 | 0x1a => self.reset(),
                0x1b => {
                    self.push_bounded(0x1b);
                    self.state = ParserState::OscEsc;
                }
                // C0 controls other than BEL/CAN/SUB/ESC are ignored inside OSC in vte.
                0x00..=0x06 | 0x08..=0x17 | 0x19 | 0x1c..=0x1f => {}
                _ => self.push_bounded(b),
            },
            ParserState::OscEsc => {
                if b == b'\\' {
                    // ESC \ (ST) terminates OSC.
                    self.reset();
                } else {
                    // ESC aborted the OSC and started a new Escape sequence.
                    self.buf.clear();
                    self.push_bounded(0x1b);
                    self.state = ParserState::Escape;
                    self.handle_escape(b, false);
                }
            }
            ParserState::String => match b {
                // 8-bit ST or CAN/SUB terminates DCS/SOS/PM/APC.
                0x9c | 0x18 | 0x1a => self.reset(),
                0x1b => {
                    self.push_bounded(0x1b);
                    self.state = ParserState::StringEsc;
                }
                _ => self.push_bounded(b),
            },
            ParserState::StringEsc => {
                if b == b'\\' {
                    // ESC \ (ST) terminates DCS/SOS/PM/APC.
                    self.reset();
                } else {
                    // ESC aborted the string and started a new Escape sequence.
                    self.buf.clear();
                    self.push_bounded(0x1b);
                    self.state = ParserState::Escape;
                    self.handle_escape(b, false);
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
            // 8-bit C1 sequence introducers (match vte/VT500 table).
            0x90 | 0x98 | 0x9e | 0x9f => {
                self.push_bounded(b);
                self.state = ParserState::String;
            }
            0x9b => {
                self.push_bounded(b);
                self.state = ParserState::Csi;
            }
            0x9d => {
                self.push_bounded(b);
                self.state = ParserState::Osc;
            }
            // UTF-8 multibyte lead bytes (RFC 3629 / utf8parse ranges).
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
            // Standalone invalid continuation/C1 bytes execute/replace immediately in Ground.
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
            // Any other final byte 0x30..=0x7e completes the ESC sequence (including ESC c, ESC 7, ESC ( 0).
            0x30..=0x7e => self.reset(),
            _ => self.handle_c1_or_abort(b),
        }
    }

    fn handle_c1_or_abort(&mut self, b: u8) {
        self.reset();
        match b {
            0x90 | 0x98 | 0x9e | 0x9f => {
                self.push_bounded(b);
                self.state = ParserState::String;
            }
            0x9b => {
                self.push_bounded(b);
                self.state = ParserState::Csi;
            }
            0x9d => {
                self.push_bounded(b);
                self.state = ParserState::Osc;
            }
            _ => {}
        }
    }
}
