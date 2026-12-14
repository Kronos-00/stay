//! Lightweight binary length-prefixed framing protocol between `stay` client and per-session daemon.
//!
//! Wire format:
//! `[u32 LE payload_len][u8 tag][payload_len bytes]`

use std::collections::VecDeque;
use std::io::{self, Read, Write};
use std::os::fd::AsRawFd;
use std::os::unix::net::UnixStream;
use std::time::Instant;

use stay_vt::DetachCleanupState;
use thiserror::Error;

/// Current wire protocol version.
pub const PROTOCOL_VERSION: u16 = 1;
/// Hard ceiling on a single frame payload (32 MiB) to guard against malformed/hostile input.
pub const MAX_FRAME_LEN: usize = 32 * 1024 * 1024;
/// Chunk size used for streaming `Frame::Snapshot` slices (256 KiB).
pub const SNAPSHOT_CHUNK_BYTES: usize = 256 * 1024;
/// Header size: 4-byte LE payload length + 1-byte frame tag.
pub const FRAME_HEADER_LEN: usize = 5;
/// Default per-client live streaming outbound queue cap (4 MiB).
pub const MAX_CLIENT_QUEUE_BYTES: usize = 4 * 1024 * 1024;
/// Maximum bytes read per single `FrameReader::read_from` call so callers can drain frames
/// incrementally without false coalesced-length rejections.
const MAX_READ_BURST: usize = 256 * 1024;

// Client -> Server tags
const TAG_ATTACH: u8 = 0x01;
const TAG_INPUT: u8 = 0x02;
const TAG_RESIZE: u8 = 0x03;
const TAG_DETACH_REQ: u8 = 0x04;
const TAG_KILL_REQ: u8 = 0x05;
const TAG_STATUS_REQ: u8 = 0x06;

// Server -> Client tags
const TAG_SNAPSHOT: u8 = 0x81;
const TAG_OUTPUT: u8 = 0x82;
const TAG_MODE_STATE: u8 = 0x83;
const TAG_DETACHED: u8 = 0x84;
const TAG_SESSION_EXITED: u8 = 0x85;
const TAG_STATUS_RESP: u8 = 0x86;
const TAG_ERROR: u8 = 0x87;

#[derive(Debug, Error)]
pub enum ProtoError {
    #[error("frame payload length {len} exceeds maximum {max} bytes")]
    FrameTooLarge { len: usize, max: usize },

    #[error("unknown frame tag 0x{tag:02x}")]
    UnknownTag { tag: u8 },

    #[error("malformed frame payload for tag 0x{tag:02x}: {reason}")]
    MalformedPayload { tag: u8, reason: &'static str },

    #[error("unsupported protocol version {got} (expected {expected})")]
    UnsupportedVersion { got: u16, expected: u16 },

    #[error("unexpected EOF while reading frame")]
    UnexpectedEof,

    #[error("I/O error: {0}")]
    Io(#[from] io::Error),
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum DetachReason {
    Manual,
    Takeover,
    RemoteDetach,
}

impl DetachReason {
    fn to_u8(self) -> u8 {
        match self {
            Self::Manual => 1,
            Self::Takeover => 2,
            Self::RemoteDetach => 3,
        }
    }

    fn from_u8(v: u8) -> Option<Self> {
        match v {
            1 => Some(Self::Manual),
            2 => Some(Self::Takeover),
            3 => Some(Self::RemoteDetach),
            _ => None,
        }
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct SessionStatus {
    pub name: String,
    pub attached: bool,
    pub daemon_pid: u32,
    pub child_pid: u32,
    pub cols: u16,
    pub rows: u16,
    pub created_at: u64,
    pub history_lines: usize,
    pub max_history_lines: usize,
    pub alt_screen: bool,
    pub command: Vec<String>,
    pub title: Option<String>,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Frame {
    // Client -> Server
    Attach {
        version: u16,
        cols: u16,
        rows: u16,
        pixel_w: u16,
        pixel_h: u16,
    },
    Input(Vec<u8>),
    Resize {
        cols: u16,
        rows: u16,
        pixel_w: u16,
        pixel_h: u16,
    },
    DetachReq {
        version: u16,
    },
    KillReq {
        version: u16,
        force: bool,
    },
    StatusReq {
        version: u16,
    },

    // Server -> Client
    Snapshot(Vec<u8>),
    Output(Vec<u8>),
    ModeState(DetachCleanupState),
    Detached {
        reason: DetachReason,
    },
    SessionExited {
        exit_code: Option<i32>,
        signal: Option<i32>,
    },
    StatusResp(SessionStatus),
    Error(String),
}

impl Frame {
    pub fn check_handshake_version(version: u16) -> Result<(), ProtoError> {
        if version != PROTOCOL_VERSION {
            return Err(ProtoError::UnsupportedVersion {
                got: version,
                expected: PROTOCOL_VERSION,
            });
        }
        Ok(())
    }

    pub fn encode(&self) -> Result<Vec<u8>, ProtoError> {
        let mut payload = Vec::new();
        let tag = match self {
            Frame::Attach {
                version,
                cols,
                rows,
                pixel_w,
                pixel_h,
            } => {
                payload.extend_from_slice(&version.to_le_bytes());
                payload.extend_from_slice(&cols.to_le_bytes());
                payload.extend_from_slice(&rows.to_le_bytes());
                payload.extend_from_slice(&pixel_w.to_le_bytes());
                payload.extend_from_slice(&pixel_h.to_le_bytes());
                TAG_ATTACH
            }
            Frame::Input(bytes) => {
                return encode_raw(TAG_INPUT, bytes);
            }
            Frame::Resize {
                cols,
                rows,
                pixel_w,
                pixel_h,
            } => {
                payload.extend_from_slice(&cols.to_le_bytes());
                payload.extend_from_slice(&rows.to_le_bytes());
                payload.extend_from_slice(&pixel_w.to_le_bytes());
                payload.extend_from_slice(&pixel_h.to_le_bytes());
                TAG_RESIZE
            }
            Frame::DetachReq { version } => {
                payload.extend_from_slice(&version.to_le_bytes());
                TAG_DETACH_REQ
            }
            Frame::KillReq { version, force } => {
                payload.extend_from_slice(&version.to_le_bytes());
                payload.push(u8::from(*force));
                TAG_KILL_REQ
            }
            Frame::StatusReq { version } => {
                payload.extend_from_slice(&version.to_le_bytes());
                TAG_STATUS_REQ
            }
            Frame::Snapshot(bytes) => {
                return encode_raw(TAG_SNAPSHOT, bytes);
            }
            Frame::Output(bytes) => {
                return encode_raw(TAG_OUTPUT, bytes);
            }
            Frame::ModeState(state) => {
                encode_mode_state(&mut payload, state);
                TAG_MODE_STATE
            }
            Frame::Detached { reason } => {
                payload.push(reason.to_u8());
                TAG_DETACHED
            }
            Frame::SessionExited { exit_code, signal } => {
                match exit_code {
                    Some(code) => {
                        payload.push(1);
                        payload.extend_from_slice(&code.to_le_bytes());
                    }
                    None => {
                        payload.push(0);
                        payload.extend_from_slice(&0i32.to_le_bytes());
                    }
                }
                match signal {
                    Some(sig) => {
                        payload.push(1);
                        payload.extend_from_slice(&sig.to_le_bytes());
                    }
                    None => {
                        payload.push(0);
                        payload.extend_from_slice(&0i32.to_le_bytes());
                    }
                }
                TAG_SESSION_EXITED
            }
            Frame::StatusResp(status) => {
                encode_status(&mut payload, status)?;
                TAG_STATUS_RESP
            }
            Frame::Error(msg) => {
                return encode_raw(TAG_ERROR, msg.as_bytes());
            }
        };
        encode_raw(tag, &payload)
    }

    pub fn decode(tag: u8, payload: &[u8]) -> Result<Self, ProtoError> {
        let mut r = SliceReader::new(tag, payload);
        let frame = match tag {
            TAG_ATTACH => {
                let version = r.read_u16()?;
                let cols = r.read_u16()?;
                let rows = r.read_u16()?;
                let pixel_w = r.read_u16()?;
                let pixel_h = r.read_u16()?;
                r.expect_eof()?;
                Frame::Attach {
                    version,
                    cols,
                    rows,
                    pixel_w,
                    pixel_h,
                }
            }
            TAG_INPUT => Frame::Input(payload.to_vec()),
            TAG_RESIZE => {
                let cols = r.read_u16()?;
                let rows = r.read_u16()?;
                let pixel_w = r.read_u16()?;
                let pixel_h = r.read_u16()?;
                r.expect_eof()?;
                Frame::Resize {
                    cols,
                    rows,
                    pixel_w,
                    pixel_h,
                }
            }
            TAG_DETACH_REQ => {
                let version = r.read_u16()?;
                r.expect_eof()?;
                Frame::DetachReq { version }
            }
            TAG_KILL_REQ => {
                let version = r.read_u16()?;
                let force_byte = r.read_u8()?;
                let force = match force_byte {
                    0 => false,
                    1 => true,
                    _ => {
                        return Err(ProtoError::MalformedPayload {
                            tag,
                            reason: "invalid boolean for force flag",
                        });
                    }
                };
                r.expect_eof()?;
                Frame::KillReq { version, force }
            }
            TAG_STATUS_REQ => {
                let version = r.read_u16()?;
                r.expect_eof()?;
                Frame::StatusReq { version }
            }
            TAG_SNAPSHOT => Frame::Snapshot(payload.to_vec()),
            TAG_OUTPUT => Frame::Output(payload.to_vec()),
            TAG_MODE_STATE => {
                let state = decode_mode_state(&mut r)?;
                r.expect_eof()?;
                Frame::ModeState(state)
            }
            TAG_DETACHED => {
                let code = r.read_u8()?;
                r.expect_eof()?;
                let reason = DetachReason::from_u8(code).ok_or(ProtoError::MalformedPayload {
                    tag,
                    reason: "invalid detach reason code",
                })?;
                Frame::Detached { reason }
            }
            TAG_SESSION_EXITED => {
                let has_code = r.read_u8()?;
                let code = r.read_i32()?;
                let has_sig = r.read_u8()?;
                let sig = r.read_i32()?;
                r.expect_eof()?;
                let exit_code = match has_code {
                    0 => None,
                    1 => Some(code),
                    _ => {
                        return Err(ProtoError::MalformedPayload {
                            tag,
                            reason: "invalid exit_code presence flag",
                        });
                    }
                };
                let signal = match has_sig {
                    0 => None,
                    1 => Some(sig),
                    _ => {
                        return Err(ProtoError::MalformedPayload {
                            tag,
                            reason: "invalid signal presence flag",
                        });
                    }
                };
                Frame::SessionExited { exit_code, signal }
            }
            TAG_STATUS_RESP => {
                let status = decode_status(&mut r)?;
                r.expect_eof()?;
                Frame::StatusResp(status)
            }
            TAG_ERROR => {
                let msg = String::from_utf8(payload.to_vec()).map_err(|_| {
                    ProtoError::MalformedPayload {
                        tag,
                        reason: "error message is not valid UTF-8",
                    }
                })?;
                Frame::Error(msg)
            }
            _ => return Err(ProtoError::UnknownTag { tag }),
        };
        Ok(frame)
    }
}

fn encode_raw(tag: u8, payload: &[u8]) -> Result<Vec<u8>, ProtoError> {
    if payload.len() > MAX_FRAME_LEN {
        return Err(ProtoError::FrameTooLarge {
            len: payload.len(),
            max: MAX_FRAME_LEN,
        });
    }
    let len = payload.len() as u32;
    let mut out = Vec::with_capacity(FRAME_HEADER_LEN + payload.len());
    out.extend_from_slice(&len.to_le_bytes());
    out.push(tag);
    out.extend_from_slice(payload);
    Ok(out)
}

fn encode_mode_state(buf: &mut Vec<u8>, state: &DetachCleanupState) {
    let mut flags: u16 = 0;
    if state.alt_screen {
        flags |= 1 << 0;
    }
    if state.has_scroll_region {
        flags |= 1 << 1;
    }
    if state.mouse_active {
        flags |= 1 << 2;
    }
    if state.bracketed_paste {
        flags |= 1 << 3;
    }
    if state.focus_events {
        flags |= 1 << 4;
    }
    if state.app_cursor {
        flags |= 1 << 5;
    }
    if state.app_keypad {
        flags |= 1 << 6;
    }
    if state.modify_other_keys {
        flags |= 1 << 7;
    }
    if state.sync_output {
        flags |= 1 << 8;
    }
    buf.extend_from_slice(&flags.to_le_bytes());
    let depth = u32::try_from(state.kitty_keyboard_depth).unwrap_or(u32::MAX);
    buf.extend_from_slice(&depth.to_le_bytes());
    let primary_depth = u32::try_from(state.primary_kitty_keyboard_depth).unwrap_or(u32::MAX);
    buf.extend_from_slice(&primary_depth.to_le_bytes());
}

fn decode_mode_state(r: &mut SliceReader<'_>) -> Result<DetachCleanupState, ProtoError> {
    let flags = r.read_u16()?;
    let depth = r.read_u32()? as usize;
    let primary_depth = r.read_u32()? as usize;
    Ok(DetachCleanupState {
        alt_screen: (flags & (1 << 0)) != 0,
        has_scroll_region: (flags & (1 << 1)) != 0,
        mouse_active: (flags & (1 << 2)) != 0,
        bracketed_paste: (flags & (1 << 3)) != 0,
        focus_events: (flags & (1 << 4)) != 0,
        app_cursor: (flags & (1 << 5)) != 0,
        app_keypad: (flags & (1 << 6)) != 0,
        modify_other_keys: (flags & (1 << 7)) != 0,
        sync_output: (flags & (1 << 8)) != 0,
        kitty_keyboard_depth: depth,
        primary_kitty_keyboard_depth: primary_depth,
    })
}

fn encode_str(buf: &mut Vec<u8>, s: &str) -> Result<(), ProtoError> {
    let len = u32::try_from(s.len()).map_err(|_| ProtoError::FrameTooLarge {
        len: s.len(),
        max: MAX_FRAME_LEN,
    })?;
    buf.extend_from_slice(&len.to_le_bytes());
    buf.extend_from_slice(s.as_bytes());
    Ok(())
}

fn encode_status(buf: &mut Vec<u8>, s: &SessionStatus) -> Result<(), ProtoError> {
    encode_str(buf, &s.name)?;
    buf.push(u8::from(s.attached));
    buf.extend_from_slice(&s.daemon_pid.to_le_bytes());
    buf.extend_from_slice(&s.child_pid.to_le_bytes());
    buf.extend_from_slice(&s.cols.to_le_bytes());
    buf.extend_from_slice(&s.rows.to_le_bytes());
    buf.extend_from_slice(&s.created_at.to_le_bytes());
    buf.extend_from_slice(&(s.history_lines as u64).to_le_bytes());
    buf.extend_from_slice(&(s.max_history_lines as u64).to_le_bytes());
    buf.push(u8::from(s.alt_screen));
    let cmd_count = u32::try_from(s.command.len()).map_err(|_| ProtoError::FrameTooLarge {
        len: s.command.len(),
        max: MAX_FRAME_LEN,
    })?;
    buf.extend_from_slice(&cmd_count.to_le_bytes());
    for arg in &s.command {
        encode_str(buf, arg)?;
    }
    match &s.title {
        Some(t) => {
            buf.push(1);
            encode_str(buf, t)?;
        }
        None => buf.push(0),
    }
    Ok(())
}

fn decode_status(r: &mut SliceReader<'_>) -> Result<SessionStatus, ProtoError> {
    let name = r.read_string()?;
    let attached = r.read_bool()?;
    let daemon_pid = r.read_u32()?;
    let child_pid = r.read_u32()?;
    let cols = r.read_u16()?;
    let rows = r.read_u16()?;
    let created_at = r.read_u64()?;
    let history_lines = r.read_u64()? as usize;
    let max_history_lines = r.read_u64()? as usize;
    let alt_screen = r.read_bool()?;
    let cmd_count = r.read_u32()? as usize;
    if cmd_count > 4096 {
        return Err(ProtoError::MalformedPayload {
            tag: TAG_STATUS_RESP,
            reason: "command argument count exceeds limit",
        });
    }
    let mut command = Vec::with_capacity(cmd_count);
    for _ in 0..cmd_count {
        command.push(r.read_string()?);
    }
    let title = if r.read_bool()? {
        Some(r.read_string()?)
    } else {
        None
    };
    Ok(SessionStatus {
        name,
        attached,
        daemon_pid,
        child_pid,
        cols,
        rows,
        created_at,
        history_lines,
        max_history_lines,
        alt_screen,
        command,
        title,
    })
}

struct SliceReader<'a> {
    tag: u8,
    buf: &'a [u8],
    pos: usize,
}

impl<'a> SliceReader<'a> {
    fn new(tag: u8, buf: &'a [u8]) -> Self {
        Self { tag, buf, pos: 0 }
    }

    fn take(&mut self, n: usize) -> Result<&'a [u8], ProtoError> {
        if self.buf.len().saturating_sub(self.pos) < n {
            return Err(ProtoError::MalformedPayload {
                tag: self.tag,
                reason: "unexpected end of payload",
            });
        }
        let slice = &self.buf[self.pos..self.pos + n];
        self.pos += n;
        Ok(slice)
    }

    fn read_u8(&mut self) -> Result<u8, ProtoError> {
        Ok(self.take(1)?[0])
    }

    fn read_bool(&mut self) -> Result<bool, ProtoError> {
        match self.read_u8()? {
            0 => Ok(false),
            1 => Ok(true),
            _ => Err(ProtoError::MalformedPayload {
                tag: self.tag,
                reason: "invalid boolean byte",
            }),
        }
    }

    fn read_u16(&mut self) -> Result<u16, ProtoError> {
        let b = self.take(2)?;
        Ok(u16::from_le_bytes([b[0], b[1]]))
    }

    fn read_u32(&mut self) -> Result<u32, ProtoError> {
        let b = self.take(4)?;
        Ok(u32::from_le_bytes([b[0], b[1], b[2], b[3]]))
    }

    fn read_i32(&mut self) -> Result<i32, ProtoError> {
        let b = self.take(4)?;
        Ok(i32::from_le_bytes([b[0], b[1], b[2], b[3]]))
    }

    fn read_u64(&mut self) -> Result<u64, ProtoError> {
        let b = self.take(8)?;
        Ok(u64::from_le_bytes([
            b[0], b[1], b[2], b[3], b[4], b[5], b[6], b[7],
        ]))
    }

    fn read_string(&mut self) -> Result<String, ProtoError> {
        let len = self.read_u32()? as usize;
        if len > MAX_FRAME_LEN {
            return Err(ProtoError::FrameTooLarge {
                len,
                max: MAX_FRAME_LEN,
            });
        }
        let bytes = self.take(len)?;
        String::from_utf8(bytes.to_vec()).map_err(|_| ProtoError::MalformedPayload {
            tag: self.tag,
            reason: "string field is not valid UTF-8",
        })
    }

    fn expect_eof(&self) -> Result<(), ProtoError> {
        if self.pos != self.buf.len() {
            return Err(ProtoError::MalformedPayload {
                tag: self.tag,
                reason: "trailing bytes in frame payload",
            });
        }
        Ok(())
    }
}

/// Outcome of a single non-blocking read into `FrameReader`.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ReadStatus {
    Progress,
    WouldBlock,
    Eof,
}

/// Incremental non-blocking frame decoder.
/// Validates each frame's declared `payload_len <= MAX_FRAME_LEN` individually so valid coalesced
/// frames (e.g. a 32 MiB Snapshot followed by Output) are never falsely rejected.
#[derive(Debug, Default)]
pub struct FrameReader {
    buf: Vec<u8>,
    read_pos: usize,
}

impl FrameReader {
    pub fn new() -> Self {
        Self::default()
    }

    /// Feed raw bytes directly (useful for unit tests and piped buffers).
    pub fn push_bytes(&mut self, data: &[u8]) {
        self.compact_if_needed();
        self.buf.extend_from_slice(data);
    }

    /// Read available bytes from a non-blocking stream, handling `EINTR` and `EAGAIN`.
    /// Reads in bounded bursts and stops as soon as at least one complete frame is buffered so
    /// callers can decode frames incrementally without coalesced buffer blowup.
    pub fn read_from<R: Read>(&mut self, stream: &mut R) -> Result<ReadStatus, ProtoError> {
        self.compact_if_needed();
        let mut tmp = [0u8; 16 * 1024];
        let mut total_read = 0usize;
        let mut got_any = false;

        loop {
            if let Some(frame_total) = self.peek_frame_total_len()? {
                if self.buffered_len() >= frame_total {
                    return Ok(if got_any {
                        ReadStatus::Progress
                    } else {
                        ReadStatus::Progress
                    });
                }
            }
            if total_read >= MAX_READ_BURST {
                return Ok(ReadStatus::Progress);
            }

            match stream.read(&mut tmp) {
                Ok(0) => {
                    return Ok(if got_any {
                        ReadStatus::Progress
                    } else {
                        ReadStatus::Eof
                    });
                }
                Ok(n) => {
                    self.buf.extend_from_slice(&tmp[..n]);
                    total_read += n;
                    got_any = true;
                    // Validate ONLY the current frame's declared payload length.
                    if let Some(frame_total) = self.peek_frame_total_len()? {
                        if self.buffered_len() >= frame_total {
                            return Ok(ReadStatus::Progress);
                        }
                    }
                    if n < tmp.len() {
                        return Ok(ReadStatus::Progress);
                    }
                }
                Err(e) if e.kind() == io::ErrorKind::Interrupted => continue,
                Err(e) if e.kind() == io::ErrorKind::WouldBlock => {
                    return Ok(if got_any {
                        ReadStatus::Progress
                    } else {
                        ReadStatus::WouldBlock
                    });
                }
                Err(e) => return Err(ProtoError::Io(e)),
            }
        }
    }

    pub fn buffered_len(&self) -> usize {
        self.buf.len().saturating_sub(self.read_pos)
    }

    /// Validate the next frame header and return its total wire length (`FRAME_HEADER_LEN + payload_len`).
    fn peek_frame_total_len(&self) -> Result<Option<usize>, ProtoError> {
        if self.buffered_len() < FRAME_HEADER_LEN {
            return Ok(None);
        }
        let hdr = &self.buf[self.read_pos..self.read_pos + FRAME_HEADER_LEN];
        let payload_len = u32::from_le_bytes([hdr[0], hdr[1], hdr[2], hdr[3]]) as usize;
        if payload_len > MAX_FRAME_LEN {
            return Err(ProtoError::FrameTooLarge {
                len: payload_len,
                max: MAX_FRAME_LEN,
            });
        }
        Ok(Some(FRAME_HEADER_LEN + payload_len))
    }

    /// Decode the next complete frame if present in the buffer.
    pub fn next_frame(&mut self) -> Result<Option<Frame>, ProtoError> {
        let Some(total) = self.peek_frame_total_len()? else {
            return Ok(None);
        };
        if self.buffered_len() < total {
            return Ok(None);
        }
        let tag = self.buf[self.read_pos + 4];
        let payload_start = self.read_pos + FRAME_HEADER_LEN;
        let payload_end = self.read_pos + total;
        let frame = Frame::decode(tag, &self.buf[payload_start..payload_end])?;
        self.read_pos = payload_end;
        if self.read_pos == self.buf.len() {
            self.buf.clear();
            self.read_pos = 0;
        }
        Ok(Some(frame))
    }

    fn compact_if_needed(&mut self) {
        if self.read_pos > 0 && (self.read_pos >= 64 * 1024 || self.read_pos * 2 >= self.buf.len())
        {
            self.buf.drain(..self.read_pos);
            self.read_pos = 0;
        }
    }
}

/// Returned when a bounded `WriteQueue` cannot accept another frame without exceeding its cap.
#[derive(Debug, Error)]
#[error("outbound write queue overflow (queued={queued}, incoming={incoming}, max={max})")]
pub struct QueueOverflow {
    pub queued: usize,
    pub incoming: usize,
    pub max: usize,
}

/// Bounded FIFO write queue supporting partial non-blocking writes.
#[derive(Debug)]
pub struct WriteQueue {
    chunks: VecDeque<Vec<u8>>,
    front_offset: usize,
    queued_bytes: usize,
    max_bytes: usize,
}

impl WriteQueue {
    pub fn new(max_bytes: usize) -> Self {
        Self {
            chunks: VecDeque::new(),
            front_offset: 0,
            queued_bytes: 0,
            max_bytes,
        }
    }

    pub fn is_empty(&self) -> bool {
        self.queued_bytes == 0
    }

    pub fn queued_bytes(&self) -> usize {
        self.queued_bytes
    }

    /// Push a frame strictly subject to the bounded `max_bytes` cap (slow-client isolation).
    pub fn push_frame(&mut self, frame: &Frame) -> Result<(), ProtoOrOverflow> {
        let encoded = frame.encode().map_err(ProtoOrOverflow::Proto)?;
        if self.queued_bytes.saturating_add(encoded.len()) > self.max_bytes {
            return Err(ProtoOrOverflow::Overflow(QueueOverflow {
                queued: self.queued_bytes,
                incoming: encoded.len(),
                max: self.max_bytes,
            }));
        }
        self.push_raw(encoded);
        Ok(())
    }

    /// Push a single one-shot terminal/control frame (such as `Detached`, `SessionExited`,
    /// or initial `Attach` handshake) that must not be dropped right before connection close.
    pub fn push_terminal_frame(&mut self, frame: &Frame) -> Result<(), ProtoError> {
        let encoded = frame.encode()?;
        self.push_raw(encoded);
        Ok(())
    }

    /// Move all queued raw chunks from `other` into `self` in strict FIFO order.
    pub fn append_queue(&mut self, other: &mut WriteQueue) {
        if let Some(mut first) = other.chunks.pop_front() {
            if other.front_offset > 0 {
                first.drain(..other.front_offset);
            }
            if !first.is_empty() {
                self.push_raw(first);
            }
        }
        while let Some(chunk) = other.chunks.pop_front() {
            self.push_raw(chunk);
        }
        other.front_offset = 0;
        other.queued_bytes = 0;
    }

    fn push_raw(&mut self, data: Vec<u8>) {
        if data.is_empty() {
            return;
        }
        self.queued_bytes += data.len();
        self.chunks.push_back(data);
    }

    /// Flush queued bytes to a non-blocking writer, handling short writes, `EINTR`, and `EAGAIN`.
    /// Returns `Ok((drained_empty, bytes_written))`.
    pub fn flush_to_with_count<W: Write>(&mut self, writer: &mut W) -> io::Result<(bool, usize)> {
        let mut total_written = 0usize;
        while let Some(front) = self.chunks.front() {
            let slice = &front[self.front_offset..];
            match writer.write(slice) {
                Ok(0) => {
                    return Err(io::Error::new(
                        io::ErrorKind::WriteZero,
                        "write returned 0 bytes",
                    ));
                }
                Ok(n) => {
                    total_written += n;
                    self.front_offset += n;
                    self.queued_bytes -= n;
                    if self.front_offset >= front.len() {
                        self.chunks.pop_front();
                        self.front_offset = 0;
                    }
                }
                Err(e) if e.kind() == io::ErrorKind::Interrupted => continue,
                Err(e) if e.kind() == io::ErrorKind::WouldBlock => {
                    return Ok((false, total_written));
                }
                Err(e) => return Err(e),
            }
        }
        Ok((true, total_written))
    }

    /// Flush queued bytes to a non-blocking writer. Returns `Ok(true)` if queue is now empty.
    pub fn flush_to<W: Write>(&mut self, writer: &mut W) -> io::Result<bool> {
        let (empty, _) = self.flush_to_with_count(writer)?;
        Ok(empty)
    }
}

#[derive(Debug, Error)]
pub enum ProtoOrOverflow {
    #[error(transparent)]
    Proto(#[from] ProtoError),
    #[error(transparent)]
    Overflow(#[from] QueueOverflow),
}

/// Send one frame on a UnixStream bounded by an absolute wall-clock `deadline` (`#74`).
/// Uses non-blocking I/O + `poll(POLLOUT)` so slow peers cannot reset the timer per byte.
pub fn send_frame_with_deadline(
    stream: &mut UnixStream,
    frame: &Frame,
    deadline: Instant,
) -> Result<(), ProtoError> {
    let encoded = frame.encode()?;
    stream.set_nonblocking(true)?;
    let fd = stream.as_raw_fd();
    let mut written = 0usize;

    while written < encoded.len() {
        match stream.write(&encoded[written..]) {
            Ok(0) => {
                return Err(ProtoError::Io(io::Error::new(
                    io::ErrorKind::WriteZero,
                    "socket closed during frame write",
                )));
            }
            Ok(n) => written += n,
            Err(e) if e.kind() == io::ErrorKind::Interrupted => continue,
            Err(e) if e.kind() == io::ErrorKind::WouldBlock => {
                poll_fd_until(fd, libc::POLLOUT, deadline)?;
            }
            Err(e) => return Err(ProtoError::Io(e)),
        }
    }
    Ok(())
}

/// Receive one complete frame on a UnixStream bounded by an absolute wall-clock `deadline` (`#74`).
/// Uses non-blocking I/O + `poll(POLLIN)` so trickle responses (e.g. 1 byte / 180ms) still expire
/// strictly at `deadline`.
pub fn recv_frame_with_deadline(
    stream: &mut UnixStream,
    deadline: Instant,
) -> Result<Frame, ProtoError> {
    stream.set_nonblocking(true)?;
    let mut hdr = [0u8; FRAME_HEADER_LEN];
    read_exact_with_deadline(stream, &mut hdr, deadline)?;
    let payload_len = u32::from_le_bytes([hdr[0], hdr[1], hdr[2], hdr[3]]) as usize;
    let tag = hdr[4];
    if payload_len > MAX_FRAME_LEN {
        return Err(ProtoError::FrameTooLarge {
            len: payload_len,
            max: MAX_FRAME_LEN,
        });
    }
    let mut payload = vec![0u8; payload_len];
    if payload_len > 0 {
        read_exact_with_deadline(stream, &mut payload, deadline)?;
    }
    Frame::decode(tag, &payload)
}

fn read_exact_with_deadline(
    stream: &mut UnixStream,
    buf: &mut [u8],
    deadline: Instant,
) -> Result<(), ProtoError> {
    let fd = stream.as_raw_fd();
    let mut read_total = 0usize;
    while read_total < buf.len() {
        match stream.read(&mut buf[read_total..]) {
            Ok(0) => return Err(ProtoError::UnexpectedEof),
            Ok(n) => read_total += n,
            Err(e) if e.kind() == io::ErrorKind::Interrupted => continue,
            Err(e) if e.kind() == io::ErrorKind::WouldBlock => {
                poll_fd_until(fd, libc::POLLIN, deadline)?;
            }
            Err(e) => return Err(ProtoError::Io(e)),
        }
    }
    Ok(())
}

fn poll_fd_until(fd: libc::c_int, events: libc::c_short, deadline: Instant) -> Result<(), ProtoError> {
    loop {
        let now = Instant::now();
        if now >= deadline {
            return Err(ProtoError::Io(io::Error::new(
                io::ErrorKind::TimedOut,
                "deadline exceeded",
            )));
        }
        let rem_ms = deadline
            .saturating_duration_since(now)
            .as_millis()
            .clamp(1, i32::MAX as u128) as i32;
        let mut pfd = libc::pollfd {
            fd,
            events,
            revents: 0,
        };
        let rc = unsafe { libc::poll(&mut pfd, 1, rem_ms) };
        if rc == 0 {
            return Err(ProtoError::Io(io::Error::new(
                io::ErrorKind::TimedOut,
                "deadline exceeded",
            )));
        }
        if rc == -1 {
            let err = io::Error::last_os_error();
            if err.kind() == io::ErrorKind::Interrupted {
                continue;
            }
            return Err(ProtoError::Io(err));
        }
        return Ok(());
    }
}

/// Blocking helper for short control connections (respects socket timeouts).
pub fn send_frame_blocking<W: Write>(writer: &mut W, frame: &Frame) -> Result<(), ProtoError> {
    let encoded = frame.encode()?;
    let mut written = 0;
    while written < encoded.len() {
        match writer.write(&encoded[written..]) {
            Ok(0) => {
                return Err(ProtoError::Io(io::Error::new(
                    io::ErrorKind::WriteZero,
                    "socket closed during frame write",
                )));
            }
            Ok(n) => written += n,
            Err(e) if e.kind() == io::ErrorKind::Interrupted => continue,
            Err(e) => return Err(ProtoError::Io(e)),
        }
    }
    Ok(())
}

/// Blocking helper to read one complete frame from a socket (respects socket timeouts).
pub fn recv_frame_blocking<R: Read>(reader: &mut R) -> Result<Frame, ProtoError> {
    let mut hdr = [0u8; FRAME_HEADER_LEN];
    read_exact_retry(reader, &mut hdr)?;
    let payload_len = u32::from_le_bytes([hdr[0], hdr[1], hdr[2], hdr[3]]) as usize;
    let tag = hdr[4];
    if payload_len > MAX_FRAME_LEN {
        return Err(ProtoError::FrameTooLarge {
            len: payload_len,
            max: MAX_FRAME_LEN,
        });
    }
    let mut payload = vec![0u8; payload_len];
    if payload_len > 0 {
        read_exact_retry(reader, &mut payload)?;
    }
    Frame::decode(tag, &payload)
}

fn read_exact_retry<R: Read>(reader: &mut R, mut buf: &mut [u8]) -> Result<(), ProtoError> {
    while !buf.is_empty() {
        match reader.read(buf) {
            Ok(0) => return Err(ProtoError::UnexpectedEof),
            Ok(n) => buf = &mut buf[n..],
            Err(e) if e.kind() == io::ErrorKind::Interrupted => continue,
            Err(e) => return Err(ProtoError::Io(e)),
        }
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::io::Cursor;

    #[test]
    fn roundtrip_all_frame_variants() {
        let frames = vec![
            Frame::Attach {
                version: PROTOCOL_VERSION,
                cols: 120,
                rows: 40,
                pixel_w: 960,
                pixel_h: 640,
            },
            Frame::Input(b"hello \x1b[A\x00".to_vec()),
            Frame::Resize {
                cols: 80,
                rows: 24,
                pixel_w: 0,
                pixel_h: 0,
            },
            Frame::DetachReq {
                version: PROTOCOL_VERSION,
            },
            Frame::KillReq {
                version: PROTOCOL_VERSION,
                force: true,
            },
            Frame::StatusReq {
                version: PROTOCOL_VERSION,
            },
            Frame::Snapshot(b"\x1b[2J\x1b[Hsnapshot".to_vec()),
            Frame::Output(b"stream output".to_vec()),
            Frame::ModeState(DetachCleanupState {
                alt_screen: true,
                has_scroll_region: true,
                kitty_keyboard_depth: 3,
                primary_kitty_keyboard_depth: 2,
                mouse_active: true,
                bracketed_paste: true,
                focus_events: true,
                app_cursor: true,
                app_keypad: false,
                modify_other_keys: true,
                sync_output: false,
            }),
            Frame::Detached {
                reason: DetachReason::Takeover,
            },
            Frame::SessionExited {
                exit_code: Some(42),
                signal: None,
            },
            Frame::SessionExited {
                exit_code: None,
                signal: Some(9),
            },
            Frame::StatusResp(SessionStatus {
                name: "work".to_string(),
                attached: true,
                daemon_pid: 1001,
                child_pid: 1002,
                cols: 120,
                rows: 36,
                created_at: 1700000000,
                history_lines: 345,
                max_history_lines: 10_000,
                alt_screen: false,
                command: vec!["/bin/bash".to_string(), "-i".to_string()],
                title: Some("bash".to_string()),
            }),
            Frame::Error("something went wrong".to_string()),
        ];

        for frame in frames {
            let wire = frame.encode().unwrap();
            let mut reader = FrameReader::new();
            for &b in &wire {
                reader.push_bytes(&[b]);
            }
            let decoded = reader.next_frame().unwrap().unwrap();
            assert_eq!(decoded, frame);
            assert!(reader.next_frame().unwrap().is_none());
        }
    }

    #[test]
    fn rejects_oversized_frame_header_immediately() {
        let mut reader = FrameReader::new();
        let bad_len = (MAX_FRAME_LEN as u32) + 1;
        let mut hdr = Vec::new();
        hdr.extend_from_slice(&bad_len.to_le_bytes());
        hdr.push(TAG_OUTPUT);
        reader.push_bytes(&hdr);
        assert!(matches!(
            reader.next_frame(),
            Err(ProtoError::FrameTooLarge { .. })
        ));
    }

    #[test]
    fn coalesced_max_frame_plus_trailing_frame_does_not_false_reject() {
        // #23 regression: a 32 MiB Snapshot coalesced with Output([42]) must decode cleanly.
        let mut wire = Frame::Snapshot(vec![b'x'; MAX_FRAME_LEN]).encode().unwrap();
        wire.extend_from_slice(&Frame::Output(vec![42]).encode().unwrap());

        let mut cursor = Cursor::new(wire);
        let mut reader = FrameReader::new();
        let mut decoded = Vec::new();
        loop {
            match reader.read_from(&mut cursor).unwrap() {
                ReadStatus::Eof => break,
                ReadStatus::Progress | ReadStatus::WouldBlock => {
                    while let Some(f) = reader.next_frame().unwrap() {
                        decoded.push(f);
                    }
                }
            }
        }
        assert_eq!(decoded.len(), 2);
        match &decoded[0] {
            Frame::Snapshot(b) => assert_eq!(b.len(), MAX_FRAME_LEN),
            other => panic!("expected Snapshot, got {other:?}"),
        }
        assert_eq!(decoded[1], Frame::Output(vec![42]));
    }

    #[test]
    fn write_queue_enforces_cap_and_partial_writes() {
        struct ShortWriter {
            max_per_write: usize,
            out: Vec<u8>,
            would_block_next: bool,
        }
        impl Write for ShortWriter {
            fn write(&mut self, buf: &[u8]) -> io::Result<usize> {
                if self.would_block_next {
                    self.would_block_next = false;
                    return Err(io::Error::from(io::ErrorKind::WouldBlock));
                }
                let n = buf.len().min(self.max_per_write);
                self.out.extend_from_slice(&buf[..n]);
                self.would_block_next = true;
                Ok(n)
            }
            fn flush(&mut self) -> io::Result<()> {
                Ok(())
            }
        }

        let mut q = WriteQueue::new(64);
        q.push_frame(&Frame::Output(vec![b'a'; 30])).unwrap();
        assert!(matches!(
            q.push_frame(&Frame::Output(vec![b'b'; 40])),
            Err(ProtoOrOverflow::Overflow(_))
        ));

        let mut writer = ShortWriter {
            max_per_write: 7,
            out: Vec::new(),
            would_block_next: false,
        };
        while !q.flush_to(&mut writer).unwrap() {}
        assert!(q.is_empty());

        let mut reader = FrameReader::new();
        reader.push_bytes(&writer.out);
        assert_eq!(
            reader.next_frame().unwrap(),
            Some(Frame::Output(vec![b'a'; 30]))
        );
    }
}
