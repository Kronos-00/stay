//! Interactive client, detach key filter (including Kitty keyboard protocol),
//! control subcommands (`list`, `detach`, `kill`), and outer terminal restoration.

use std::io::{self, Read, Write};
use std::os::fd::{AsRawFd, BorrowedFd, RawFd};
use std::os::unix::net::UnixStream;
use std::path::Path;
use std::sync::atomic::{AtomicI32, Ordering};
use std::sync::Arc;
use std::time::{Duration, Instant, SystemTime, UNIX_EPOCH};

use polling::{Event, Events, Poller};
use stay_vt::{DetachCleanupState, ScrollbackLimit, ShadowTerminal};
use thiserror::Error;

use crate::cli::{self, DetachKey};
use crate::daemon::{self, DaemonConfig, DaemonError, SpawnOutcome};
use crate::proto::{
    self, DetachReason, Frame, FrameReader, ProtoError, ReadStatus, SessionStatus, WriteQueue,
    MAX_CLIENT_QUEUE_BYTES, PROTOCOL_VERSION,
};
use crate::pty::{self, TerminalGuard};
use crate::runtime::{self, ProbeStatus, RuntimeError};

const KEY_SOCK: usize = 1;
const KEY_STDIN: usize = 2;
const KEY_SIG: usize = 3;

const STATUS_TIMEOUT: Duration = Duration::from_millis(500);
const CONTROL_TIMEOUT: Duration = Duration::from_secs(2);
const KILL_WAIT_TIMEOUT: Duration = Duration::from_secs(8);
const CONCURRENT_START_WAIT: Duration = Duration::from_secs(3);
const KITTY_PREFIX_FLUSH_TIMEOUT: Duration = Duration::from_millis(25);

#[derive(Debug, Error)]
pub enum ClientError {
    #[error("{0}")]
    Message(String),

    #[error("runtime error: {0}")]
    Runtime(#[from] RuntimeError),

    #[error("daemon error: {0}")]
    Daemon(#[from] DaemonError),

    #[error("protocol error: {0}")]
    Proto(#[from] ProtoError),

    #[error("PTY/terminal error: {0}")]
    Pty(#[from] pty::PtyError),

    #[error("I/O error: {0}")]
    Io(#[from] io::Error),
}

/// Stateful detach hotkey filter.
/// - Zero buffering when `DetachKey::None` or when Kitty keyboard mode is inactive.
/// - Recognizes raw control byte (e.g. `0x1c`) and, when Kitty keyboard mode is active,
///   Kitty CSI-u encoding (e.g. `\x1b[92;5u`, `\x1b[92;5:1u`).
#[derive(Debug)]
pub struct DetachFilter {
    key: DetachKey,
    pending: Vec<u8>,
    pending_since: Option<Instant>,
}

#[derive(Debug, PartialEq, Eq)]
pub struct FilterOutput {
    pub forward: Vec<u8>,
    pub detached: bool,
}

impl DetachFilter {
    pub fn new(key: DetachKey) -> Self {
        Self {
            key,
            pending: Vec::new(),
            pending_since: None,
        }
    }

    pub fn has_pending(&self) -> bool {
        !self.pending.is_empty()
    }

    pub fn pending_deadline(&self) -> Option<Instant> {
        self.pending_since.map(|t| t + KITTY_PREFIX_FLUSH_TIMEOUT)
    }

    pub fn flush_pending(&mut self) -> Vec<u8> {
        self.pending_since = None;
        std::mem::take(&mut self.pending)
    }

    pub fn feed(&mut self, input: &[u8], kitty_active: bool) -> FilterOutput {
        let DetachKey::Ctrl { byte, codepoint } = self.key else {
            return FilterOutput {
                forward: input.to_vec(),
                detached: false,
            };
        };

        if !kitty_active {
            let mut forward = self.flush_pending();
            if let Some(pos) = input.iter().position(|&b| b == byte) {
                forward.extend_from_slice(&input[..pos]);
                return FilterOutput {
                    forward,
                    detached: true,
                };
            }
            forward.extend_from_slice(input);
            return FilterOutput {
                forward,
                detached: false,
            };
        }

        // Kitty keyboard active: combine any pending prefix with new input.
        let mut combined = std::mem::take(&mut self.pending);
        self.pending_since = None;
        combined.extend_from_slice(input);

        let mut forward = Vec::with_capacity(combined.len());
        let mut i = 0;
        while i < combined.len() {
            if combined[i] == byte {
                return FilterOutput {
                    forward,
                    detached: true,
                };
            }
            if combined[i] == 0x1b {
                match match_kitty_ctrl_key(&combined[i..], codepoint) {
                    KittyMatch::Matched(_len) => {
                        return FilterOutput {
                            forward,
                            detached: true,
                        };
                    }
                    KittyMatch::PartialPrefix => {
                        self.pending.extend_from_slice(&combined[i..]);
                        self.pending_since = Some(Instant::now());
                        return FilterOutput {
                            forward,
                            detached: false,
                        };
                    }
                    KittyMatch::NoMatch => {
                        forward.push(combined[i]);
                        i += 1;
                        continue;
                    }
                }
            }
            forward.push(combined[i]);
            i += 1;
        }

        FilterOutput {
            forward,
            detached: false,
        }
    }
}

#[derive(Debug, PartialEq, Eq)]
enum KittyMatch {
    Matched(usize),
    PartialPrefix,
    NoMatch,
}

/// Match Kitty keyboard protocol CSI-u encoding for `Ctrl + <target_cp>`:
/// `\x1b[<cp>[:<alt>...];<mod>[:<event>]u`
/// where `(mod - 1) & 0x0f == 4` (pure Ctrl ignoring CapsLock/NumLock bits)
/// and `<event>` is absent or `1` (press).
fn match_kitty_ctrl_key(slice: &[u8], target_cp: u32) -> KittyMatch {
    if slice.is_empty() || slice[0] != 0x1b {
        return KittyMatch::NoMatch;
    }
    if slice.len() == 1 {
        return KittyMatch::PartialPrefix;
    }
    if slice[1] != b'[' {
        return KittyMatch::NoMatch;
    }
    if slice.len() == 2 {
        return KittyMatch::PartialPrefix;
    }

    // Parse CSI parameters up to 'u' (cap scan length to 24 bytes).
    let max_scan = slice.len().min(24);
    let mut pos = 2;
    let mut saw_u = false;
    while pos < max_scan {
        let b = slice[pos];
        if b == b'u' {
            saw_u = true;
            pos += 1;
            break;
        }
        if b.is_ascii_digit() || b == b';' || b == b':' {
            pos += 1;
            continue;
        }
        return KittyMatch::NoMatch;
    }

    if !saw_u {
        if pos >= 24 {
            return KittyMatch::NoMatch;
        }
        // Validate partial prefix against target codepoint so non-matching CSI sequences flush early.
        let params = &slice[2..pos];
        if !could_be_kitty_prefix(params, target_cp) {
            return KittyMatch::NoMatch;
        }
        return KittyMatch::PartialPrefix;
    }

    let params_str = match std::str::from_utf8(&slice[2..pos - 1]) {
        Ok(s) => s,
        Err(_) => return KittyMatch::NoMatch,
    };

    let Some((key_field, mod_field)) = params_str.split_once(';') else {
        return KittyMatch::NoMatch;
    };
    if mod_field.contains(';') {
        return KittyMatch::NoMatch;
    }

    let cp_str = key_field.split(':').next().unwrap_or("");
    let Ok(cp) = cp_str.parse::<u32>() else {
        return KittyMatch::NoMatch;
    };
    if cp != target_cp {
        return KittyMatch::NoMatch;
    }

    let mut mod_parts = mod_field.split(':');
    let Ok(mod_val) = mod_parts.next().unwrap_or("").parse::<u32>() else {
        return KittyMatch::NoMatch;
    };
    if let Some(ev_str) = mod_parts.next() {
        if ev_str != "1" {
            return KittyMatch::NoMatch;
        }
    }
    if mod_parts.next().is_some() {
        return KittyMatch::NoMatch;
    }

    // Kitty modifier bits are encoded as `1 + bitmask`: Shift=1, Alt=2, Ctrl=4, Super=8.
    // Ignore CapsLock (64) and NumLock (128) bits.
    let bits = mod_val.saturating_sub(1);
    if (bits & 0x0f) == 4 {
        KittyMatch::Matched(pos)
    } else {
        KittyMatch::NoMatch
    }
}

fn could_be_kitty_prefix(params: &[u8], target_cp: u32) -> bool {
    let Ok(s) = std::str::from_utf8(params) else {
        return false;
    };
    let target_str = target_cp.to_string();
    let cp_prefix = s.split(|c| c == ':' || c == ';').next().unwrap_or("");
    if s.contains(':') || s.contains(';') {
        cp_prefix == target_str
    } else {
        target_str.starts_with(cp_prefix)
    }
}

/// Create or attach to a session (`stay <name>` or `stay <name> -- <cmd...>`).
pub fn cmd_create_or_attach(
    runtime_dir: &Path,
    name: &str,
    command: &[String],
    scrollback: ScrollbackLimit,
    detach_key: DetachKey,
    allow_nested: bool,
) -> Result<i32, ClientError> {
    runtime::validate_session_name(name)?;
    check_nested_env(name, allow_nested)?;

    let stream = match runtime::probe_session(runtime_dir, name)? {
        ProbeStatus::Alive(stream) => {
            if !command.is_empty() {
                return Err(ClientError::Message(format!(
                    "session '{name}' already exists; cannot run a new command in an existing session (use 'stay {name}' to attach)"
                )));
            }
            stream
        }
        ProbeStatus::StartingOrBusy => {
            if !command.is_empty() {
                return Err(ClientError::Message(format!(
                    "session '{name}' is already starting; cannot run a new command"
                )));
            }
            daemon::wait_for_daemon_socket(runtime_dir, name, CONCURRENT_START_WAIT)?
        }
        ProbeStatus::NotFound | ProbeStatus::CleanedStale => {
            let (cols, rows, pixel_w, pixel_h) = current_stdio_winsize();
            let cfg = DaemonConfig {
                runtime_dir: runtime_dir.to_path_buf(),
                name: name.to_string(),
                cols,
                rows,
                pixel_w,
                pixel_h,
                scrollback,
                command: command.to_vec(),
                readiness_fd: None,
            };
            match daemon::spawn_daemon(&cfg)? {
                SpawnOutcome::Started => {
                    daemon::wait_for_daemon_socket(runtime_dir, name, CONCURRENT_START_WAIT)?
                }
                SpawnOutcome::AlreadyLocked => {
                    if !command.is_empty() {
                        return Err(ClientError::Message(format!(
                            "session '{name}' already exists; cannot run a new command"
                        )));
                    }
                    daemon::wait_for_daemon_socket(runtime_dir, name, CONCURRENT_START_WAIT)?
                }
            }
        }
    };

    attach_session(stream, name, detach_key)
}

/// Strictly create a new session (`stay new <name> [-- <cmd...>]`).
pub fn cmd_new(
    runtime_dir: &Path,
    name: &str,
    command: &[String],
    scrollback: ScrollbackLimit,
    detach_key: DetachKey,
    allow_nested: bool,
) -> Result<i32, ClientError> {
    runtime::validate_session_name(name)?;
    check_nested_env(name, allow_nested)?;

    match runtime::probe_session(runtime_dir, name)? {
        ProbeStatus::Alive(_) | ProbeStatus::StartingOrBusy => {
            return Err(ClientError::Message(format!(
                "session '{name}' already exists"
            )));
        }
        ProbeStatus::NotFound | ProbeStatus::CleanedStale => {}
    }

    let (cols, rows, pixel_w, pixel_h) = current_stdio_winsize();
    let cfg = DaemonConfig {
        runtime_dir: runtime_dir.to_path_buf(),
        name: name.to_string(),
        cols,
        rows,
        pixel_w,
        pixel_h,
        scrollback,
        command: command.to_vec(),
        readiness_fd: None,
    };
    match daemon::spawn_daemon(&cfg)? {
        SpawnOutcome::Started => {
            let stream = daemon::wait_for_daemon_socket(runtime_dir, name, CONCURRENT_START_WAIT)?;
            attach_session(stream, name, detach_key)
        }
        SpawnOutcome::AlreadyLocked => Err(ClientError::Message(format!(
            "session '{name}' already exists"
        ))),
    }
}

/// Strictly attach to an existing session (`stay attach <name>`).
pub fn cmd_attach(
    runtime_dir: &Path,
    name: &str,
    detach_key: DetachKey,
    allow_nested: bool,
) -> Result<i32, ClientError> {
    runtime::validate_session_name(name)?;
    check_nested_env(name, allow_nested)?;

    let stream = match runtime::probe_session(runtime_dir, name)? {
        ProbeStatus::Alive(s) => s,
        ProbeStatus::StartingOrBusy => {
            daemon::wait_for_daemon_socket(runtime_dir, name, CONCURRENT_START_WAIT)?
        }
        ProbeStatus::NotFound | ProbeStatus::CleanedStale => {
            return Err(ClientError::Message(format!(
                "session '{name}' does not exist"
            )));
        }
    };
    attach_session(stream, name, detach_key)
}

/// List active sessions (`stay list` / `stay ls`) with per-session 500ms timeout
/// and automatic race-free stale cleanup.
pub fn cmd_list(runtime_dir: &Path) -> Result<i32, ClientError> {
    let names = runtime::list_session_names(runtime_dir)?;
    let mut rows: Vec<ListRow> = Vec::new();
    let now = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|d| d.as_secs())
        .unwrap_or(0);

    for name in names {
        match runtime::probe_session(runtime_dir, &name)? {
            ProbeStatus::Alive(mut stream) => {
                let _ = stream.set_read_timeout(Some(STATUS_TIMEOUT));
                let _ = stream.set_write_timeout(Some(STATUS_TIMEOUT));
                match query_status(&mut stream) {
                    Ok(status) => rows.push(ListRow::from_status(status, now)),
                    Err(e) => {
                        rows.push(ListRow {
                            name,
                            status: format!("error ({e})"),
                            pid: "-".to_string(),
                            size: "-".to_string(),
                            uptime: "-".to_string(),
                            history: "-".to_string(),
                            command: "-".to_string(),
                        });
                    }
                }
            }
            ProbeStatus::StartingOrBusy => {
                rows.push(ListRow {
                    name,
                    status: "starting".to_string(),
                    pid: "-".to_string(),
                    size: "-".to_string(),
                    uptime: "-".to_string(),
                    history: "-".to_string(),
                    command: "-".to_string(),
                });
            }
            ProbeStatus::CleanedStale | ProbeStatus::NotFound => {}
        }
    }

    if rows.is_empty() {
        println!("No active sessions.");
        return Ok(0);
    }

    let table = format_list_table(&rows);
    print!("{table}");
    Ok(0)
}

/// Detach an active client from a session (`stay detach [name]`).
pub fn cmd_detach(runtime_dir: &Path, name: Option<&str>) -> Result<i32, ClientError> {
    let owned_env;
    let target = match name {
        Some(n) => n,
        None => {
            owned_env = std::env::var("STAY_SESSION").unwrap_or_default();
            if owned_env.is_empty() {
                return Err(ClientError::Message(
                    "no session name specified and STAY_SESSION is not set".to_string(),
                ));
            }
            owned_env.as_str()
        }
    };
    runtime::validate_session_name(target)?;

    let mut stream = match runtime::probe_session(runtime_dir, target)? {
        ProbeStatus::Alive(s) => s,
        ProbeStatus::StartingOrBusy => {
            daemon::wait_for_daemon_socket(runtime_dir, target, CONCURRENT_START_WAIT)?
        }
        ProbeStatus::NotFound | ProbeStatus::CleanedStale => {
            return Err(ClientError::Message(format!(
                "session '{target}' does not exist"
            )));
        }
    };

    let _ = stream.set_read_timeout(Some(CONTROL_TIMEOUT));
    let _ = stream.set_write_timeout(Some(CONTROL_TIMEOUT));
    proto::send_frame_blocking(
        &mut stream,
        &Frame::DetachReq {
            version: PROTOCOL_VERSION,
        },
    )?;

    match proto::recv_frame_blocking(&mut stream)? {
        Frame::Detached { .. } => Ok(0),
        Frame::Error(msg) => Err(ClientError::Message(msg)),
        other => Err(ClientError::Message(format!(
            "unexpected response to detach: {other:?}"
        ))),
    }
}

/// Kill a session and wait for daemon confirmation (`stay kill [-f] <name>`).
pub fn cmd_kill(runtime_dir: &Path, name: &str, force: bool) -> Result<i32, ClientError> {
    runtime::validate_session_name(name)?;

    let mut stream = match runtime::probe_session(runtime_dir, name)? {
        ProbeStatus::Alive(s) => s,
        ProbeStatus::StartingOrBusy => {
            daemon::wait_for_daemon_socket(runtime_dir, name, CONCURRENT_START_WAIT)?
        }
        ProbeStatus::NotFound | ProbeStatus::CleanedStale => {
            return Err(ClientError::Message(format!(
                "session '{name}' does not exist"
            )));
        }
    };

    let _ = stream.set_write_timeout(Some(CONTROL_TIMEOUT));
    let _ = stream.set_read_timeout(Some(KILL_WAIT_TIMEOUT));
    proto::send_frame_blocking(
        &mut stream,
        &Frame::KillReq {
            version: PROTOCOL_VERSION,
            force,
        },
    )?;

    match proto::recv_frame_blocking(&mut stream) {
        Ok(Frame::SessionExited { .. }) | Err(ProtoError::UnexpectedEof) => Ok(0),
        Ok(Frame::Error(msg)) => Err(ClientError::Message(msg)),
        Ok(other) => Err(ClientError::Message(format!(
            "unexpected response to kill: {other:?}"
        ))),
        Err(e) => Err(ClientError::Proto(e)),
    }
}

fn check_nested_env(target_name: &str, allow_nested: bool) -> Result<(), ClientError> {
    let cur = std::env::var("STAY_SESSION").ok();
    cli::check_nested_session(target_name, cur.as_deref(), allow_nested)
        .map_err(ClientError::Message)
}

fn query_status(stream: &mut UnixStream) -> Result<SessionStatus, ClientError> {
    proto::send_frame_blocking(
        stream,
        &Frame::StatusReq {
            version: PROTOCOL_VERSION,
        },
    )?;
    match proto::recv_frame_blocking(stream)? {
        Frame::StatusResp(st) => Ok(st),
        Frame::Error(msg) => Err(ClientError::Message(msg)),
        other => Err(ClientError::Message(format!(
            "unexpected status response: {other:?}"
        ))),
    }
}

fn current_stdio_winsize() -> (u16, u16, u16, u16) {
    let stdin = io::stdin();
    let stdout = io::stdout();
    pty::get_terminal_winsize(&stdin)
        .or_else(|| pty::get_terminal_winsize(&stdout))
        .unwrap_or((pty::DEFAULT_COLS, pty::DEFAULT_ROWS, 0, 0))
}

enum LoopExit {
    Detached(DetachReason),
    SessionExited {
        exit_code: Option<i32>,
        signal: Option<i32>,
    },
    Signal(i32),
    ServerError(String),
    Disconnected,
}

/// Interactive terminal attach loop.
/// Never sets `O_NONBLOCK` on inherited stdin/stdout FDs so parent shell terminal flags are untouched.
pub fn attach_session(
    mut stream: UnixStream,
    name: &str,
    detach_key: DetachKey,
) -> Result<i32, ClientError> {
    let stdin_fd: RawFd = io::stdin().as_raw_fd();
    let stdout_fd: RawFd = io::stdout().as_raw_fd();
    let stdin_borrowed = unsafe { BorrowedFd::borrow_raw(stdin_fd) };
    let stdout_borrowed = unsafe { BorrowedFd::borrow_raw(stdout_fd) };
    let stdin_is_tty = rustix::termios::isatty(stdin_borrowed);

    let (init_cols, init_rows, init_pw, init_ph) = pty::get_terminal_winsize(stdin_borrowed)
        .or_else(|| pty::get_terminal_winsize(stdout_borrowed))
        .unwrap_or((pty::DEFAULT_COLS, pty::DEFAULT_ROWS, 0, 0));

    let mut term_guard = if stdin_is_tty {
        Some(TerminalGuard::enter_raw(stdin_fd, stdout_fd)?)
    } else {
        None
    };

    stream.set_nonblocking(true)?;

    // Self-pipe for SIGWINCH / SIGTERM / SIGINT / SIGHUP.
    let (mut sig_read, sig_write) = UnixStream::pair()?;
    sig_read.set_nonblocking(true)?;
    sig_write.set_nonblocking(true)?;

    let winch_flag = Arc::new(std::sync::atomic::AtomicBool::new(false));
    let term_sig = Arc::new(AtomicI32::new(0));

    let winch_flag_id =
        signal_hook::flag::register(libc::SIGWINCH, Arc::clone(&winch_flag))?;

    let term_sig_term = Arc::clone(&term_sig);
    let term_sig_int = Arc::clone(&term_sig);
    let term_sig_hup = Arc::clone(&term_sig);
    let sig_term_hook = unsafe {
        signal_hook::low_level::register(libc::SIGTERM, move || {
            term_sig_term.store(libc::SIGTERM, Ordering::SeqCst);
        })?
    };
    let sig_int_hook = unsafe {
        signal_hook::low_level::register(libc::SIGINT, move || {
            term_sig_int.store(libc::SIGINT, Ordering::SeqCst);
        })?
    };
    let sig_hup_hook = unsafe {
        signal_hook::low_level::register(libc::SIGHUP, move || {
            term_sig_hup.store(libc::SIGHUP, Ordering::SeqCst);
        })?
    };

    let pipe_winch_id =
        signal_hook::low_level::pipe::register(libc::SIGWINCH, sig_write.try_clone()?)?;
    let pipe_term_id =
        signal_hook::low_level::pipe::register(libc::SIGTERM, sig_write.try_clone()?)?;
    let pipe_int_id =
        signal_hook::low_level::pipe::register(libc::SIGINT, sig_write.try_clone()?)?;
    let pipe_hup_id = signal_hook::low_level::pipe::register(libc::SIGHUP, sig_write)?;

    let mut write_queue = WriteQueue::new(MAX_CLIENT_QUEUE_BYTES);
    write_queue.push_priority_frame(&Frame::Attach {
        version: PROTOCOL_VERSION,
        cols: init_cols,
        rows: init_rows,
        pixel_w: init_pw,
        pixel_h: init_ph,
    })?;
    let _ = write_queue.flush_to(&mut stream);

    let poller = Poller::new()?;
    let mut stdin_registered = true;
    unsafe {
        poller.add(
            &stream,
            Event::new(KEY_SOCK, true, !write_queue.is_empty()),
        )?;
        poller.add(&sig_read, Event::readable(KEY_SIG))?;
        if poller.add(&stdin_borrowed, Event::readable(KEY_STDIN)).is_err() {
            // e.g. stdin is /dev/null or regular file where epoll returns EPERM.
            stdin_registered = false;
        }
    }

    let mut reader = FrameReader::new();
    let mut filter = DetachFilter::new(detach_key);
    let mut last_mode: Option<DetachCleanupState> = None;
    let mut events = Events::new();
    let mut detach_sent = false;
    let mut detach_deadline: Option<Instant> = None;

    let exit_reason = loop {
        let now = Instant::now();
        let timeout = match (filter.pending_deadline(), detach_deadline) {
            (Some(a), Some(b)) => Some(a.min(b).saturating_duration_since(now)),
            (Some(a), None) => Some(a.saturating_duration_since(now)),
            (None, Some(b)) => Some(b.saturating_duration_since(now)),
            (None, None) => None,
        };

        events.clear();
        match poller.wait(&mut events, timeout) {
            Ok(_) => {}
            Err(e) if e.kind() == io::ErrorKind::Interrupted => continue,
            Err(_) => break LoopExit::Disconnected,
        }

        // Flush expired Kitty ESC prefix if timer elapsed.
        if let Some(dl) = filter.pending_deadline() {
            if Instant::now() >= dl {
                let flushed = filter.flush_pending();
                if !flushed.is_empty() && !detach_sent {
                    let _ = write_queue.push_frame(&Frame::Input(flushed));
                    let _ = write_queue.flush_to(&mut stream);
                }
            }
        }

        if let Some(dl) = detach_deadline {
            if Instant::now() >= dl {
                break LoopExit::Detached(DetachReason::Manual);
            }
        }

        let mut finished: Option<LoopExit> = None;
        let mut sock_rearm = false;
        let mut stdin_rearm = false;
        let mut sig_rearm = false;

        for ev in events.iter() {
            match ev.key {
                KEY_SIG => {
                    sig_rearm = true;
                    let mut sbuf = [0u8; 128];
                    loop {
                        match sig_read.read(&mut sbuf) {
                            Ok(0) => break,
                            Ok(_) => {}
                            Err(e) if e.kind() == io::ErrorKind::WouldBlock => break,
                            Err(e) if e.kind() == io::ErrorKind::Interrupted => continue,
                            Err(_) => break,
                        }
                    }

                    let sig = term_sig.swap(0, Ordering::SeqCst);
                    if sig != 0 {
                        finished = Some(LoopExit::Signal(sig));
                        break;
                    }

                    if winch_flag.swap(false, Ordering::SeqCst) && !detach_sent {
                        if let Some((cols, rows, pw, ph)) = pty::get_terminal_winsize(stdin_borrowed)
                            .or_else(|| pty::get_terminal_winsize(stdout_borrowed))
                        {
                            if cols > 0 && rows > 0 {
                                let _ = write_queue.push_priority_frame(&Frame::Resize {
                                    cols,
                                    rows,
                                    pixel_w: pw,
                                    pixel_h: ph,
                                });
                                let _ = write_queue.flush_to(&mut stream);
                                sock_rearm = true;
                            }
                        }
                    }
                }
                KEY_STDIN => {
                    stdin_rearm = true;
                    let mut buf = [0u8; 4096];
                    let rc = unsafe { libc::read(stdin_fd, buf.as_mut_ptr().cast(), buf.len()) };
                    if rc > 0 {
                        if !detach_sent {
                            let kitty_active = last_mode
                                .map(|m| m.kitty_keyboard_depth > 0)
                                .unwrap_or(false);
                            let out = filter.feed(&buf[..rc as usize], kitty_active);
                            if !out.forward.is_empty() {
                                let _ = write_queue.push_frame(&Frame::Input(out.forward));
                                let _ = write_queue.flush_to(&mut stream);
                                sock_rearm = true;
                            }
                            if out.detached {
                                detach_sent = true;
                                detach_deadline = Some(Instant::now() + Duration::from_millis(500));
                                let _ = write_queue.push_priority_frame(&Frame::DetachReq {
                                    version: PROTOCOL_VERSION,
                                });
                                let _ = write_queue.flush_to(&mut stream);
                                sock_rearm = true;
                            }
                        }
                    } else if rc == 0 {
                        // Stdin closed.
                        if stdin_is_tty {
                            // Controlling terminal hung up -> detach cleanly without killing daemon.
                            finished = Some(LoopExit::Detached(DetachReason::Manual));
                            break;
                        } else {
                            // Non-TTY test pipe EOF: deregister stdin, continue streaming output.
                            stdin_registered = false;
                            stdin_rearm = false;
                            let _ = poller.delete(&stdin_borrowed);
                        }
                    } else {
                        let err = io::Error::last_os_error();
                        if err.kind() != io::ErrorKind::Interrupted
                            && err.kind() != io::ErrorKind::WouldBlock
                        {
                            finished = Some(LoopExit::Detached(DetachReason::Manual));
                            break;
                        }
                    }
                }
                KEY_SOCK => {
                    sock_rearm = true;
                    if ev.writable {
                        if write_queue.flush_to(&mut stream).is_err() {
                            finished = Some(LoopExit::Disconnected);
                            break;
                        }
                    }
                    if ev.readable {
                        match reader.read_from(&mut stream) {
                            Ok(ReadStatus::Eof) => {
                                // Drain any buffered frames before reporting disconnect.
                                while let Ok(Some(frame)) = reader.next_frame() {
                                    if let Some(ex) = apply_server_frame(
                                        frame,
                                        stdout_fd,
                                        &mut last_mode,
                                        &mut term_guard,
                                    ) {
                                        finished = Some(ex);
                                        break;
                                    }
                                }
                                if finished.is_none() {
                                    finished = Some(if detach_sent {
                                        LoopExit::Detached(DetachReason::Manual)
                                    } else {
                                        LoopExit::Disconnected
                                    });
                                }
                                break;
                            }
                            Ok(ReadStatus::Progress | ReadStatus::WouldBlock) => loop {
                                match reader.next_frame() {
                                    Ok(Some(frame)) => {
                                        if let Some(ex) = apply_server_frame(
                                            frame,
                                            stdout_fd,
                                            &mut last_mode,
                                            &mut term_guard,
                                        ) {
                                            finished = Some(ex);
                                            break;
                                        }
                                    }
                                    Ok(None) => break,
                                    Err(e) => {
                                        finished = Some(LoopExit::ServerError(e.to_string()));
                                        break;
                                    }
                                }
                            },
                            Err(e) => {
                                finished = Some(LoopExit::ServerError(e.to_string()));
                                break;
                            }
                        }
                    }
                }
                _ => {}
            }
            if finished.is_some() {
                break;
            }
        }

        if let Some(ex) = finished {
            break ex;
        }

        if sock_rearm {
            let _ = poller.modify(
                &stream,
                Event::new(KEY_SOCK, true, !write_queue.is_empty()),
            );
        }
        if stdin_rearm && stdin_registered {
            let _ = poller.modify(&stdin_borrowed, Event::readable(KEY_STDIN));
        }
        if sig_rearm {
            let _ = poller.modify(&sig_read, Event::readable(KEY_SIG));
        }
    };

    // Unregister poll sources and signals BEFORE dropping handles.
    let _ = poller.delete(&stream);
    let _ = poller.delete(&sig_read);
    if stdin_registered {
        let _ = poller.delete(&stdin_borrowed);
    }

    signal_hook::low_level::unregister(pipe_winch_id);
    signal_hook::low_level::unregister(pipe_term_id);
    signal_hook::low_level::unregister(pipe_int_id);
    signal_hook::low_level::unregister(pipe_hup_id);
    signal_hook::low_level::unregister(winch_flag_id);
    signal_hook::low_level::unregister(sig_term_hook);
    signal_hook::low_level::unregister(sig_int_hook);
    signal_hook::low_level::unregister(sig_hup_hook);

    // Restore outer terminal termios & emit safe detach cleanup sequence.
    if let Some(ref mut guard) = term_guard {
        guard.restore_and_cleanup();
    } else if rustix::termios::isatty(stdout_borrowed) {
        let cleanup = ShadowTerminal::render_detach_cleanup(last_mode);
        pty::write_all_raw_fd(stdout_fd, &cleanup);
    }

    match exit_reason {
        LoopExit::Detached(DetachReason::Manual) => {
            let _ = writeln!(io::stderr(), "\r\n[stay] detached from '{name}'");
            Ok(0)
        }
        LoopExit::Detached(DetachReason::Takeover) => {
            let _ = writeln!(
                io::stderr(),
                "\r\n[stay] detached from '{name}' (taken over by another client)"
            );
            Ok(0)
        }
        LoopExit::Detached(DetachReason::RemoteDetach) => {
            let _ = writeln!(io::stderr(), "\r\n[stay] detached from '{name}'");
            Ok(0)
        }
        LoopExit::SessionExited { exit_code, signal } => {
            let code = exit_code.unwrap_or_else(|| signal.map(|s| 128 + s).unwrap_or(0));
            Ok(code)
        }
        LoopExit::Signal(sig) => Ok(128 + sig),
        LoopExit::ServerError(msg) => Err(ClientError::Message(msg)),
        LoopExit::Disconnected => {
            let _ = writeln!(io::stderr(), "\r\n[stay] connection to '{name}' closed");
            Ok(1)
        }
    }
}

fn apply_server_frame(
    frame: Frame,
    stdout_fd: RawFd,
    last_mode: &mut Option<DetachCleanupState>,
    term_guard: &mut Option<TerminalGuard>,
) -> Option<LoopExit> {
    match frame {
        Frame::Snapshot(bytes) | Frame::Output(bytes) => {
            if !bytes.is_empty() {
                pty::write_all_raw_fd(stdout_fd, &bytes);
            }
            None
        }
        Frame::ModeState(state) => {
            *last_mode = Some(state);
            if let Some(ref mut guard) = term_guard {
                guard.update_mode_state(state);
            }
            None
        }
        Frame::Detached { reason } => Some(LoopExit::Detached(reason)),
        Frame::SessionExited { exit_code, signal } => {
            Some(LoopExit::SessionExited { exit_code, signal })
        }
        Frame::Error(msg) => Some(LoopExit::ServerError(msg)),
        _ => None,
    }
}

struct ListRow {
    name: String,
    status: String,
    pid: String,
    size: String,
    uptime: String,
    history: String,
    command: String,
}

impl ListRow {
    fn from_status(st: SessionStatus, now_secs: u64) -> Self {
        let elapsed = now_secs.saturating_sub(st.created_at);
        let cmd = if st.command.is_empty() {
            "-".to_string()
        } else {
            st.command.join(" ")
        };
        Self {
            name: st.name,
            status: if st.attached {
                "attached".to_string()
            } else {
                "detached".to_string()
            },
            pid: st.child_pid.to_string(),
            size: format!("{}x{}", st.cols, st.rows),
            uptime: format_duration(elapsed),
            history: format!("{}/{}", st.history_lines, st.max_history_lines),
            command: cmd,
        }
    }
}

fn format_duration(secs: u64) -> String {
    if secs < 60 {
        format!("{secs}s")
    } else if secs < 3600 {
        format!("{}m{}s", secs / 60, secs % 60)
    } else if secs < 86400 {
        format!("{}h{}m", secs / 3600, (secs % 3600) / 60)
    } else {
        format!("{}d{}h", secs / 86400, (secs % 86400) / 3600)
    }
}

fn format_list_table(rows: &[ListRow]) -> String {
    let headers = ["NAME", "STATUS", "PID", "SIZE", "UPTIME", "HISTORY", "COMMAND"];
    let mut widths = headers.map(|h| h.len());
    for r in rows {
        widths[0] = widths[0].max(r.name.len());
        widths[1] = widths[1].max(r.status.len());
        widths[2] = widths[2].max(r.pid.len());
        widths[3] = widths[3].max(r.size.len());
        widths[4] = widths[4].max(r.uptime.len());
        widths[5] = widths[5].max(r.history.len());
    }

    let mut out = String::new();
    out.push_str(&format!(
        "{:<w0$}  {:<w1$}  {:<w2$}  {:<w3$}  {:<w4$}  {:<w5$}  {}\n",
        headers[0],
        headers[1],
        headers[2],
        headers[3],
        headers[4],
        headers[5],
        headers[6],
        w0 = widths[0],
        w1 = widths[1],
        w2 = widths[2],
        w3 = widths[3],
        w4 = widths[4],
        w5 = widths[5],
    ));
    for r in rows {
        out.push_str(&format!(
            "{:<w0$}  {:<w1$}  {:<w2$}  {:<w3$}  {:<w4$}  {:<w5$}  {}\n",
            r.name,
            r.status,
            r.pid,
            r.size,
            r.uptime,
            r.history,
            r.command,
            w0 = widths[0],
            w1 = widths[1],
            w2 = widths[2],
            w3 = widths[3],
            w4 = widths[4],
            w5 = widths[5],
        ));
    }
    out
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn detach_filter_passthrough_and_single_byte() {
        let mut f = DetachFilter::new(DetachKey::default());
        let out = f.feed(b"hello \x1b[A\xe4\xb8\xad\xe6\x96\x87", false);
        assert!(!out.detached);
        assert_eq!(out.forward, b"hello \x1b[A\xe4\xb8\xad\xe6\x96\x87");
        assert!(!f.has_pending());

        let out = f.feed(b"abc\x1cdef", false);
        assert!(out.detached);
        assert_eq!(out.forward, b"abc");
    }

    #[test]
    fn detach_filter_none_never_intercepts() {
        let mut f = DetachFilter::new(DetachKey::None);
        let out = f.feed(b"\x1c\x1b[92;5u", true);
        assert!(!out.detached);
        assert_eq!(out.forward, b"\x1c\x1b[92;5u");
    }

    #[test]
    fn detach_filter_kitty_encoding_complete_and_fragmented() {
        let mut f = DetachFilter::new(DetachKey::default());
        // Full Kitty Ctrl+\ sequence
        let out = f.feed(b"hi\x1b[92;5u", true);
        assert!(out.detached);
        assert_eq!(out.forward, b"hi");

        // Fragmented Kitty Ctrl+\ sequence with press event type `:1`
        let mut f2 = DetachFilter::new(DetachKey::default());
        let p1 = f2.feed(b"xy\x1b[92;", true);
        assert!(!p1.detached);
        assert_eq!(p1.forward, b"xy");
        assert!(f2.has_pending());
        let p2 = f2.feed(b"5:1u", true);
        assert!(p2.detached);
        assert!(p2.forward.is_empty());

        // Non-matching Kitty sequence (e.g. Ctrl+C = 99;5u) passes through transparently
        let mut f3 = DetachFilter::new(DetachKey::default());
        let out3 = f3.feed(b"\x1b[99;5u", true);
        assert!(!out3.detached);
        assert_eq!(out3.forward, b"\x1b[99;5u");
        assert!(!f3.has_pending());

        // Arrow key passes through transparently even in Kitty mode
        let out4 = f3.feed(b"\x1b[A", true);
        assert!(!out4.detached);
        assert_eq!(out4.forward, b"\x1b[A");
    }
}
