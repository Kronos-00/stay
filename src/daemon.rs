//! Per-session isolated background daemon (`stay __daemon`) and single-threaded `polling` event loop.
//!
//! Hardened per Architecture Blueprint v3 & ADR-001..ADR-004:
//! - Validated `OwnedFd` readiness pipe (`#10`), immediate `O_CLOEXEC` across all daemon FDs (`#7`).
//! - Restores caller's original `umask` in child `pre_exec` (`#8`) & exports `STAY_RUNTIME_DIR` (`#25`).
//! - Guaranteed `poller.delete()` on all exit & error paths (`#9`).
//! - End-to-end input backpressure pausing `active_client` reads at high water (`#12`).
//! - Whole-PGID liveness tracking (`kill(-pgid, 0) != ESRCH`) through 4s grace -> `SIGKILL` (`#13`).
//! - `PROTOCOL_VERSION` validation on all active client versioned frames (`#26`).
//! - Chunked `Snapshot` streaming (`<= 256 KiB` frames) decoupled from 4 MiB live queue (`#28`).
//! - Initial-attach grace hold (up to 5s) when short-lived child exits before creator attaches (`#29`).
//! - Bounded `StatusResp`/`Error` queues (`#32`) and dimension upper bounds (`#35`).

use std::collections::{HashMap, VecDeque};
use std::io::{self, Read, Write};
use std::os::fd::{AsRawFd, FromRawFd, OwnedFd, RawFd};
use std::os::unix::net::{UnixListener, UnixStream};
use std::os::unix::process::CommandExt;
use std::path::{Path, PathBuf};
use std::process::{Command, Stdio};
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::Arc;
use std::time::{Duration, Instant, SystemTime, UNIX_EPOCH};

use polling::{Event, Events, Poller};
use rustix::pipe::{pipe_with, PipeFlags};
use stay_vt::{
    DetachCleanupState, ScrollbackLimit, ShadowTerminal, MAX_TERM_CELLS, MAX_TERM_COLS,
    MAX_TERM_ROWS,
};
use thiserror::Error;

use crate::proto::{
    DetachReason, Frame, FrameReader, ProtoOrOverflow, ReadStatus, SessionStatus, WriteQueue,
    MAX_CLIENT_QUEUE_BYTES, SNAPSHOT_CHUNK_BYTES,
};
use crate::pty::{self, ChildExit};
use crate::runtime::{self, LockMetadata, RuntimeError, SessionLock};

const KEY_LISTENER: usize = 1;
const KEY_PTY: usize = 2;
const KEY_SIGNAL: usize = 3;
const KEY_CLIENT: usize = 4;
const KEY_DYNAMIC_START: usize = 100;

const MAX_PENDING_CONNS: usize = 64;
const PENDING_TIMEOUT: Duration = Duration::from_secs(2);
const DRAIN_TIMEOUT: Duration = Duration::from_millis(500);
const SNAPSHOT_EXIT_FLUSH_TIMEOUT: Duration = Duration::from_secs(3);
const SNAPSHOT_STALL_TIMEOUT: Duration = Duration::from_secs(15);
const INITIAL_ATTACH_GRACE: Duration = Duration::from_secs(5);
const KILL_GRACE_PERIOD: Duration = Duration::from_secs(4);
const SIGKILL_REAP_TIMEOUT: Duration = Duration::from_secs(1);

const PTY_WRITE_HIGH_WATER: usize = 128 * 1024;
const PTY_WRITE_LOW_WATER: usize = 64 * 1024;
const MAX_DETACHED_PTY_REPLY_BUF: usize = 64 * 1024;
const MAX_PTY_READ_PER_TICK: usize = 256 * 1024;
const MAX_PTY_BARRIER_DRAIN: usize = 1024 * 1024;

#[derive(Debug, Error)]
pub enum DaemonError {
    #[error("failed to locate stay executable: {0}")]
    CurrentExe(#[source] io::Error),

    #[error("failed to create daemon readiness pipe: {0}")]
    Pipe(#[source] io::Error),

    #[error("invalid readiness file descriptor {fd}: {reason}")]
    InvalidReadinessFd { fd: RawFd, reason: String },

    #[error("failed to spawn daemon process: {0}")]
    Spawn(#[source] io::Error),

    #[error("daemon failed to start: {0}")]
    StartupFailed(String),

    #[error("runtime error: {0}")]
    Runtime(#[from] RuntimeError),

    #[error("I/O error: {0}")]
    Io(#[from] io::Error),
}

/// Validate an already-owned readiness pipe FD (`#72`): requires `fd >= 3`, open FD,
/// `S_ISFIFO`, writable access mode, and arms `FD_CLOEXEC`.
pub fn validate_readiness_pipe(fd: OwnedFd) -> Result<OwnedFd, DaemonError> {
    validate_readiness_fd_properties(fd.as_raw_fd())?;
    Ok(fd)
}

/// Take exclusive ownership of a readiness pipe FD inherited across `exec` by `stay __daemon`
/// and validate its properties (`#10`, `#72`).
///
/// # Safety
/// The caller MUST guarantee that `raw` is an exclusively owned file descriptor inherited by
/// this process (e.g. via `stay __daemon --readiness-fd <n>`) and is NOT aliased by any other
/// `OwnedFd`, `File`, or handle anywhere in this process.
pub unsafe fn take_inherited_readiness_fd(raw: RawFd) -> Result<OwnedFd, DaemonError> {
    validate_readiness_fd_properties(raw)?;
    Ok(OwnedFd::from_raw_fd(raw))
}

fn validate_readiness_fd_properties(fd: RawFd) -> Result<(), DaemonError> {
    if fd < 3 {
        return Err(DaemonError::InvalidReadinessFd {
            fd,
            reason: "readiness fd must be >= 3".to_string(),
        });
    }

    let fd_flags = unsafe { libc::fcntl(fd, libc::F_GETFD) };
    if fd_flags == -1 {
        return Err(DaemonError::InvalidReadinessFd {
            fd,
            reason: format!("descriptor is not open: {}", io::Error::last_os_error()),
        });
    }

    let mut st: libc::stat = unsafe { std::mem::zeroed() };
    if unsafe { libc::fstat(fd, &mut st) } == -1 {
        return Err(DaemonError::InvalidReadinessFd {
            fd,
            reason: format!("fstat failed: {}", io::Error::last_os_error()),
        });
    }
    if (st.st_mode & libc::S_IFMT) != libc::S_IFIFO {
        return Err(DaemonError::InvalidReadinessFd {
            fd,
            reason: "readiness fd must be a FIFO/pipe".to_string(),
        });
    }

    let status_flags = unsafe { libc::fcntl(fd, libc::F_GETFL) };
    if status_flags == -1 {
        return Err(DaemonError::InvalidReadinessFd {
            fd,
            reason: format!("F_GETFL failed: {}", io::Error::last_os_error()),
        });
    }
    let accmode = status_flags & libc::O_ACCMODE;
    if accmode != libc::O_WRONLY && accmode != libc::O_RDWR {
        return Err(DaemonError::InvalidReadinessFd {
            fd,
            reason: "readiness pipe fd is not writable".to_string(),
        });
    }

    if unsafe { libc::fcntl(fd, libc::F_SETFD, fd_flags | libc::FD_CLOEXEC) } == -1 {
        return Err(DaemonError::InvalidReadinessFd {
            fd,
            reason: format!("failed to set FD_CLOEXEC: {}", io::Error::last_os_error()),
        });
    }

    Ok(())
}

/// Validate terminal dimensions against Architecture v3 upper bounds (`#35`).
/// `0x0` (either dimension zero) is permitted here and treated as a safe no-op by the caller.
pub fn validate_term_dimensions(cols: u16, rows: u16) -> Result<(), String> {
    if cols == 0 || rows == 0 {
        return Ok(());
    }
    let cells = (cols as usize).saturating_mul(rows as usize);
    if cols > MAX_TERM_COLS || rows > MAX_TERM_ROWS || cells > MAX_TERM_CELLS {
        return Err(format!(
            "terminal dimensions {cols}x{rows} ({cells} cells) exceed maximum allowed ({MAX_TERM_COLS}x{MAX_TERM_ROWS}, {MAX_TERM_CELLS} cells)"
        ));
    }
    Ok(())
}

#[derive(Debug)]
pub struct DaemonConfig {
    pub runtime_dir: PathBuf,
    pub name: String,
    pub cols: u16,
    pub rows: u16,
    pub pixel_w: u16,
    pub pixel_h: u16,
    pub scrollback: ScrollbackLimit,
    pub command: Vec<String>,
    pub readiness_fd: Option<OwnedFd>,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum SpawnOutcome {
    /// Daemon initialized, locked, bound socket, and spawned child.
    Started,
    /// Another concurrent `stay` won the `<name>.lock` race; caller should connect to it.
    AlreadyLocked,
}

/// Spawn a detached `stay __daemon` process via `current_exe()` re-exec and wait on the
/// readiness pipe for `"OK\n"`, `"LOCKED\n"`, or `"ERR:<msg>\n"`.
pub fn spawn_daemon(config: &DaemonConfig) -> Result<SpawnOutcome, DaemonError> {
    let exe = std::env::current_exe().map_err(DaemonError::CurrentExe)?;
    let (read_fd, write_fd) =
        pipe_with(PipeFlags::CLOEXEC).map_err(|e| DaemonError::Pipe(io::Error::from(e)))?;
    let write_raw = write_fd.as_raw_fd();

    let mut cmd = Command::new(exe);
    cmd.arg("__daemon")
        .arg("--runtime-dir")
        .arg(&config.runtime_dir)
        .arg("--name")
        .arg(&config.name)
        .arg("--cols")
        .arg(config.cols.to_string())
        .arg("--rows")
        .arg(config.rows.to_string())
        .arg("--pixel-w")
        .arg(config.pixel_w.to_string())
        .arg("--pixel-h")
        .arg(config.pixel_h.to_string())
        .arg("--readiness-fd")
        .arg(write_raw.to_string());

    let scrollback_spec = match config.scrollback {
        ScrollbackLimit::Lines(n) => format!("lines:{n}"),
        ScrollbackLimit::Bytes(b) => format!("bytes:{b}"),
    };
    cmd.arg("--daemon-scrollback").arg(scrollback_spec);

    if !config.command.is_empty() {
        cmd.arg("--");
        for arg in &config.command {
            cmd.arg(arg);
        }
    }

    cmd.stdin(Stdio::null())
        .stdout(Stdio::null())
        .stderr(Stdio::null());

    // SAFETY: pre_exec only calls async-signal-safe POSIX functions.
    unsafe {
        cmd.pre_exec(move || {
            if libc::fcntl(write_raw, libc::F_SETFD, 0) == -1 {
                return Err(io::Error::last_os_error());
            }
            if libc::setsid() == -1 {
                return Err(io::Error::last_os_error());
            }
            libc::signal(libc::SIGHUP, libc::SIG_IGN);
            Ok(())
        });
    }

    let _child = cmd.spawn().map_err(DaemonError::Spawn)?;

    drop(write_fd);

    let mut reader = std::fs::File::from(read_fd);
    let mut msg = String::new();
    let mut buf = [0u8; 4096];
    loop {
        match reader.read(&mut buf) {
            Ok(0) => break,
            Ok(n) => {
                msg.push_str(&String::from_utf8_lossy(&buf[..n]));
                if msg.len() >= 4096 || msg.contains('\n') {
                    break;
                }
            }
            Err(e) if e.kind() == io::ErrorKind::Interrupted => continue,
            Err(e) => return Err(DaemonError::Io(e)),
        }
    }

    let trimmed = msg.trim();
    if trimmed == "OK" {
        Ok(SpawnOutcome::Started)
    } else if trimmed == "LOCKED" {
        Ok(SpawnOutcome::AlreadyLocked)
    } else if let Some(err_msg) = trimmed.strip_prefix("ERR:") {
        Err(DaemonError::StartupFailed(err_msg.to_string()))
    } else if trimmed.is_empty() {
        Err(DaemonError::StartupFailed(
            "daemon exited unexpectedly before signaling readiness".to_string(),
        ))
    } else {
        Err(DaemonError::StartupFailed(format!(
            "unexpected readiness message: {trimmed}"
        )))
    }
}

/// Entry point for `stay __daemon`. Runs until the hosted child exits and cleanup completes.
pub fn run_daemon(mut config: DaemonConfig) -> i32 {
    // Save caller's original umask so child shell inherits it (`#8`), while daemon files use 0o077.
    let orig_umask = unsafe {
        let prev = libc::umask(0o077);
        libc::signal(libc::SIGHUP, libc::SIG_IGN);
        libc::signal(libc::SIGPIPE, libc::SIG_IGN);
        prev
    };

    let mut readiness = config.readiness_fd.take().map(std::fs::File::from);

    match run_daemon_inner(&config, orig_umask, &mut readiness) {
        Ok(()) => 0,
        Err(DaemonInitOutcome::AlreadyLocked) => {
            send_readiness(&mut readiness, "LOCKED\n");
            0
        }
        Err(DaemonInitOutcome::Fatal(msg)) => {
            send_readiness(&mut readiness, &format!("ERR:{msg}\n"));
            1
        }
    }
}

enum DaemonInitOutcome {
    AlreadyLocked,
    Fatal(String),
}

fn send_readiness(readiness: &mut Option<std::fs::File>, msg: &str) {
    if let Some(mut f) = readiness.take() {
        let _ = f.write_all(msg.as_bytes());
        let _ = f.flush();
    }
}

/// Streaming cursor for chunked `Frame::Snapshot` transmission (`#28`).
struct SnapshotStream {
    data: Vec<u8>,
    offset: usize,
    emitted_any_chunk: bool,
    mode_state: DetachCleanupState,
    last_progress: Instant,
}

struct ActiveClient {
    stream: UnixStream,
    reader: FrameReader,
    write_queue: WriteQueue,
    pending_snapshot: Option<SnapshotStream>,
    live_backlog: WriteQueue,
}

impl ActiveClient {
    fn has_pending_writes(&self) -> bool {
        !self.write_queue.is_empty()
            || self.pending_snapshot.is_some()
            || !self.live_backlog.is_empty()
    }

    /// Enqueue a regular frame (`Output`, `ModeState`, `StatusResp`, `Error`) strictly bounded by
    /// `MAX_CLIENT_QUEUE_BYTES` (`#28`, `#32`).
    fn enqueue_bounded(&mut self, frame: &Frame) -> Result<(), ProtoOrOverflow> {
        if self.pending_snapshot.is_some() {
            self.live_backlog.push_frame(frame)
        } else {
            self.write_queue.push_frame(frame)
        }
    }

    /// Refill `write_queue` from `pending_snapshot` in `<= SNAPSHOT_CHUNK_BYTES` chunks and flush
    /// non-blockingly to the socket. Returns `Err(())` on fatal I/O error.
    fn pump_writes(&mut self) -> Result<(), ()> {
        loop {
            while let Some(ref mut snap) = self.pending_snapshot {
                if self.write_queue.queued_bytes() >= SNAPSHOT_CHUNK_BYTES * 2 {
                    break;
                }
                if snap.offset < snap.data.len() || !snap.emitted_any_chunk {
                    let end = (snap.offset + SNAPSHOT_CHUNK_BYTES).min(snap.data.len());
                    let chunk = snap.data[snap.offset..end].to_vec();
                    snap.offset = end;
                    snap.emitted_any_chunk = true;
                    self.write_queue
                        .push_terminal_frame(&Frame::Snapshot(chunk))
                        .map_err(|_| ())?;
                } else {
                    let mode = snap.mode_state;
                    self.write_queue
                        .push_terminal_frame(&Frame::ModeState(mode))
                        .map_err(|_| ())?;
                    self.pending_snapshot = None;
                    self.write_queue.append_queue(&mut self.live_backlog);
                    break;
                }
            }

            let (empty, written) = self
                .write_queue
                .flush_to_with_count(&mut self.stream)
                .map_err(|_| ())?;
            if written > 0 {
                if let Some(ref mut snap) = self.pending_snapshot {
                    snap.last_progress = Instant::now();
                }
            }
            if empty && self.pending_snapshot.is_some() {
                continue;
            }
            if written > 0 && self.pending_snapshot.is_some() {
                continue;
            }
            break;
        }
        Ok(())
    }
}

enum PendingState {
    ReadingHandshake,
    WritingResponse,
}

struct PendingConn {
    stream: UnixStream,
    reader: FrameReader,
    write_queue: WriteQueue,
    state: PendingState,
    created_at: Instant,
}

struct DrainingConn {
    stream: UnixStream,
    write_queue: WriteQueue,
    pending_snapshot: Option<SnapshotStream>,
    live_backlog: WriteQueue,
    terminal_after_snapshot: Option<Frame>,
    deadline: Instant,
}

impl DrainingConn {
    fn from_write_queue(stream: UnixStream, write_queue: WriteQueue, deadline: Instant) -> Self {
        Self {
            stream,
            write_queue,
            pending_snapshot: None,
            live_backlog: WriteQueue::new(0),
            terminal_after_snapshot: None,
            deadline,
        }
    }

    fn pump_drain(&mut self) -> Result<bool, ()> {
        loop {
            while let Some(ref mut snap) = self.pending_snapshot {
                if self.write_queue.queued_bytes() >= SNAPSHOT_CHUNK_BYTES * 2 {
                    break;
                }
                if snap.offset < snap.data.len() || !snap.emitted_any_chunk {
                    let end = (snap.offset + SNAPSHOT_CHUNK_BYTES).min(snap.data.len());
                    let chunk = snap.data[snap.offset..end].to_vec();
                    snap.offset = end;
                    snap.emitted_any_chunk = true;
                    self.write_queue
                        .push_terminal_frame(&Frame::Snapshot(chunk))
                        .map_err(|_| ())?;
                } else {
                    let mode = snap.mode_state;
                    self.write_queue
                        .push_terminal_frame(&Frame::ModeState(mode))
                        .map_err(|_| ())?;
                    self.pending_snapshot = None;
                    self.write_queue.append_queue(&mut self.live_backlog);
                    if let Some(term_frame) = self.terminal_after_snapshot.take() {
                        let _ = self.write_queue.push_terminal_frame(&term_frame);
                    }
                    break;
                }
            }

            let (empty, written) = self
                .write_queue
                .flush_to_with_count(&mut self.stream)
                .map_err(|_| ())?;
            if empty && self.pending_snapshot.is_none() {
                return Ok(true);
            }
            if written == 0 {
                return Ok(false);
            }
        }
    }
}

struct KillWaiter {
    stream: UnixStream,
    write_queue: WriteQueue,
}

struct DaemonState {
    name: String,
    daemon_pid: u32,
    child_pid: i32,
    child_pgid: i32,
    created_at: u64,
    command: Vec<String>,
    current_cols: u16,
    current_rows: u16,
    current_pixel_w: u16,
    current_pixel_h: u16,

    poller: Poller,
    listener: UnixListener,
    listener_registered: bool,
    pty_master: OwnedFd,
    pty_registered: bool,
    pty_eof: bool,
    pty_write_buf: VecDeque<u8>,
    client_read_paused: bool,
    sig_read: UnixStream,
    sig_registered: bool,
    term_requested: Arc<AtomicBool>,

    shadow: ShadowTerminal,
    last_sent_mode: DetachCleanupState,

    active_client: Option<ActiveClient>,
    pending_conns: HashMap<usize, PendingConn>,
    draining_conns: HashMap<usize, DrainingConn>,
    kill_waiters: HashMap<usize, KillWaiter>,
    next_key: usize,

    ever_attached: bool,
    initial_attach_deadline: Option<Instant>,
    pty_final_drained: bool,

    kill_requested: bool,
    kill_deadline: Option<Instant>,
    sigkill_sent: bool,
    sigkill_reap_expired: bool,
    child_exit: Option<ChildExit>,
}

fn run_daemon_inner(
    config: &DaemonConfig,
    orig_umask: libc::mode_t,
    readiness: &mut Option<std::fs::File>,
) -> Result<(), DaemonInitOutcome> {
    if let Err(msg) = validate_term_dimensions(config.cols, config.rows) {
        return Err(DaemonInitOutcome::Fatal(msg));
    }

    let mut lock = match runtime::acquire_session_lock(&config.runtime_dir, &config.name) {
        Ok(l) => l,
        Err(RuntimeError::AlreadyLocked { .. }) => return Err(DaemonInitOutcome::AlreadyLocked),
        Err(e) => return Err(DaemonInitOutcome::Fatal(e.to_string())),
    };

    let (pty, init_cols, init_rows) = match pty::open_pty(
        config.cols,
        config.rows,
        config.pixel_w,
        config.pixel_h,
    ) {
        Ok(p) => p,
        Err(e) => {
            lock.cleanup_files();
            return Err(DaemonInitOutcome::Fatal(e.to_string()));
        }
    };

    let listener = match runtime::bind_session_socket(&mut lock) {
        Ok(l) => l,
        Err(e) => {
            lock.cleanup_files();
            return Err(DaemonInitOutcome::Fatal(e.to_string()));
        }
    };
    if let Err(e) = listener.set_nonblocking(true) {
        drop(listener);
        lock.cleanup_files();
        return Err(DaemonInitOutcome::Fatal(format!(
            "failed to set listener nonblocking: {e}"
        )));
    }

    // Create signal self-pipe BEFORE spawning child so we ensure CLOEXEC on all pipe ends first.
    let (sig_read, sig_write) = match UnixStream::pair() {
        Ok(p) => p,
        Err(e) => {
            drop(listener);
            lock.cleanup_files();
            return Err(DaemonInitOutcome::Fatal(format!(
                "failed to create signal pipe: {e}"
            )));
        }
    };
    let _ = runtime::ensure_cloexec(sig_read.as_raw_fd());
    let _ = runtime::ensure_cloexec(sig_write.as_raw_fd());
    if let Err(e) = sig_read
        .set_nonblocking(true)
        .and_then(|()| sig_write.set_nonblocking(true))
    {
        drop(listener);
        lock.cleanup_files();
        return Err(DaemonInitOutcome::Fatal(format!(
            "failed to set signal pipe nonblocking: {e}"
        )));
    }

    let term_requested = Arc::new(AtomicBool::new(false));
    let flag_term_id = match signal_hook::flag::register(libc::SIGTERM, Arc::clone(&term_requested))
    {
        Ok(id) => id,
        Err(e) => {
            drop(listener);
            lock.cleanup_files();
            return Err(DaemonInitOutcome::Fatal(format!(
                "failed to register SIGTERM flag: {e}"
            )));
        }
    };
    let flag_int_id = match signal_hook::flag::register(libc::SIGINT, Arc::clone(&term_requested)) {
        Ok(id) => id,
        Err(e) => {
            signal_hook::low_level::unregister(flag_term_id);
            drop(listener);
            lock.cleanup_files();
            return Err(DaemonInitOutcome::Fatal(format!(
                "failed to register SIGINT flag: {e}"
            )));
        }
    };

    let sig_write_chld = match sig_write.try_clone() {
        Ok(s) => {
            let _ = runtime::ensure_cloexec(s.as_raw_fd());
            s
        }
        Err(e) => {
            signal_hook::low_level::unregister(flag_term_id);
            signal_hook::low_level::unregister(flag_int_id);
            drop(listener);
            lock.cleanup_files();
            return Err(DaemonInitOutcome::Fatal(e.to_string()));
        }
    };
    let sig_write_term = match sig_write.try_clone() {
        Ok(s) => {
            let _ = runtime::ensure_cloexec(s.as_raw_fd());
            s
        }
        Err(e) => {
            signal_hook::low_level::unregister(flag_term_id);
            signal_hook::low_level::unregister(flag_int_id);
            drop(listener);
            lock.cleanup_files();
            return Err(DaemonInitOutcome::Fatal(e.to_string()));
        }
    };

    let sig_chld_id = match signal_hook::low_level::pipe::register(libc::SIGCHLD, sig_write_chld) {
        Ok(id) => id,
        Err(e) => {
            signal_hook::low_level::unregister(flag_term_id);
            signal_hook::low_level::unregister(flag_int_id);
            drop(listener);
            lock.cleanup_files();
            return Err(DaemonInitOutcome::Fatal(format!(
                "failed to register SIGCHLD: {e}"
            )));
        }
    };
    let sig_term_id = match signal_hook::low_level::pipe::register(libc::SIGTERM, sig_write_term) {
        Ok(id) => id,
        Err(e) => {
            signal_hook::low_level::unregister(sig_chld_id);
            signal_hook::low_level::unregister(flag_term_id);
            signal_hook::low_level::unregister(flag_int_id);
            drop(listener);
            lock.cleanup_files();
            return Err(DaemonInitOutcome::Fatal(format!(
                "failed to register SIGTERM: {e}"
            )));
        }
    };
    let sig_int_id = match signal_hook::low_level::pipe::register(libc::SIGINT, sig_write) {
        Ok(id) => id,
        Err(e) => {
            signal_hook::low_level::unregister(sig_term_id);
            signal_hook::low_level::unregister(sig_chld_id);
            signal_hook::low_level::unregister(flag_term_id);
            signal_hook::low_level::unregister(flag_int_id);
            drop(listener);
            lock.cleanup_files();
            return Err(DaemonInitOutcome::Fatal(format!(
                "failed to register SIGINT: {e}"
            )));
        }
    };

    let cleanup_signals = || {
        signal_hook::low_level::unregister(sig_chld_id);
        signal_hook::low_level::unregister(sig_term_id);
        signal_hook::low_level::unregister(sig_int_id);
        signal_hook::low_level::unregister(flag_term_id);
        signal_hook::low_level::unregister(flag_int_id);
    };

    let poller = match Poller::new() {
        Ok(p) => p,
        Err(e) => {
            cleanup_signals();
            drop(listener);
            lock.cleanup_files();
            return Err(DaemonInitOutcome::Fatal(format!(
                "failed to create poller: {e}"
            )));
        }
    };

    // Spawn child process (with original umask restored and STAY_RUNTIME_DIR injected).
    let (child, child_pgid, resolved_cmd) = match pty::spawn_in_pty(
        pty.user,
        &config.name,
        &config.runtime_dir,
        orig_umask,
        &config.command,
    ) {
        Ok(res) => res,
        Err(e) => {
            cleanup_signals();
            drop(listener);
            lock.cleanup_files();
            return Err(DaemonInitOutcome::Fatal(e.to_string()));
        }
    };
    let child_pid = child.id() as i32;
    std::mem::forget(child);

    let daemon_pid = std::process::id();
    let created_at = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|d| d.as_secs())
        .unwrap_or(0);

    let sock_inode = lock.sock_inode();
    if let Err(e) = lock.write_metadata(&LockMetadata {
        session: config.name.clone(),
        daemon_pid,
        child_pgid: child_pgid as u32,
        created_at,
        sock_dev: sock_inode.map(|(d, _)| d),
        sock_ino: sock_inode.map(|(_, i)| i),
        sock_ref: lock.sock_ref().map(str::to_string),
    }) {
        let _ = pty::kill_process_group(child_pgid, libc::SIGKILL);
        cleanup_signals();
        drop(listener);
        lock.cleanup_files();
        return Err(DaemonInitOutcome::Fatal(e.to_string()));
    }

    let shadow = ShadowTerminal::new(init_cols, init_rows, config.scrollback);
    let initial_mode = shadow.cleanup_state();
    let shadow_stats = shadow.stats();

    // Register FDs in poller with rollback deletion on any partial failure (`#9`).
    let mut listener_registered = false;
    let mut pty_registered = false;
    let mut sig_registered = false;

    let reg_res: io::Result<()> = (|| {
        unsafe {
            poller.add(&listener, Event::readable(KEY_LISTENER))?;
            listener_registered = true;
            poller.add(&pty.controller, Event::readable(KEY_PTY))?;
            pty_registered = true;
            poller.add(&sig_read, Event::readable(KEY_SIGNAL))?;
            sig_registered = true;
        }
        Ok(())
    })();

    if let Err(e) = reg_res {
        if sig_registered {
            let _ = poller.delete(&sig_read);
        }
        if pty_registered {
            let _ = poller.delete(&pty.controller);
        }
        if listener_registered {
            let _ = poller.delete(&listener);
        }
        let _ = pty::kill_process_group(child_pgid, libc::SIGKILL);
        cleanup_signals();
        drop(listener);
        lock.cleanup_files();
        return Err(DaemonInitOutcome::Fatal(e.to_string()));
    }

    let mut state = DaemonState {
        name: config.name.clone(),
        daemon_pid,
        child_pid,
        child_pgid,
        created_at,
        command: resolved_cmd,
        current_cols: shadow_stats.cols,
        current_rows: shadow_stats.rows,
        current_pixel_w: if config.cols == 0 || config.rows == 0 {
            0
        } else {
            config.pixel_w
        },
        current_pixel_h: if config.cols == 0 || config.rows == 0 {
            0
        } else {
            config.pixel_h
        },
        poller,
        listener,
        listener_registered,
        pty_master: pty.controller,
        pty_registered,
        pty_eof: false,
        pty_write_buf: VecDeque::new(),
        client_read_paused: false,
        sig_read,
        sig_registered,
        term_requested,
        shadow,
        last_sent_mode: initial_mode,
        active_client: None,
        pending_conns: HashMap::new(),
        draining_conns: HashMap::new(),
        kill_waiters: HashMap::new(),
        next_key: KEY_DYNAMIC_START,
        ever_attached: false,
        initial_attach_deadline: None,
        pty_final_drained: false,
        kill_requested: false,
        kill_deadline: None,
        sigkill_sent: false,
        sigkill_reap_expired: false,
        child_exit: None,
    };

    send_readiness(readiness, "OK\n");

    state.run_loop();
    state.shutdown_and_cleanup(lock);

    cleanup_signals();
    Ok(())
}

impl DaemonState {
    fn alloc_key(&mut self) -> usize {
        let key = self.next_key;
        self.next_key = self.next_key.wrapping_add(1);
        if self.next_key < KEY_DYNAMIC_START {
            self.next_key = KEY_DYNAMIC_START;
        }
        key
    }

    fn should_exit_loop(&mut self) -> bool {
        if self.kill_requested {
            if self.sigkill_reap_expired {
                return true;
            }
            if self.child_exit.is_some() && !pty::pgid_is_alive(self.child_pgid) {
                return true;
            }
            return false;
        }

        if self.child_exit.is_none() {
            return false;
        }

        // Child exited naturally.
        if !self.ever_attached {
            // `#29`: Drain all trailing PTY output into shadow, then hold up to 5s for creator's
            // initial `Attach` so short-lived commands never lose output or exit code.
            if !self.pty_final_drained {
                self.final_pty_drain();
                self.pty_final_drained = true;
                self.rearm_pty();
            }
            let deadline = *self
                .initial_attach_deadline
                .get_or_insert_with(|| Instant::now() + INITIAL_ATTACH_GRACE);
            return Instant::now() >= deadline;
        }

        true
    }

    fn run_loop(&mut self) {
        let mut events = Events::new();

        if let Ok(Some(exit)) = pty::try_wait_child(self.child_pid) {
            self.child_exit = Some(exit);
        }

        while !self.should_exit_loop() {
            let timeout = self.compute_poll_timeout();
            events.clear();
            match self.poller.wait(&mut events, timeout) {
                Ok(_) => {}
                Err(e) if e.kind() == io::ErrorKind::Interrupted => continue,
                Err(_) => break,
            }

            let triggered: Vec<Event> = events.iter().collect();
            for ev in triggered {
                match ev.key {
                    KEY_LISTENER => {
                        self.handle_listener_ready();
                    }
                    KEY_PTY => {
                        if ev.readable {
                            self.handle_pty_readable();
                        }
                        if ev.writable {
                            self.flush_pty_writes();
                        }
                        self.rearm_pty();
                    }
                    KEY_SIGNAL => {
                        self.handle_signal_pipe();
                    }
                    KEY_CLIENT => {
                        self.handle_active_client_event(ev);
                    }
                    key => {
                        if self.pending_conns.contains_key(&key) {
                            self.handle_pending_event(key, ev);
                        } else if self.draining_conns.contains_key(&key) {
                            self.handle_draining_event(key);
                        } else if self.kill_waiters.contains_key(&key) {
                            self.handle_kill_waiter_event(key);
                        }
                    }
                }
            }

            self.sweep_timeouts();
        }

        if !self.pty_final_drained {
            self.final_pty_drain();
            self.pty_final_drained = true;
        }
        self.notify_exit_and_flush();
    }

    fn compute_poll_timeout(&self) -> Option<Duration> {
        let now = Instant::now();
        let mut earliest: Option<Instant> = self.kill_deadline;

        let mut consider = |t: Instant| {
            earliest = Some(match earliest {
                Some(e) => e.min(t),
                None => t,
            });
        };

        if let Some(dl) = self.initial_attach_deadline {
            consider(dl);
        }

        if self.pty_eof && self.child_exit.is_none() {
            consider(now + Duration::from_millis(20));
        }

        if self.kill_requested && self.child_exit.is_some() && pty::pgid_is_alive(self.child_pgid) {
            consider(now + Duration::from_millis(30));
        }

        if let Some(ref client) = self.active_client {
            if let Some(ref snap) = client.pending_snapshot {
                consider(snap.last_progress + SNAPSHOT_STALL_TIMEOUT);
            }
        }

        for p in self.pending_conns.values() {
            consider(p.created_at + PENDING_TIMEOUT);
        }

        for d in self.draining_conns.values() {
            consider(d.deadline);
        }

        earliest.map(|t| t.saturating_duration_since(now))
    }

    fn sweep_timeouts(&mut self) {
        let now = Instant::now();

        if self.pty_eof && self.child_exit.is_none() {
            if let Ok(Some(exit)) = pty::try_wait_child(self.child_pid) {
                self.child_exit = Some(exit);
            }
        }

        // Disconnect an active client whose chunked snapshot stream made zero progress for 15s.
        let snapshot_stalled = self
            .active_client
            .as_ref()
            .and_then(|c| c.pending_snapshot.as_ref())
            .is_some_and(|s| now.duration_since(s.last_progress) >= SNAPSHOT_STALL_TIMEOUT);
        if snapshot_stalled {
            self.drop_active_client();
        }

        let expired_pending: Vec<usize> = self
            .pending_conns
            .iter()
            .filter(|(_, p)| now.duration_since(p.created_at) >= PENDING_TIMEOUT)
            .map(|(&k, _)| k)
            .collect();
        for key in expired_pending {
            if let Some(p) = self.pending_conns.remove(&key) {
                let _ = self.poller.delete(&p.stream);
            }
        }

        let expired_draining: Vec<usize> = self
            .draining_conns
            .iter()
            .filter(|(_, d)| now >= d.deadline)
            .map(|(&k, _)| k)
            .collect();
        for key in expired_draining {
            if let Some(d) = self.draining_conns.remove(&key) {
                let _ = self.poller.delete(&d.stream);
            }
        }

        // Check kill grace timer -> escalate to SIGKILL on entire `-child_pgid` (`#13`).
        if let Some(deadline) = self.kill_deadline {
            if now >= deadline {
                if self.child_exit.is_none() {
                    if let Ok(Some(exit)) = pty::try_wait_child(self.child_pid) {
                        self.child_exit = Some(exit);
                    }
                }
                if self.child_exit.is_some() && !pty::pgid_is_alive(self.child_pgid) {
                    return;
                }
                if !self.sigkill_sent {
                    let _ = pty::kill_process_group(self.child_pgid, libc::SIGKILL);
                    self.sigkill_sent = true;
                    self.kill_deadline = Some(now + SIGKILL_REAP_TIMEOUT);
                } else {
                    if self.child_exit.is_none() {
                        self.child_exit = Some(ChildExit {
                            exit_code: None,
                            signal: Some(libc::SIGKILL),
                        });
                    }
                    self.sigkill_reap_expired = true;
                }
            }
        }
    }

    fn handle_listener_ready(&mut self) {
        loop {
            match self.listener.accept() {
                Ok((stream, _addr)) => {
                    let _ = runtime::ensure_cloexec(stream.as_raw_fd());
                    if self.pending_conns.len() >= MAX_PENDING_CONNS {
                        drop(stream);
                        continue;
                    }
                    if stream.set_nonblocking(true).is_err() {
                        drop(stream);
                        continue;
                    }
                    let key = self.alloc_key();
                    if unsafe { self.poller.add(&stream, Event::readable(key)) }.is_err() {
                        drop(stream);
                        continue;
                    }
                    self.pending_conns.insert(
                        key,
                        PendingConn {
                            stream,
                            reader: FrameReader::new(),
                            write_queue: WriteQueue::new(MAX_CLIENT_QUEUE_BYTES),
                            state: PendingState::ReadingHandshake,
                            created_at: Instant::now(),
                        },
                    );
                }
                Err(e) if e.kind() == io::ErrorKind::WouldBlock => break,
                Err(e) if e.kind() == io::ErrorKind::Interrupted => continue,
                Err(_) => break,
            }
        }
        if self.listener_registered {
            let _ = self
                .poller
                .modify(&self.listener, Event::readable(KEY_LISTENER));
        }
    }

    fn handle_signal_pipe(&mut self) {
        let mut buf = [0u8; 256];
        loop {
            match self.sig_read.read(&mut buf) {
                Ok(0) => break,
                Ok(_) => {}
                Err(e) if e.kind() == io::ErrorKind::WouldBlock => break,
                Err(e) if e.kind() == io::ErrorKind::Interrupted => continue,
                Err(_) => break,
            }
        }

        if self.child_exit.is_none() {
            if let Ok(Some(exit)) = pty::try_wait_child(self.child_pid) {
                self.child_exit = Some(exit);
            }
        }
        if self.term_requested.swap(false, Ordering::SeqCst) {
            self.initiate_kill(false);
        }

        if self.sig_registered {
            let _ = self
                .poller
                .modify(&self.sig_read, Event::readable(KEY_SIGNAL));
        }
    }

    fn handle_pty_readable(&mut self) {
        if self.pty_eof {
            return;
        }
        let mut buf = [0u8; 16 * 1024];
        let mut total_read = 0usize;

        while total_read < MAX_PTY_READ_PER_TICK {
            let rc = unsafe {
                libc::read(
                    self.pty_master.as_raw_fd(),
                    buf.as_mut_ptr().cast(),
                    buf.len(),
                )
            };
            if rc > 0 {
                let n = rc as usize;
                total_read += n;
                self.process_pty_chunk(&buf[..n]);
            } else if rc == 0 {
                self.pty_eof = true;
                break;
            } else {
                let err = io::Error::last_os_error();
                if err.kind() == io::ErrorKind::Interrupted {
                    continue;
                }
                if err.kind() == io::ErrorKind::WouldBlock {
                    break;
                }
                if err.raw_os_error() == Some(libc::EIO) {
                    self.pty_eof = true;
                    break;
                }
                self.pty_eof = true;
                break;
            }
        }

        if self.pty_eof && self.child_exit.is_none() {
            if let Ok(Some(exit)) = pty::try_wait_child(self.child_pid) {
                self.child_exit = Some(exit);
            }
        }
    }

    fn process_pty_chunk(&mut self, chunk: &[u8]) {
        let replies = self.shadow.process_output(chunk);

        if self.active_client.is_some() {
            // Discard `replies` while a client is attached to prevent duplicate terminal answers.
            let new_mode = self.shadow.cleanup_state();
            let mode_changed = new_mode != self.last_sent_mode;
            if mode_changed {
                self.last_sent_mode = new_mode;
            }

            let mut disconnect = false;
            if let Some(ref mut client) = self.active_client {
                if mode_changed && client.enqueue_bounded(&Frame::ModeState(new_mode)).is_err() {
                    disconnect = true;
                }
                if !disconnect {
                    match client.enqueue_bounded(&Frame::Output(chunk.to_vec())) {
                        Ok(()) => {
                            if client.pump_writes().is_err() {
                                disconnect = true;
                            }
                        }
                        Err(ProtoOrOverflow::Overflow(_)) | Err(ProtoOrOverflow::Proto(_)) => {
                            disconnect = true;
                        }
                    }
                }
            }

            if disconnect {
                self.drop_active_client();
            } else {
                self.rearm_active_client();
            }
        } else {
            // Detached: answer terminal queries (DSR/DA/etc.) via PTY master (bounded).
            for reply in replies {
                self.enqueue_detached_pty_reply(&reply);
            }
        }
    }

    /// Enqueue user input from active client with ZERO silent byte drops (`#12`).
    /// Applies backpressure by pausing `active_client` reads once `pty_write_buf >= HIGH_WATER`.
    fn enqueue_client_pty_input(&mut self, data: &[u8]) {
        if data.is_empty() || self.pty_eof {
            return;
        }
        self.pty_write_buf.extend(data);
        self.flush_pty_writes();
        if self.pty_write_buf.len() >= PTY_WRITE_HIGH_WATER {
            self.client_read_paused = true;
        }
        self.rearm_pty();
    }

    fn enqueue_detached_pty_reply(&mut self, data: &[u8]) {
        if data.is_empty() || self.pty_eof {
            return;
        }
        let avail = MAX_DETACHED_PTY_REPLY_BUF.saturating_sub(self.pty_write_buf.len());
        let to_push = data.len().min(avail);
        self.pty_write_buf.extend(&data[..to_push]);
        self.flush_pty_writes();
        self.rearm_pty();
    }

    fn flush_pty_writes(&mut self) {
        if self.pty_eof {
            self.pty_write_buf.clear();
            self.client_read_paused = false;
            return;
        }
        while !self.pty_write_buf.is_empty() {
            let (front, _) = self.pty_write_buf.as_slices();
            if front.is_empty() {
                self.pty_write_buf.make_contiguous();
                continue;
            }
            let rc = unsafe {
                libc::write(
                    self.pty_master.as_raw_fd(),
                    front.as_ptr().cast(),
                    front.len(),
                )
            };
            if rc > 0 {
                self.pty_write_buf.drain(..rc as usize);
            } else if rc == -1 {
                let err = io::Error::last_os_error();
                if err.kind() == io::ErrorKind::Interrupted {
                    continue;
                }
                if err.kind() == io::ErrorKind::WouldBlock {
                    break;
                }
                self.pty_eof = true;
                self.pty_write_buf.clear();
                break;
            } else {
                break;
            }
        }

        // Resume reading from active client once PTY write buffer drains below low watermark (`#12`).
        if self.client_read_paused && self.pty_write_buf.len() <= PTY_WRITE_LOW_WATER {
            self.client_read_paused = false;
            self.drain_buffered_client_frames();
            self.rearm_active_client();
        }
    }

    fn drain_buffered_client_frames(&mut self) {
        let mut disconnect = false;
        while !self.client_read_paused {
            let next = match self.active_client.as_mut() {
                Some(c) => match c.reader.next_frame() {
                    Ok(opt) => opt,
                    Err(_) => {
                        disconnect = true;
                        None
                    }
                },
                None => None,
            };
            if disconnect {
                self.drop_active_client();
                return;
            }
            let Some(frame) = next else {
                break;
            };
            self.handle_live_client_frame(frame);
            if self.active_client.is_none() {
                return;
            }
        }
    }

    fn rearm_pty(&mut self) {
        if self.pty_eof {
            if self.pty_registered {
                let _ = self.poller.delete(&self.pty_master);
                self.pty_registered = false;
            }
        } else if self.pty_registered {
            let writable = !self.pty_write_buf.is_empty();
            let _ = self
                .poller
                .modify(&self.pty_master, Event::new(KEY_PTY, true, writable));
        }
    }

    fn rearm_active_client(&mut self) {
        if let Some(ref client) = self.active_client {
            let readable = !self.client_read_paused;
            let writable = client.has_pending_writes();
            let _ = self
                .poller
                .modify(&client.stream, Event::new(KEY_CLIENT, readable, writable));
        }
    }

    fn drop_active_client(&mut self) {
        self.client_read_paused = false;
        if let Some(client) = self.active_client.take() {
            let _ = self.poller.delete(&client.stream);
        }
    }

    fn detach_active_client(&mut self, reason: DetachReason) {
        self.client_read_paused = false;
        let Some(mut client) = self.active_client.take() else {
            return;
        };
        // Stop streaming any unfinished snapshot on detach and emit one-shot Detached notice.
        client.pending_snapshot = None;
        client.live_backlog = WriteQueue::new(0);
        let _ = client
            .write_queue
            .push_terminal_frame(&Frame::Detached { reason });
        let flushed = client
            .write_queue
            .flush_to(&mut client.stream)
            .unwrap_or(true);
        if flushed {
            let _ = self.poller.delete(&client.stream);
            drop(client);
        } else {
            let drain_key = self.alloc_key();
            if self
                .poller
                .modify(&client.stream, Event::writable(drain_key))
                .is_ok()
            {
                self.draining_conns.insert(
                    drain_key,
                    DrainingConn::from_write_queue(
                        client.stream,
                        client.write_queue,
                        Instant::now() + DRAIN_TIMEOUT,
                    ),
                );
            } else {
                let _ = self.poller.delete(&client.stream);
            }
        }
    }

    fn send_error_and_disconnect_active_client(&mut self, msg: String) {
        self.client_read_paused = false;
        let Some(mut client) = self.active_client.take() else {
            return;
        };
        client.pending_snapshot = None;
        client.live_backlog = WriteQueue::new(0);
        let _ = client.write_queue.push_terminal_frame(&Frame::Error(msg));
        let flushed = client
            .write_queue
            .flush_to(&mut client.stream)
            .unwrap_or(true);
        if flushed {
            let _ = self.poller.delete(&client.stream);
            drop(client);
        } else {
            let drain_key = self.alloc_key();
            if self
                .poller
                .modify(&client.stream, Event::writable(drain_key))
                .is_ok()
            {
                self.draining_conns.insert(
                    drain_key,
                    DrainingConn::from_write_queue(
                        client.stream,
                        client.write_queue,
                        Instant::now() + DRAIN_TIMEOUT,
                    ),
                );
            } else {
                let _ = self.poller.delete(&client.stream);
            }
        }
    }

    fn handle_active_client_event(&mut self, ev: Event) {
        let mut disconnect = false;

        if let Some(ref mut client) = self.active_client {
            if ev.writable && client.pump_writes().is_err() {
                disconnect = true;
            }
            if !disconnect && ev.readable && !self.client_read_paused {
                match client.reader.read_from(&mut client.stream) {
                    Ok(ReadStatus::Eof) => disconnect = true,
                    Ok(ReadStatus::Progress | ReadStatus::WouldBlock) => {}
                    Err(_) => disconnect = true,
                }
            }
        }

        if disconnect {
            // Drain any already-decoded frames (e.g. pipelined DetachReq/Input right before EOF)
            // if it was a clean EOF rather than protocol error, or simply drop client cleanly.
            self.drain_buffered_client_frames();
            self.drop_active_client();
            return;
        }

        self.drain_buffered_client_frames();
        self.rearm_active_client();
    }

    fn handle_live_client_frame(&mut self, frame: Frame) {
        match frame {
            Frame::Input(data) => {
                self.enqueue_client_pty_input(&data);
            }
            Frame::Resize {
                cols,
                rows,
                pixel_w,
                pixel_h,
            } => {
                if cols == 0 || rows == 0 {
                    return;
                }
                // `#35`: Reject oversized dimensions explicitly while preserving existing session state.
                if let Err(msg) = validate_term_dimensions(cols, rows) {
                    let mut overflow = false;
                    if let Some(ref mut client) = self.active_client {
                        if client.enqueue_bounded(&Frame::Error(msg)).is_err()
                            || client.pump_writes().is_err()
                        {
                            overflow = true;
                        }
                    }
                    if overflow {
                        self.drop_active_client();
                    }
                    return;
                }
                self.shadow.resize(cols, rows);
                let st = self.shadow.stats();
                self.current_cols = st.cols;
                self.current_rows = st.rows;
                self.current_pixel_w = pixel_w;
                self.current_pixel_h = pixel_h;
                let new_mode = self.shadow.cleanup_state();
                if new_mode != self.last_sent_mode {
                    self.last_sent_mode = new_mode;
                    let mut disconnect = false;
                    if let Some(ref mut client) = self.active_client {
                        if client.enqueue_bounded(&Frame::ModeState(new_mode)).is_err()
                            || client.pump_writes().is_err()
                        {
                            disconnect = true;
                        }
                    }
                    if disconnect {
                        self.drop_active_client();
                        return;
                    }
                }
                let _ = pty::set_pty_winsize(
                    &self.pty_master,
                    self.current_cols,
                    self.current_rows,
                    pixel_w,
                    pixel_h,
                );
            }
            Frame::DetachReq { version } => {
                // `#26`: Validate PROTOCOL_VERSION on active client frames.
                if let Err(e) = Frame::check_handshake_version(version) {
                    self.send_error_and_disconnect_active_client(e.to_string());
                    return;
                }
                self.detach_active_client(DetachReason::Manual);
            }
            Frame::KillReq { version, force } => {
                if let Err(e) = Frame::check_handshake_version(version) {
                    self.send_error_and_disconnect_active_client(e.to_string());
                    return;
                }
                self.initiate_kill(force);
            }
            Frame::StatusReq { version } => {
                if let Err(e) = Frame::check_handshake_version(version) {
                    self.send_error_and_disconnect_active_client(e.to_string());
                    return;
                }
                let status = self.build_status();
                let mut disconnect = false;
                // `#32`: StatusResp MUST go through bounded queue (never bypass 4 MiB cap).
                if let Some(ref mut client) = self.active_client {
                    if client.enqueue_bounded(&Frame::StatusResp(status)).is_err()
                        || client.pump_writes().is_err()
                    {
                        disconnect = true;
                    }
                }
                if disconnect {
                    self.drop_active_client();
                }
            }
            _ => {}
        }
    }

    fn handle_pending_event(&mut self, key: usize, ev: Event) {
        let Some(mut pending) = self.pending_conns.remove(&key) else {
            return;
        };

        match pending.state {
            PendingState::WritingResponse => {
                let done = pending
                    .write_queue
                    .flush_to(&mut pending.stream)
                    .unwrap_or(true);
                if done {
                    let _ = self.poller.delete(&pending.stream);
                } else if self
                    .poller
                    .modify(&pending.stream, Event::writable(key))
                    .is_ok()
                {
                    self.pending_conns.insert(key, pending);
                } else {
                    let _ = self.poller.delete(&pending.stream);
                }
            }
            PendingState::ReadingHandshake => {
                if !ev.readable {
                    let _ = self.poller.modify(&pending.stream, Event::readable(key));
                    self.pending_conns.insert(key, pending);
                    return;
                }
                match pending.reader.read_from(&mut pending.stream) {
                    Ok(ReadStatus::Eof) | Err(_) => {
                        let _ = self.poller.delete(&pending.stream);
                        return;
                    }
                    Ok(ReadStatus::Progress | ReadStatus::WouldBlock) => {}
                }

                match pending.reader.next_frame() {
                    Ok(Some(first_frame)) => {
                        self.dispatch_handshake_frame(key, pending, first_frame);
                    }
                    Ok(None) => {
                        if self
                            .poller
                            .modify(&pending.stream, Event::readable(key))
                            .is_ok()
                        {
                            self.pending_conns.insert(key, pending);
                        } else {
                            let _ = self.poller.delete(&pending.stream);
                        }
                    }
                    Err(e) => {
                        self.send_pending_response(key, pending, Frame::Error(e.to_string()));
                    }
                }
            }
        }
    }

    fn dispatch_handshake_frame(&mut self, key: usize, pending: PendingConn, frame: Frame) {
        match frame {
            Frame::StatusReq { version } => {
                if let Err(e) = Frame::check_handshake_version(version) {
                    self.send_pending_response(key, pending, Frame::Error(e.to_string()));
                    return;
                }
                let status = self.build_status();
                self.send_pending_response(key, pending, Frame::StatusResp(status));
            }
            Frame::DetachReq { version } => {
                if let Err(e) = Frame::check_handshake_version(version) {
                    self.send_pending_response(key, pending, Frame::Error(e.to_string()));
                    return;
                }
                self.detach_active_client(DetachReason::RemoteDetach);
                self.send_pending_response(
                    key,
                    pending,
                    Frame::Detached {
                        reason: DetachReason::RemoteDetach,
                    },
                );
            }
            Frame::KillReq { version, force } => {
                if let Err(e) = Frame::check_handshake_version(version) {
                    self.send_pending_response(key, pending, Frame::Error(e.to_string()));
                    return;
                }
                self.initiate_kill(force);
                let _ = self.poller.modify(&pending.stream, Event::readable(key));
                self.kill_waiters.insert(
                    key,
                    KillWaiter {
                        stream: pending.stream,
                        write_queue: WriteQueue::new(64 * 1024),
                    },
                );
            }
            Frame::Attach {
                version,
                cols,
                rows,
                pixel_w,
                pixel_h,
            } => {
                if let Err(e) = Frame::check_handshake_version(version) {
                    self.send_pending_response(key, pending, Frame::Error(e.to_string()));
                    return;
                }
                // `#35`: Validate bounds BEFORE taking over existing client or resizing shadow!
                if let Err(msg) = validate_term_dimensions(cols, rows) {
                    self.send_pending_response(key, pending, Frame::Error(msg));
                    return;
                }
                self.perform_atomic_attach(pending, cols, rows, pixel_w, pixel_h);
            }
            _ => {
                self.send_pending_response(
                    key,
                    pending,
                    Frame::Error(
                        "expected Attach, StatusReq, DetachReq, or KillReq as first frame"
                            .to_string(),
                    ),
                );
            }
        }
    }

    fn send_pending_response(&mut self, key: usize, mut pending: PendingConn, frame: Frame) {
        if pending.write_queue.push_frame(&frame).is_err() {
            let _ = self.poller.delete(&pending.stream);
            return;
        }
        let done = pending
            .write_queue
            .flush_to(&mut pending.stream)
            .unwrap_or(true);
        if done {
            let _ = self.poller.delete(&pending.stream);
        } else {
            pending.state = PendingState::WritingResponse;
            if self
                .poller
                .modify(&pending.stream, Event::writable(key))
                .is_ok()
            {
                self.pending_conns.insert(key, pending);
            } else {
                let _ = self.poller.delete(&pending.stream);
            }
        }
    }

    /// Atomic attach & takeover cutover barrier (ADR-003, `#28`, `#29`):
    /// 1. Notify & gracefully disconnect existing client (Takeover).
    /// 2. Non-blockingly drain all immediately readable PTY bytes into `shadow`.
    /// 3. If non-zero dimensions changed, resize `shadow` first.
    /// 4. Initialize chunked `SnapshotStream` (<= 256 KiB frames) + `ModeState`.
    /// 5. Switch new client immediately to `LiveStreaming`.
    /// 6. ONLY THEN call `TIOCSWINSZ` so child `SIGWINCH` redraw lands strictly after Snapshot.
    fn perform_atomic_attach(
        &mut self,
        pending: PendingConn,
        cols: u16,
        rows: u16,
        pixel_w: u16,
        pixel_h: u16,
    ) {
        if self.active_client.is_some() {
            self.detach_active_client(DetachReason::Takeover);
        }

        if !self.pty_eof {
            let mut buf = [0u8; 16 * 1024];
            let mut drained = 0usize;
            while drained < MAX_PTY_BARRIER_DRAIN {
                let rc = unsafe {
                    libc::read(
                        self.pty_master.as_raw_fd(),
                        buf.as_mut_ptr().cast(),
                        buf.len(),
                    )
                };
                if rc > 0 {
                    let n = rc as usize;
                    drained += n;
                    let _ = self.shadow.process_output(&buf[..n]);
                } else if rc == 0 {
                    self.pty_eof = true;
                    break;
                } else {
                    let err = io::Error::last_os_error();
                    if err.kind() == io::ErrorKind::Interrupted {
                        continue;
                    }
                    if err.kind() == io::ErrorKind::WouldBlock {
                        break;
                    }
                    if err.raw_os_error() == Some(libc::EIO) {
                        self.pty_eof = true;
                    }
                    break;
                }
            }
        }

        let mut needs_winsz = false;
        if cols > 0 && rows > 0 {
            if (cols, rows) != (self.current_cols, self.current_rows) {
                self.shadow.resize(cols, rows);
                let st = self.shadow.stats();
                self.current_cols = st.cols;
                self.current_rows = st.rows;
                self.current_pixel_w = pixel_w;
                self.current_pixel_h = pixel_h;
                needs_winsz = true;
            } else if (pixel_w, pixel_h) != (self.current_pixel_w, self.current_pixel_h) {
                self.current_pixel_w = pixel_w;
                self.current_pixel_h = pixel_h;
                needs_winsz = true;
            }
        }

        let snapshot = self.shadow.serialize_snapshot();
        let mode_state = self.shadow.cleanup_state();
        self.last_sent_mode = mode_state;

        let mut client = ActiveClient {
            stream: pending.stream,
            reader: pending.reader,
            write_queue: WriteQueue::new(MAX_CLIENT_QUEUE_BYTES),
            pending_snapshot: Some(SnapshotStream {
                data: snapshot,
                offset: 0,
                emitted_any_chunk: false,
                mode_state,
                last_progress: Instant::now(),
            }),
            live_backlog: WriteQueue::new(MAX_CLIENT_QUEUE_BYTES),
        };

        if client.pump_writes().is_err() {
            let _ = self.poller.delete(&client.stream);
            return;
        }

        self.ever_attached = true;
        self.client_read_paused = self.pty_write_buf.len() >= PTY_WRITE_HIGH_WATER;
        let readable = !self.client_read_paused;
        let writable = client.has_pending_writes();
        if self
            .poller
            .modify(&client.stream, Event::new(KEY_CLIENT, readable, writable))
            .is_err()
        {
            let _ = self.poller.delete(&client.stream);
            return;
        }

        self.active_client = Some(client);

        // ONLY NOW invoke TIOCSWINSZ so SIGWINCH redraw strictly follows Snapshot.
        if needs_winsz && !self.pty_eof {
            let _ = pty::set_pty_winsize(
                &self.pty_master,
                self.current_cols,
                self.current_rows,
                self.current_pixel_w,
                self.current_pixel_h,
            );
        }

        self.drain_buffered_client_frames();
        self.rearm_active_client();
    }

    fn handle_draining_event(&mut self, key: usize) {
        let Some(mut d) = self.draining_conns.remove(&key) else {
            return;
        };
        let done = d.pump_drain().unwrap_or(true);
        if done {
            let _ = self.poller.delete(&d.stream);
        } else if self.poller.modify(&d.stream, Event::writable(key)).is_ok() {
            self.draining_conns.insert(key, d);
        } else {
            let _ = self.poller.delete(&d.stream);
        }
    }

    fn handle_kill_waiter_event(&mut self, key: usize) {
        let Some(mut w) = self.kill_waiters.remove(&key) else {
            return;
        };
        let mut buf = [0u8; 64];
        match w.stream.read(&mut buf) {
            Ok(0) => {
                let _ = self.poller.delete(&w.stream);
            }
            Ok(_) => {
                if self.poller.modify(&w.stream, Event::readable(key)).is_ok() {
                    self.kill_waiters.insert(key, w);
                } else {
                    let _ = self.poller.delete(&w.stream);
                }
            }
            Err(e) if e.kind() == io::ErrorKind::WouldBlock => {
                if self.poller.modify(&w.stream, Event::readable(key)).is_ok() {
                    self.kill_waiters.insert(key, w);
                } else {
                    let _ = self.poller.delete(&w.stream);
                }
            }
            Err(_) => {
                let _ = self.poller.delete(&w.stream);
            }
        }
    }

    fn initiate_kill(&mut self, force: bool) {
        let now = Instant::now();
        self.kill_requested = true;
        if force {
            let _ = pty::kill_process_group(self.child_pgid, libc::SIGKILL);
            self.sigkill_sent = true;
            self.kill_deadline = Some(now + SIGKILL_REAP_TIMEOUT);
        } else if self.kill_deadline.is_none() {
            let _ = pty::kill_process_group(self.child_pgid, libc::SIGHUP);
            let _ = pty::kill_process_group(self.child_pgid, libc::SIGTERM);
            let _ = pty::kill_process_group(self.child_pgid, libc::SIGCONT);
            self.kill_deadline = Some(now + KILL_GRACE_PERIOD);
        }
    }

    fn build_status(&self) -> SessionStatus {
        let stats = self.shadow.stats();
        SessionStatus {
            name: self.name.clone(),
            attached: self.active_client.is_some(),
            daemon_pid: self.daemon_pid,
            child_pid: self.child_pid as u32,
            cols: self.current_cols,
            rows: self.current_rows,
            created_at: self.created_at,
            history_lines: stats.history_lines,
            max_history_lines: stats.max_history_lines,
            alt_screen: stats.alt_screen,
            command: self.command.clone(),
            title: stats.title,
        }
    }

    fn final_pty_drain(&mut self) {
        if self.pty_eof {
            return;
        }
        let mut buf = [0u8; 16 * 1024];
        let deadline = Instant::now() + Duration::from_millis(30);
        let mut would_block_retries = 0;

        loop {
            let rc = unsafe {
                libc::read(
                    self.pty_master.as_raw_fd(),
                    buf.as_mut_ptr().cast(),
                    buf.len(),
                )
            };
            if rc > 0 {
                let n = rc as usize;
                would_block_retries = 0;
                self.process_pty_chunk(&buf[..n]);
            } else if rc == 0 {
                self.pty_eof = true;
                break;
            } else {
                let err = io::Error::last_os_error();
                if err.kind() == io::ErrorKind::Interrupted {
                    continue;
                }
                if err.kind() == io::ErrorKind::WouldBlock {
                    if Instant::now() >= deadline || would_block_retries >= 3 {
                        break;
                    }
                    would_block_retries += 1;
                    std::thread::sleep(Duration::from_millis(5));
                    continue;
                }
                self.pty_eof = true;
                break;
            }
        }
    }

    /// Push `SessionExited` strictly after any remaining snapshot chunks & live backlog,
    /// then flush non-blockingly until all draining connections finish or time out.
    fn notify_exit_and_flush(&mut self) {
        let exit = self.child_exit.unwrap_or(ChildExit {
            exit_code: Some(0),
            signal: None,
        });
        let exit_frame = Frame::SessionExited {
            exit_code: exit.exit_code,
            signal: exit.signal,
        };

        let mut flush_deadline = Instant::now() + DRAIN_TIMEOUT;

        if let Some(mut client) = self.active_client.take() {
            let has_snap = client.pending_snapshot.is_some();
            if has_snap {
                flush_deadline = Instant::now() + SNAPSHOT_EXIT_FLUSH_TIMEOUT;
            }
            let terminal_after = if has_snap {
                Some(exit_frame.clone())
            } else {
                let _ = client.write_queue.push_terminal_frame(&exit_frame);
                None
            };
            let mut drain = DrainingConn {
                stream: client.stream,
                write_queue: client.write_queue,
                pending_snapshot: client.pending_snapshot,
                live_backlog: client.live_backlog,
                terminal_after_snapshot: terminal_after,
                deadline: flush_deadline,
            };
            let done = drain.pump_drain().unwrap_or(true);
            if done {
                let _ = self.poller.delete(&drain.stream);
            } else {
                let k = self.alloc_key();
                if self.poller.modify(&drain.stream, Event::writable(k)).is_ok() {
                    self.draining_conns.insert(k, drain);
                } else {
                    let _ = self.poller.delete(&drain.stream);
                }
            }
        }

        let waiters: Vec<(usize, KillWaiter)> = self.kill_waiters.drain().collect();
        for (_old_k, mut w) in waiters {
            let _ = w.write_queue.push_terminal_frame(&exit_frame);
            let done = w.write_queue.flush_to(&mut w.stream).unwrap_or(true);
            if done {
                let _ = self.poller.delete(&w.stream);
            } else {
                let k = self.alloc_key();
                if self.poller.modify(&w.stream, Event::writable(k)).is_ok() {
                    self.draining_conns.insert(
                        k,
                        DrainingConn::from_write_queue(w.stream, w.write_queue, flush_deadline),
                    );
                } else {
                    let _ = self.poller.delete(&w.stream);
                }
            }
        }

        let mut events = Events::new();
        while !self.draining_conns.is_empty() {
            let now = Instant::now();
            if now >= flush_deadline {
                break;
            }
            events.clear();
            match self
                .poller
                .wait(&mut events, Some(flush_deadline.saturating_duration_since(now)))
            {
                Ok(_) => {
                    let keys: Vec<usize> = events.iter().map(|e| e.key).collect();
                    for key in keys {
                        if self.draining_conns.contains_key(&key) {
                            self.handle_draining_event(key);
                        }
                    }
                }
                Err(e) if e.kind() == io::ErrorKind::Interrupted => continue,
                Err(_) => break,
            }
        }
    }

    fn shutdown_and_cleanup(mut self, lock: SessionLock) {
        if self.listener_registered {
            let _ = self.poller.delete(&self.listener);
            self.listener_registered = false;
        }
        if self.pty_registered {
            let _ = self.poller.delete(&self.pty_master);
            self.pty_registered = false;
        }
        if self.sig_registered {
            let _ = self.poller.delete(&self.sig_read);
            self.sig_registered = false;
        }
        if let Some(c) = self.active_client.take() {
            let _ = self.poller.delete(&c.stream);
        }
        for (_, p) in self.pending_conns.drain() {
            let _ = self.poller.delete(&p.stream);
        }
        for (_, d) in self.draining_conns.drain() {
            let _ = self.poller.delete(&d.stream);
        }
        for (_, w) in self.kill_waiters.drain() {
            let _ = self.poller.delete(&w.stream);
        }
        drop(self.listener);
        lock.cleanup_files();
    }
}

/// Wait briefly for a concurrently starting daemon's validated socket to become connectable.
pub fn wait_for_daemon_socket(
    dir: &Path,
    name: &str,
    timeout: Duration,
) -> Result<UnixStream, DaemonError> {
    let (sock_path, _) = runtime::session_paths(dir, name)?;
    let deadline = Instant::now() + timeout;
    loop {
        let remaining = deadline.saturating_duration_since(Instant::now());
        if remaining.is_zero() {
            return Err(DaemonError::StartupFailed(format!(
                "timed out waiting for session '{name}' socket to become ready"
            )));
        }
        match runtime::connect_unix_with_timeout(&sock_path, remaining) {
            Ok(stream) => return Ok(stream),
            Err(RuntimeError::Io { source, .. })
                if matches!(
                    source.kind(),
                    io::ErrorKind::NotFound
                        | io::ErrorKind::ConnectionRefused
                        | io::ErrorKind::WouldBlock
                ) =>
            {
                if Instant::now() >= deadline {
                    return Err(DaemonError::StartupFailed(format!(
                        "timed out waiting for session '{name}' socket to become ready"
                    )));
                }
                std::thread::sleep(Duration::from_millis(15));
            }
            Err(RuntimeError::ConnectTimeout { .. }) => {
                return Err(DaemonError::StartupFailed(format!(
                    "timed out waiting for session '{name}' socket to become ready"
                )));
            }
            Err(e) => return Err(DaemonError::Runtime(e)),
        }
    }
}
