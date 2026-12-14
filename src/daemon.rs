//! Per-session isolated background daemon (`stay __daemon`) and single-threaded `polling` event loop.
//!
//! Architectural invariants enforced here (ADR-001, ADR-002, ADR-003):
//! - One isolated OS daemon process per named session; no central daemon.
//! - Started via `current_exe()` re-exec + `pre_exec(setsid, SIGHUP=SIG_IGN)` + readiness pipe.
//! - Holds lifetime `flock(LOCK_EX | LOCK_NB)` on `<name>.lock`.
//! - Single-threaded `polling` event loop (zero `tokio` dependency).
//! - Live passthrough + shadow VT update; `Event::PtyWrite` ONLY written back when detached.
//! - Atomic attach/takeover barrier: drain PTY -> shadow resize -> queue Snapshot+ModeState ->
//!   switch to LiveStreaming -> `TIOCSWINSZ`/`SIGWINCH`.
//! - Slow client backpressure isolation: 4 MiB queue cap drops slow client rather than stalling PTY.
//! - Graceful kill sends `SIGHUP + SIGTERM + SIGCONT` to `-child_pgid`, escalating to `SIGKILL` after 4s.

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
use stay_vt::{DetachCleanupState, ScrollbackLimit, ShadowTerminal};
use thiserror::Error;

use crate::proto::{
    DetachReason, Frame, FrameReader, ProtoOrOverflow, ReadStatus, SessionStatus, WriteQueue,
    MAX_CLIENT_QUEUE_BYTES,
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
const KILL_GRACE_PERIOD: Duration = Duration::from_secs(4);
const SIGKILL_REAP_TIMEOUT: Duration = Duration::from_secs(1);
const MAX_PTY_WRITE_BUF: usize = 256 * 1024;
const MAX_PTY_READ_PER_TICK: usize = 256 * 1024;
const MAX_PTY_BARRIER_DRAIN: usize = 1024 * 1024;

#[derive(Debug, Error)]
pub enum DaemonError {
    #[error("failed to locate stay executable: {0}")]
    CurrentExe(#[source] io::Error),

    #[error("failed to create daemon readiness pipe: {0}")]
    Pipe(#[source] io::Error),

    #[error("failed to spawn daemon process: {0}")]
    Spawn(#[source] io::Error),

    #[error("daemon failed to start: {0}")]
    StartupFailed(String),

    #[error("runtime error: {0}")]
    Runtime(#[from] RuntimeError),

    #[error("I/O error: {0}")]
    Io(#[from] io::Error),
}

#[derive(Debug, Clone)]
pub struct DaemonConfig {
    pub runtime_dir: PathBuf,
    pub name: String,
    pub cols: u16,
    pub rows: u16,
    pub pixel_w: u16,
    pub pixel_h: u16,
    pub scrollback: ScrollbackLimit,
    pub command: Vec<String>,
    pub readiness_fd: Option<RawFd>,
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
    let (read_fd, write_fd) = pipe_with(PipeFlags::CLOEXEC)
        .map_err(|e| DaemonError::Pipe(io::Error::from(e)))?;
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
            // Allow the daemon child to inherit the readiness pipe write end.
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

    // Drop write end in parent immediately so EOF arrives if daemon exits early.
    drop(write_fd);

    let mut reader = unsafe { std::fs::File::from_raw_fd(rustix::fd::IntoRawFd::into_raw_fd(read_fd)) };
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
pub fn run_daemon(config: DaemonConfig) -> i32 {
    // Restrictive umask for daemon process (single-threaded) and ignore SIGHUP/SIGPIPE.
    unsafe {
        libc::umask(0o077);
        libc::signal(libc::SIGHUP, libc::SIG_IGN);
        libc::signal(libc::SIGPIPE, libc::SIG_IGN);
    }

    let mut readiness = config.readiness_fd.map(|fd| unsafe {
        // Re-arm FD_CLOEXEC immediately so the spawned PTY child never inherits
        // the readiness pipe write end and holds EOF open.
        libc::fcntl(fd, libc::F_SETFD, libc::FD_CLOEXEC);
        std::fs::File::from_raw_fd(fd)
    });

    match run_daemon_inner(&config, &mut readiness) {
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

struct ActiveClient {
    stream: UnixStream,
    reader: FrameReader,
    write_queue: WriteQueue,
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
    deadline: Instant,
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
    pty_master: OwnedFd,
    pty_eof: bool,
    pty_write_buf: VecDeque<u8>,
    sig_read: UnixStream,
    term_requested: Arc<AtomicBool>,

    shadow: ShadowTerminal,
    last_sent_mode: DetachCleanupState,

    active_client: Option<ActiveClient>,
    pending_conns: HashMap<usize, PendingConn>,
    draining_conns: HashMap<usize, DrainingConn>,
    kill_waiters: HashMap<usize, KillWaiter>,
    next_key: usize,

    kill_deadline: Option<Instant>,
    sigkill_sent: bool,
    child_exit: Option<ChildExit>,
}

fn run_daemon_inner(
    config: &DaemonConfig,
    readiness: &mut Option<std::fs::File>,
) -> Result<(), DaemonInitOutcome> {
    let mut lock = match runtime::acquire_session_lock(&config.runtime_dir, &config.name) {
        Ok(l) => l,
        Err(RuntimeError::AlreadyLocked { .. }) => return Err(DaemonInitOutcome::AlreadyLocked),
        Err(e) => return Err(DaemonInitOutcome::Fatal(e.to_string())),
    };

    let (pty, init_cols, init_rows) = pty::open_pty(
        config.cols,
        config.rows,
        config.pixel_w,
        config.pixel_h,
    )
    .map_err(|e| DaemonInitOutcome::Fatal(e.to_string()))?;

    let listener = runtime::bind_session_socket(&lock)
        .map_err(|e| DaemonInitOutcome::Fatal(e.to_string()))?;
    listener
        .set_nonblocking(true)
        .map_err(|e| DaemonInitOutcome::Fatal(format!("failed to set listener nonblocking: {e}")))?;

    let (child, child_pgid, resolved_cmd) =
        pty::spawn_in_pty(pty.user, &config.name, &config.command)
            .map_err(|e| DaemonInitOutcome::Fatal(e.to_string()))?;
    let child_pid = child.id() as i32;
    // We reap `child` directly via `try_wait_child(child_pid)` on SIGCHLD.
    std::mem::forget(child);

    let daemon_pid = std::process::id();
    let created_at = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|d| d.as_secs())
        .unwrap_or(0);

    lock.write_metadata(&LockMetadata {
        daemon_pid,
        child_pgid: child_pgid as u32,
        created_at,
    })
    .map_err(|e| DaemonInitOutcome::Fatal(e.to_string()))?;

    // Self-pipe for SIGCHLD / SIGTERM / SIGINT into `polling::Poller`.
    let (sig_read, sig_write) = UnixStream::pair()
        .map_err(|e| DaemonInitOutcome::Fatal(format!("failed to create signal pipe: {e}")))?;
    sig_read
        .set_nonblocking(true)
        .map_err(|e| DaemonInitOutcome::Fatal(format!("failed to set signal pipe nonblocking: {e}")))?;
    sig_write
        .set_nonblocking(true)
        .map_err(|e| DaemonInitOutcome::Fatal(format!("failed to set signal pipe nonblocking: {e}")))?;

    let term_requested = Arc::new(AtomicBool::new(false));
    let flag_term_id =
        signal_hook::flag::register(libc::SIGTERM, Arc::clone(&term_requested))
            .map_err(|e| DaemonInitOutcome::Fatal(format!("failed to register SIGTERM flag: {e}")))?;
    let flag_int_id =
        signal_hook::flag::register(libc::SIGINT, Arc::clone(&term_requested))
            .map_err(|e| DaemonInitOutcome::Fatal(format!("failed to register SIGINT flag: {e}")))?;

    let sig_write_chld = sig_write
        .try_clone()
        .map_err(|e| DaemonInitOutcome::Fatal(e.to_string()))?;
    let sig_write_term = sig_write
        .try_clone()
        .map_err(|e| DaemonInitOutcome::Fatal(e.to_string()))?;
    let sig_chld_id = signal_hook::low_level::pipe::register(libc::SIGCHLD, sig_write_chld)
        .map_err(|e| DaemonInitOutcome::Fatal(format!("failed to register SIGCHLD: {e}")))?;
    let sig_term_id = signal_hook::low_level::pipe::register(libc::SIGTERM, sig_write_term)
        .map_err(|e| DaemonInitOutcome::Fatal(format!("failed to register SIGTERM: {e}")))?;
    let sig_int_id = signal_hook::low_level::pipe::register(libc::SIGINT, sig_write)
        .map_err(|e| DaemonInitOutcome::Fatal(format!("failed to register SIGINT: {e}")))?;

    let poller = Poller::new()
        .map_err(|e| DaemonInitOutcome::Fatal(format!("failed to create poller: {e}")))?;

    let shadow = ShadowTerminal::new(init_cols, init_rows, config.scrollback);
    let initial_mode = shadow.cleanup_state();
    let shadow_stats = shadow.stats();

    unsafe {
        poller
            .add(&listener, Event::readable(KEY_LISTENER))
            .map_err(|e| DaemonInitOutcome::Fatal(e.to_string()))?;
        poller
            .add(&pty.controller, Event::readable(KEY_PTY))
            .map_err(|e| DaemonInitOutcome::Fatal(e.to_string()))?;
        poller
            .add(&sig_read, Event::readable(KEY_SIGNAL))
            .map_err(|e| DaemonInitOutcome::Fatal(e.to_string()))?;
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
        pty_master: pty.controller,
        pty_eof: false,
        pty_write_buf: VecDeque::new(),
        sig_read,
        term_requested,
        shadow,
        last_sent_mode: initial_mode,
        active_client: None,
        pending_conns: HashMap::new(),
        draining_conns: HashMap::new(),
        kill_waiters: HashMap::new(),
        next_key: KEY_DYNAMIC_START,
        kill_deadline: None,
        sigkill_sent: false,
        child_exit: None,
    };

    // Signal readiness to client AFTER lock, bind, spawn, and poller setup are complete.
    send_readiness(readiness, "OK\n");

    state.run_loop();
    state.shutdown_and_cleanup(lock);

    signal_hook::low_level::unregister(sig_chld_id);
    signal_hook::low_level::unregister(sig_term_id);
    signal_hook::low_level::unregister(sig_int_id);
    signal_hook::low_level::unregister(flag_term_id);
    signal_hook::low_level::unregister(flag_int_id);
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

    fn run_loop(&mut self) {
        let mut events = Events::new();

        // Check in case child exited before we entered the event loop.
        if let Ok(Some(exit)) = pty::try_wait_child(self.child_pid) {
            self.child_exit = Some(exit);
        }

        while self.child_exit.is_none() {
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

        // Child has exited (or forced shutdown). Drain remaining PTY output before sending SessionExited!
        self.final_pty_drain();
        self.notify_exit_and_flush();
    }

    fn compute_poll_timeout(&self) -> Option<Duration> {
        let now = Instant::now();
        let mut earliest: Option<Instant> = self.kill_deadline;

        if self.pty_eof {
            // Waiting briefly for SIGCHLD/waitpid after PTY EIO.
            let t = now + Duration::from_millis(20);
            earliest = Some(match earliest {
                Some(e) => e.min(t),
                None => t,
            });
        }

        for p in self.pending_conns.values() {
            let deadline = p.created_at + PENDING_TIMEOUT;
            earliest = Some(match earliest {
                Some(e) => e.min(deadline),
                None => deadline,
            });
        }

        for d in self.draining_conns.values() {
            earliest = Some(match earliest {
                Some(e) => e.min(d.deadline),
                None => d.deadline,
            });
        }

        earliest.map(|t| t.saturating_duration_since(now))
    }

    fn sweep_timeouts(&mut self) {
        let now = Instant::now();

        // Check if child exited when PTY hit EOF.
        if self.pty_eof && self.child_exit.is_none() {
            if let Ok(Some(exit)) = pty::try_wait_child(self.child_pid) {
                self.child_exit = Some(exit);
            }
        }

        // Sweep expired pending connections.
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

        // Sweep expired draining connections.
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

        // Check kill grace timer -> escalate to SIGKILL.
        if let Some(deadline) = self.kill_deadline {
            if now >= deadline {
                if let Ok(Some(exit)) = pty::try_wait_child(self.child_pid) {
                    self.child_exit = Some(exit);
                    return;
                }
                if !self.sigkill_sent {
                    let _ = pty::kill_process_group(self.child_pgid, libc::SIGKILL);
                    self.sigkill_sent = true;
                    self.kill_deadline = Some(now + SIGKILL_REAP_TIMEOUT);
                } else {
                    // Fallback if child could not be reaped after SIGKILL timeout.
                    self.child_exit = Some(ChildExit {
                        exit_code: None,
                        signal: Some(libc::SIGKILL),
                    });
                }
            }
        }
    }

    fn handle_listener_ready(&mut self) {
        loop {
            match self.listener.accept() {
                Ok((stream, _addr)) => {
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
        let _ = self
            .poller
            .modify(&self.listener, Event::readable(KEY_LISTENER));
    }

    fn handle_signal_pipe(&mut self) {
        // Drain self-pipe first (correct self-pipe ordering).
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

        // First check if child exited (SIGCHLD).
        if let Ok(Some(exit)) = pty::try_wait_child(self.child_pid) {
            self.child_exit = Some(exit);
        } else if self.term_requested.swap(false, Ordering::SeqCst) {
            // Daemon received SIGTERM/SIGINT -> gracefully terminate child process group.
            self.initiate_kill(false);
        }

        let _ = self
            .poller
            .modify(&self.sig_read, Event::readable(KEY_SIGNAL));
    }

    fn handle_pty_readable(&mut self) {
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

        if self.pty_eof {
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
                if mode_changed {
                    if client.write_queue.push_frame(&Frame::ModeState(new_mode)).is_err() {
                        disconnect = true;
                    }
                }
                if !disconnect {
                    match client.write_queue.push_frame(&Frame::Output(chunk.to_vec())) {
                        Ok(()) => {
                            if let Err(e) = client.write_queue.flush_to(&mut client.stream) {
                                let _ = e;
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
            // Detached: answer terminal queries (DSR/DA/etc.) via PTY master so TUI never stalls.
            for reply in replies {
                self.enqueue_pty_write(&reply);
            }
        }
    }

    fn enqueue_pty_write(&mut self, data: &[u8]) {
        if data.is_empty() || self.pty_eof {
            return;
        }
        let avail = MAX_PTY_WRITE_BUF.saturating_sub(self.pty_write_buf.len());
        let to_push = data.len().min(avail);
        self.pty_write_buf.extend(&data[..to_push]);
        self.flush_pty_writes();
        self.rearm_pty();
    }

    fn flush_pty_writes(&mut self) {
        if self.pty_eof {
            self.pty_write_buf.clear();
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
    }

    fn rearm_pty(&mut self) {
        if self.pty_eof {
            let _ = self.poller.delete(&self.pty_master);
        } else {
            let writable = !self.pty_write_buf.is_empty();
            let _ = self
                .poller
                .modify(&self.pty_master, Event::new(KEY_PTY, true, writable));
        }
    }

    fn rearm_active_client(&mut self) {
        if let Some(ref client) = self.active_client {
            let writable = !client.write_queue.is_empty();
            let _ = self
                .poller
                .modify(&client.stream, Event::new(KEY_CLIENT, true, writable));
        }
    }

    fn drop_active_client(&mut self) {
        if let Some(client) = self.active_client.take() {
            let _ = self.poller.delete(&client.stream);
        }
    }

    fn detach_active_client(&mut self, reason: DetachReason) {
        let Some(mut client) = self.active_client.take() else {
            return;
        };
        let _ = client
            .write_queue
            .push_priority_frame(&Frame::Detached { reason });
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
                    DrainingConn {
                        stream: client.stream,
                        write_queue: client.write_queue,
                        deadline: Instant::now() + DRAIN_TIMEOUT,
                    },
                );
            } else {
                let _ = self.poller.delete(&client.stream);
            }
        }
    }

    fn handle_active_client_event(&mut self, ev: Event) {
        let mut disconnect = false;
        let mut frames = Vec::new();

        if let Some(ref mut client) = self.active_client {
            if ev.writable {
                if client.write_queue.flush_to(&mut client.stream).is_err() {
                    disconnect = true;
                }
            }
            if !disconnect && ev.readable {
                match client.reader.read_from(&mut client.stream) {
                    Ok(ReadStatus::Eof) => disconnect = true,
                    Ok(ReadStatus::Progress | ReadStatus::WouldBlock) => loop {
                        match client.reader.next_frame() {
                            Ok(Some(f)) => frames.push(f),
                            Ok(None) => break,
                            Err(_) => {
                                disconnect = true;
                                break;
                            }
                        }
                    },
                    Err(_) => disconnect = true,
                }
            }
        }

        for frame in frames {
            if self.active_client.is_none() {
                break;
            }
            self.handle_live_client_frame(frame);
        }

        if disconnect {
            self.drop_active_client();
        } else {
            self.rearm_active_client();
        }
    }

    fn handle_live_client_frame(&mut self, frame: Frame) {
        match frame {
            Frame::Input(data) => {
                self.enqueue_pty_write(&data);
            }
            Frame::Resize {
                cols,
                rows,
                pixel_w,
                pixel_h,
            } => {
                if cols == 0 || rows == 0 {
                    // 0x0 safety invariant: ignore completely.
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
                    if let Some(ref mut client) = self.active_client {
                        let _ = client.write_queue.push_frame(&Frame::ModeState(new_mode));
                        let _ = client.write_queue.flush_to(&mut client.stream);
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
            Frame::DetachReq { .. } => {
                self.detach_active_client(DetachReason::Manual);
            }
            Frame::KillReq { force, .. } => {
                self.initiate_kill(force);
            }
            Frame::StatusReq { .. } => {
                let status = self.build_status();
                if let Some(ref mut client) = self.active_client {
                    let _ = client
                        .write_queue
                        .push_priority_frame(&Frame::StatusResp(status));
                    let _ = client.write_queue.flush_to(&mut client.stream);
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
                // Keep connection open until child exits so `stay kill` receives SessionExited.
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
                self.perform_atomic_attach(pending, cols, rows, pixel_w, pixel_h);
            }
            _ => {
                self.send_pending_response(
                    key,
                    pending,
                    Frame::Error("expected Attach, StatusReq, DetachReq, or KillReq as first frame".to_string()),
                );
            }
        }
    }

    fn send_pending_response(&mut self, key: usize, mut pending: PendingConn, frame: Frame) {
        let _ = pending.write_queue.push_priority_frame(&frame);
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

    /// Atomic attach & takeover cutover barrier (ADR-003):
    /// 1. Notify & gracefully disconnect existing client (Takeover).
    /// 2. Non-blockingly drain all immediately readable PTY bytes into `shadow`.
    /// 3. If non-zero dimensions changed, resize `shadow` first.
    /// 4. Queue `Snapshot` + `ModeState` at head of new client's FIFO.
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
        // 1. Gracefully take over any existing client.
        if self.active_client.is_some() {
            self.detach_active_client(DetachReason::Takeover);
        }

        // 2. Drain immediately readable PTY bytes into shadow_term (discarding PtyWrite).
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

        // 3. Resize shadow terminal BEFORE snapshot if non-zero dimensions changed.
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

        // 4. Serialize snapshot + mode state into head of new client's FIFO.
        let snapshot = self.shadow.serialize_snapshot();
        let mode_state = self.shadow.cleanup_state();
        self.last_sent_mode = mode_state;

        let mut write_queue = WriteQueue::new(MAX_CLIENT_QUEUE_BYTES);
        if write_queue
            .push_priority_frame(&Frame::Snapshot(snapshot))
            .is_err()
            || write_queue
                .push_priority_frame(&Frame::ModeState(mode_state))
                .is_err()
        {
            let _ = self.poller.delete(&pending.stream);
            return;
        }

        // 5. Promote pending connection to active LiveStreaming client.
        let mut client = ActiveClient {
            stream: pending.stream,
            reader: pending.reader,
            write_queue,
        };
        if client.write_queue.flush_to(&mut client.stream).is_err() {
            let _ = self.poller.delete(&client.stream);
            return;
        }
        let writable = !client.write_queue.is_empty();
        if self
            .poller
            .modify(&client.stream, Event::new(KEY_CLIENT, true, writable))
            .is_err()
        {
            let _ = self.poller.delete(&client.stream);
            return;
        }

        // Drain any frames already pipelined behind Attach.
        let mut pipelined = Vec::new();
        while let Ok(Some(f)) = client.reader.next_frame() {
            pipelined.push(f);
        }
        self.active_client = Some(client);

        // 6. ONLY NOW invoke TIOCSWINSZ so SIGWINCH redraw strictly follows Snapshot.
        if needs_winsz && !self.pty_eof {
            let _ = pty::set_pty_winsize(
                &self.pty_master,
                self.current_cols,
                self.current_rows,
                self.current_pixel_w,
                self.current_pixel_h,
            );
        }

        for frame in pipelined {
            if self.active_client.is_none() {
                break;
            }
            self.handle_live_client_frame(frame);
        }
        self.rearm_active_client();
    }

    fn handle_draining_event(&mut self, key: usize) {
        let Some(mut d) = self.draining_conns.remove(&key) else {
            return;
        };
        let done = d.write_queue.flush_to(&mut d.stream).unwrap_or(true);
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
        if force {
            let _ = pty::kill_process_group(self.child_pgid, libc::SIGKILL);
            self.sigkill_sent = true;
            self.kill_deadline = Some(now + SIGKILL_REAP_TIMEOUT);
        } else if self.kill_deadline.is_none() {
            // ADR-002: send SIGHUP + SIGTERM + SIGCONT to cover interactive bash ignoring SIGTERM
            // and wake any stopped job groups.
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

    /// Drain all trailing bytes from PTY master after child exit so nothing printed right before
    /// exit is lost.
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

    /// Push `SessionExited` to active client and kill waiters, then flush non-blockingly up to 500ms.
    fn notify_exit_and_flush(&mut self) {
        let exit = self.child_exit.unwrap_or(ChildExit {
            exit_code: Some(0),
            signal: None,
        });
        let exit_frame = Frame::SessionExited {
            exit_code: exit.exit_code,
            signal: exit.signal,
        };

        if let Some(ref mut client) = self.active_client {
            let _ = client.write_queue.push_priority_frame(&exit_frame);
            let _ = client.write_queue.flush_to(&mut client.stream);
        }

        for waiter in self.kill_waiters.values_mut() {
            let _ = waiter.write_queue.push_priority_frame(&exit_frame);
            let _ = waiter.write_queue.flush_to(&mut waiter.stream);
        }

        // Move everything with pending outbound bytes into `draining_conns` and flush until empty or timeout.
        let flush_deadline = Instant::now() + DRAIN_TIMEOUT;

        if let Some(client) = self.active_client.take() {
            if !client.write_queue.is_empty() {
                let k = self.alloc_key();
                if self.poller.modify(&client.stream, Event::writable(k)).is_ok() {
                    self.draining_conns.insert(
                        k,
                        DrainingConn {
                            stream: client.stream,
                            write_queue: client.write_queue,
                            deadline: flush_deadline,
                        },
                    );
                } else {
                    let _ = self.poller.delete(&client.stream);
                }
            } else {
                let _ = self.poller.delete(&client.stream);
            }
        }

        let waiters: Vec<(usize, KillWaiter)> = self.kill_waiters.drain().collect();
        for (_old_k, w) in waiters {
            if !w.write_queue.is_empty() {
                let k = self.alloc_key();
                if self.poller.modify(&w.stream, Event::writable(k)).is_ok() {
                    self.draining_conns.insert(
                        k,
                        DrainingConn {
                            stream: w.stream,
                            write_queue: w.write_queue,
                            deadline: flush_deadline,
                        },
                    );
                } else {
                    let _ = self.poller.delete(&w.stream);
                }
            } else {
                let _ = self.poller.delete(&w.stream);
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
        let _ = self.poller.delete(&self.listener);
        if !self.pty_eof {
            let _ = self.poller.delete(&self.pty_master);
        }
        let _ = self.poller.delete(&self.sig_read);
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

/// Wait briefly for a concurrently starting daemon's socket to become connectable.
pub fn wait_for_daemon_socket(dir: &Path, name: &str, timeout: Duration) -> Result<UnixStream, DaemonError> {
    let (sock_path, _) = runtime::session_paths(dir, name)?;
    let deadline = Instant::now() + timeout;
    loop {
        match UnixStream::connect(&sock_path) {
            Ok(stream) => return Ok(stream),
            Err(e)
                if matches!(
                    e.kind(),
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
            Err(e) => return Err(DaemonError::Io(e)),
        }
    }
}
