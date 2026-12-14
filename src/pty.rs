//! Linux PTY, termios, child spawning, process-group signaling, bounded stdout helpers,
//! and lifetime-safe RAII `TerminalGuard`.

use std::ffi::CStr;
use std::io;
use std::os::fd::{AsFd, AsRawFd, BorrowedFd, OwnedFd, RawFd};
use std::os::unix::process::CommandExt;
use std::path::Path;
use std::process::{Child, Command, Stdio};
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant};

use rustix::fs::{fcntl_getfl, fcntl_setfl, OFlags};
use rustix::process::getuid;
use rustix::termios::{self, OptionalActions, Termios, Winsize};
use rustix_openpty::Pty;
use stay_vt::{DetachCleanupState, ShadowTerminal};
use thiserror::Error;

pub const DEFAULT_COLS: u16 = 80;
pub const DEFAULT_ROWS: u16 = 24;
/// Bounded timeout for writing detach cleanup bytes to outer stdout after `termios` restoration.
const CLEANUP_WRITE_TIMEOUT: Duration = Duration::from_millis(100);

#[derive(Debug, Error)]
pub enum PtyError {
    #[error("failed to open PTY: {0}")]
    OpenPty(#[source] io::Error),

    #[error("failed to configure PTY flags: {0}")]
    ConfigureFlags(#[source] io::Error),

    #[error("failed to spawn child process '{cmd}': {source}")]
    SpawnChild {
        cmd: String,
        #[source]
        source: io::Error,
    },

    #[error("termios operation failed: {0}")]
    Termios(#[source] io::Error),
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct ChildExit {
    pub exit_code: Option<i32>,
    pub signal: Option<i32>,
}

/// Normalize a requested PTY size so 0x0 is never passed to the kernel PTY.
pub fn normalize_initial_winsize(
    cols: u16,
    rows: u16,
    pixel_w: u16,
    pixel_h: u16,
) -> (u16, u16, u16, u16) {
    if cols == 0 || rows == 0 {
        (DEFAULT_COLS, DEFAULT_ROWS, 0, 0)
    } else {
        (cols, rows, pixel_w, pixel_h)
    }
}

/// Open a Linux PTY pair with `O_CLOEXEC` on both ends, `O_NONBLOCK` on master,
/// and a guaranteed non-zero initial `TIOCSWINSZ`.
pub fn open_pty(
    cols: u16,
    rows: u16,
    pixel_w: u16,
    pixel_h: u16,
) -> Result<(Pty, u16, u16), PtyError> {
    let (init_cols, init_rows, init_pw, init_ph) =
        normalize_initial_winsize(cols, rows, pixel_w, pixel_h);
    let winsize = Winsize {
        ws_row: init_rows,
        ws_col: init_cols,
        ws_xpixel: init_pw,
        ws_ypixel: init_ph,
    };

    let pty = rustix_openpty::openpty(None, Some(&winsize))
        .map_err(|e| PtyError::OpenPty(io::Error::from(e)))?;

    let flags = fcntl_getfl(&pty.controller)
        .map_err(|e| PtyError::ConfigureFlags(io::Error::from(e)))?;
    fcntl_setfl(&pty.controller, flags | OFlags::NONBLOCK)
        .map_err(|e| PtyError::ConfigureFlags(io::Error::from(e)))?;

    Ok((pty, init_cols, init_rows))
}

/// Resolve the user's default interactive shell (`$SHELL` -> passwd `pw_shell` -> `/bin/sh`).
pub fn resolve_default_shell() -> String {
    if let Ok(shell) = std::env::var("SHELL") {
        if !shell.is_empty() {
            return shell;
        }
    }
    if let Some(pw_shell) = passwd_shell() {
        if !pw_shell.is_empty() {
            return pw_shell;
        }
    }
    "/bin/sh".to_string()
}

fn passwd_shell() -> Option<String> {
    let uid = getuid().as_raw();
    let mut pwd = std::mem::MaybeUninit::<libc::passwd>::uninit();
    let mut buf = vec![0u8; 4096];
    let mut result: *mut libc::passwd = std::ptr::null_mut();

    loop {
        let rc = unsafe {
            libc::getpwuid_r(
                uid,
                pwd.as_mut_ptr(),
                buf.as_mut_ptr().cast::<libc::c_char>(),
                buf.len(),
                &mut result,
            )
        };
        if rc == libc::ERANGE && buf.len() < 1024 * 1024 {
            buf.resize(buf.len() * 2, 0);
            continue;
        }
        if rc != 0 || result.is_null() {
            return None;
        }
        let pw = unsafe { pwd.assume_init() };
        if pw.pw_shell.is_null() {
            return None;
        }
        let s = unsafe { CStr::from_ptr(pw.pw_shell) }
            .to_str()
            .ok()?
            .to_string();
        return Some(s);
    }
}

/// Spawn a child process attached to the PTY slave, preserving full outer environment,
/// restoring the caller's original `umask` (`#8`), and injecting both `STAY_SESSION=<name>`
/// and `STAY_RUNTIME_DIR=<canonical_runtime_dir>` (`#25`).
///
/// Consumes `slave_fd` so the parent daemon closes the slave immediately after spawn.
/// Does NOT call `close_range` in `pre_exec` (`#7`) so Rust `std::process::Command`'s internal
/// exec-error pipe reports `ENOENT` immediately; all daemon FDs carry `O_CLOEXEC`.
pub fn spawn_in_pty(
    slave_fd: OwnedFd,
    session_name: &str,
    runtime_dir: &Path,
    orig_umask: libc::mode_t,
    command: &[String],
) -> Result<(Child, i32, Vec<String>), PtyError> {
    let resolved_cmd: Vec<String> = if command.is_empty() {
        vec![resolve_default_shell()]
    } else {
        command.to_vec()
    };

    let program = &resolved_cmd[0];
    let args = &resolved_cmd[1..];
    let slave_raw: RawFd = slave_fd.as_raw_fd();

    let canonical_rt = std::fs::canonicalize(runtime_dir).unwrap_or_else(|_| {
        if runtime_dir.is_absolute() {
            runtime_dir.to_path_buf()
        } else {
            std::env::current_dir()
                .map(|c| c.join(runtime_dir))
                .unwrap_or_else(|_| runtime_dir.to_path_buf())
        }
    });

    let mut cmd = Command::new(program);
    cmd.args(args);
    cmd.env("STAY_SESSION", session_name);
    cmd.env("STAY_RUNTIME_DIR", &canonical_rt);
    cmd.stdin(Stdio::null());
    cmd.stdout(Stdio::null());
    cmd.stderr(Stdio::null());

    // SAFETY: pre_exec only calls async-signal-safe POSIX/libc functions.
    unsafe {
        cmd.pre_exec(move || {
            // Restore original user umask so daemon's restrictive 0o077 does not pollute child shell.
            libc::umask(orig_umask);

            // Reset common signals to SIG_DFL.
            const SIGNALS: &[libc::c_int] = &[
                libc::SIGHUP,
                libc::SIGINT,
                libc::SIGQUIT,
                libc::SIGPIPE,
                libc::SIGALRM,
                libc::SIGTERM,
                libc::SIGUSR1,
                libc::SIGUSR2,
                libc::SIGCHLD,
                libc::SIGCONT,
                libc::SIGTSTP,
                libc::SIGTTIN,
                libc::SIGTTOU,
                libc::SIGWINCH,
            ];
            for &sig in SIGNALS {
                libc::signal(sig, libc::SIG_DFL);
            }

            // Clear signal mask so child does not inherit blocked signals.
            let mut empty_set: libc::sigset_t = std::mem::zeroed();
            if libc::sigemptyset(&mut empty_set) != 0 {
                return Err(io::Error::last_os_error());
            }
            if libc::sigprocmask(libc::SIG_SETMASK, &empty_set, std::ptr::null_mut()) != 0 {
                return Err(io::Error::last_os_error());
            }

            // Start new session and become process group leader (pgid == child pid).
            if libc::setsid() == -1 {
                return Err(io::Error::last_os_error());
            }

            // Acquire PTY slave as controlling terminal.
            if libc::ioctl(slave_raw, libc::TIOCSCTTY as _, 0) == -1 {
                return Err(io::Error::last_os_error());
            }

            // Wire stdin, stdout, stderr to PTY slave (dup2 clears FD_CLOEXEC on 0/1/2).
            for target_fd in 0..=2 {
                if slave_raw != target_fd {
                    if libc::dup2(slave_raw, target_fd) == -1 {
                        return Err(io::Error::last_os_error());
                    }
                } else {
                    let fd_flags = libc::fcntl(target_fd, libc::F_GETFD);
                    if fd_flags != -1 {
                        libc::fcntl(target_fd, libc::F_SETFD, fd_flags & !libc::FD_CLOEXEC);
                    }
                }
            }

            if slave_raw > 2 {
                libc::close(slave_raw);
            }
            Ok(())
        });
    }

    let child = cmd.spawn().map_err(|source| PtyError::SpawnChild {
        cmd: resolved_cmd.join(" "),
        source,
    })?;

    drop(slave_fd);

    let pgid = child.id() as i32;
    Ok((child, pgid, resolved_cmd))
}

/// Update PTY window size via `TIOCSWINSZ`. Strictly ignores 0x0 dimensions.
pub fn set_pty_winsize(
    master: impl AsFd,
    cols: u16,
    rows: u16,
    pixel_w: u16,
    pixel_h: u16,
) -> io::Result<()> {
    if cols == 0 || rows == 0 {
        return Ok(());
    }
    let ws = Winsize {
        ws_row: rows,
        ws_col: cols,
        ws_xpixel: pixel_w,
        ws_ypixel: pixel_h,
    };
    termios::tcsetwinsize(master, ws).map_err(io::Error::from)
}

/// Query terminal window size via `TIOCGWINSZ`.
pub fn get_terminal_winsize(fd: impl AsFd) -> Option<(u16, u16, u16, u16)> {
    let ws = termios::tcgetwinsize(fd).ok()?;
    Some((ws.ws_col, ws.ws_row, ws.ws_xpixel, ws.ws_ypixel))
}

/// Send a signal to an entire process group (`kill(-pgid, sig)`).
pub fn kill_process_group(pgid: i32, sig: libc::c_int) -> io::Result<()> {
    if pgid <= 0 {
        return Err(io::Error::new(
            io::ErrorKind::InvalidInput,
            format!("invalid pgid {pgid}"),
        ));
    }
    let rc = unsafe { libc::kill(-pgid, sig) };
    if rc == 0 {
        Ok(())
    } else {
        let err = io::Error::last_os_error();
        if err.raw_os_error() == Some(libc::ESRCH) {
            Ok(())
        } else {
            Err(err)
        }
    }
}

/// Check whether ANY process in process group `-pgid` is still alive (`kill(-pgid, 0) != ESRCH`).
pub fn pgid_is_alive(pgid: i32) -> bool {
    if pgid <= 0 {
        return false;
    }
    let rc = unsafe { libc::kill(-pgid, 0) };
    if rc == 0 {
        true
    } else {
        io::Error::last_os_error().raw_os_error() != Some(libc::ESRCH)
    }
}

/// Non-blocking `waitpid(pid, WNOHANG)`. Returns `Some(ChildExit)` when child terminated.
pub fn try_wait_child(pid: i32) -> io::Result<Option<ChildExit>> {
    let mut status: libc::c_int = 0;
    loop {
        let rc = unsafe { libc::waitpid(pid, &mut status, libc::WNOHANG) };
        if rc == 0 {
            return Ok(None);
        }
        if rc == pid {
            if libc::WIFEXITED(status) {
                return Ok(Some(ChildExit {
                    exit_code: Some(libc::WEXITSTATUS(status)),
                    signal: None,
                }));
            }
            if libc::WIFSIGNALED(status) {
                return Ok(Some(ChildExit {
                    exit_code: None,
                    signal: Some(libc::WTERMSIG(status)),
                }));
            }
            return Ok(None);
        }
        let err = io::Error::last_os_error();
        if err.kind() == io::ErrorKind::Interrupted {
            continue;
        }
        if err.raw_os_error() == Some(libc::ECHILD) {
            return Ok(Some(ChildExit {
                exit_code: Some(0),
                signal: None,
            }));
        }
        return Err(err);
    }
}

/// Best-effort bounded non-blocking-style write to a raw FD using `poll(POLLOUT)` so cleanup
/// writes never hang indefinitely if the outer PTY stopped reading (`#14`).
pub fn write_all_bounded_fd(fd: RawFd, mut data: &[u8], timeout: Duration) {
    let deadline = Instant::now() + timeout;
    while !data.is_empty() {
        let now = Instant::now();
        if now >= deadline {
            break;
        }
        let rem_ms = deadline
            .saturating_duration_since(now)
            .as_millis()
            .clamp(1, i32::MAX as u128) as i32;
        let mut pfd = libc::pollfd {
            fd,
            events: libc::POLLOUT,
            revents: 0,
        };
        let prc = unsafe { libc::poll(&mut pfd, 1, rem_ms) };
        if prc <= 0 {
            if prc == -1 && io::Error::last_os_error().kind() == io::ErrorKind::Interrupted {
                continue;
            }
            break;
        }
        if (pfd.revents & (libc::POLLERR | libc::POLLHUP | libc::POLLNVAL)) != 0 {
            break;
        }
        if (pfd.revents & libc::POLLOUT) == 0 {
            continue;
        }
        let chunk = &data[..data.len().min(4096)];
        let rc = unsafe { libc::write(fd, chunk.as_ptr().cast(), chunk.len()) };
        if rc > 0 {
            data = &data[rc as usize..];
        } else if rc == -1 {
            let err = io::Error::last_os_error();
            if err.kind() == io::ErrorKind::Interrupted {
                continue;
            }
            break;
        } else {
            break;
        }
    }
}

struct SharedRestoreState {
    tty_fd: OwnedFd,
    stdout_fd: OwnedFd,
    orig_termios: Termios,
    last_mode: Option<DetachCleanupState>,
    restored: bool,
}

impl SharedRestoreState {
    fn restore_once(&mut self) {
        if self.restored {
            return;
        }
        self.restored = true;
        // 1. ALWAYS restore original termios FIRST (never blocked by stalled stdout).
        let _ = termios::tcsetattr(&self.tty_fd, OptionalActions::Now, &self.orig_termios);
        // 2. Best-effort bounded cleanup write so a stalled outer PTY cannot wedge exit.
        let cleanup = ShadowTerminal::render_detach_cleanup(self.last_mode);
        write_all_bounded_fd(self.stdout_fd.as_raw_fd(), &cleanup, CLEANUP_WRITE_TIMEOUT);
    }
}

static PANIC_TERMINAL_STATE: Mutex<Option<Arc<Mutex<SharedRestoreState>>>> = Mutex::new(None);
static PANIC_HOOK_INSTALLED: AtomicBool = AtomicBool::new(false);

fn ensure_panic_hook_installed() {
    if PANIC_HOOK_INSTALLED
        .compare_exchange(false, true, Ordering::SeqCst, Ordering::SeqCst)
        .is_ok()
    {
        let prev = std::panic::take_hook();
        std::panic::set_hook(Box::new(move |info| {
            let state = PANIC_TERMINAL_STATE
                .lock()
                .ok()
                .and_then(|mut slot| slot.take());
            if let Some(st) = state {
                if let Ok(mut guard) = st.lock() {
                    guard.restore_once();
                }
            }
            prev(info);
        }));
    }
}

/// Lifetime-safe RAII guard for placing the outer terminal into raw mode.
/// Holds dedicated `dup(FD_CLOEXEC)` `OwnedFd` handles (`#34`) so neither normal drop nor the
/// global panic hook can ever operate on a closed or recycled FD number.
pub struct TerminalGuard {
    state: Arc<Mutex<SharedRestoreState>>,
}

impl TerminalGuard {
    /// Save current `termios` on `tty_fd`, duplicate `tty_fd` & `stdout_fd` as owned `FD_CLOEXEC`
    /// descriptors, install panic-hook recovery, and enter raw mode.
    pub fn enter_raw(tty_fd: BorrowedFd<'_>, stdout_fd: BorrowedFd<'_>) -> Result<Self, PtyError> {
        let dup_tty = rustix::io::fcntl_dupfd_cloexec(tty_fd, 3)
            .map_err(|e| PtyError::Termios(io::Error::from(e)))?;
        let dup_stdout = rustix::io::fcntl_dupfd_cloexec(stdout_fd, 3)
            .map_err(|e| PtyError::Termios(io::Error::from(e)))?;

        let orig =
            termios::tcgetattr(&dup_tty).map_err(|e| PtyError::Termios(io::Error::from(e)))?;

        ensure_panic_hook_installed();

        let state = Arc::new(Mutex::new(SharedRestoreState {
            tty_fd: dup_tty,
            stdout_fd: dup_stdout,
            orig_termios: orig.clone(),
            last_mode: None,
            restored: false,
        }));

        if let Ok(mut slot) = PANIC_TERMINAL_STATE.lock() {
            *slot = Some(Arc::clone(&state));
        }

        let mut raw = orig;
        raw.make_raw();
        let set_res = {
            let guard = state.lock().expect("terminal guard mutex poisoned");
            termios::tcsetattr(&guard.tty_fd, OptionalActions::Now, &raw)
        };
        if let Err(e) = set_res {
            if let Ok(mut slot) = PANIC_TERMINAL_STATE.lock() {
                *slot = None;
            }
            return Err(PtyError::Termios(io::Error::from(e)));
        }

        Ok(Self { state })
    }

    pub fn update_mode_state(&mut self, mode: DetachCleanupState) {
        if let Ok(mut guard) = self.state.lock() {
            guard.last_mode = Some(mode);
        }
    }

    pub fn last_mode(&self) -> Option<DetachCleanupState> {
        self.state.lock().ok().and_then(|g| g.last_mode)
    }

    /// Explicitly restore original `termios` and emit bounded outer terminal detach cleanup once.
    pub fn restore_and_cleanup(&mut self) {
        if let Ok(mut slot) = PANIC_TERMINAL_STATE.lock() {
            if slot
                .as_ref()
                .is_some_and(|cur| Arc::ptr_eq(cur, &self.state))
            {
                *slot = None;
            }
        }
        if let Ok(mut guard) = self.state.lock() {
            guard.restore_once();
        }
    }
}

impl Drop for TerminalGuard {
    fn drop(&mut self) {
        self.restore_and_cleanup();
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::io::Read;
    use std::os::fd::FromRawFd;
    use std::path::PathBuf;

    #[test]
    fn zero_winsize_falls_back_to_80x24() {
        assert_eq!(normalize_initial_winsize(0, 0, 100, 200), (80, 24, 0, 0));
        assert_eq!(normalize_initial_winsize(0, 30, 0, 0), (80, 24, 0, 0));
        assert_eq!(
            normalize_initial_winsize(120, 40, 960, 640),
            (120, 40, 960, 640)
        );
    }

    #[test]
    fn pty_spawn_preserves_env_umask_and_injects_stay_vars() {
        let (pty, cols, rows) = open_pty(0, 0, 0, 0).unwrap();
        assert_eq!((cols, rows), (80, 24));
        let ws = get_terminal_winsize(&pty.controller).unwrap();
        assert_eq!((ws.0, ws.1), (80, 24));

        set_pty_winsize(&pty.controller, 0, 0, 0, 0).unwrap();
        let ws_after = get_terminal_winsize(&pty.controller).unwrap();
        assert_eq!((ws_after.0, ws_after.1), (80, 24));

        let rt_dir = PathBuf::from("/tmp");
        let cmd = vec![
            "/bin/sh".to_string(),
            "-c".to_string(),
            "printf 'SESSION=%s RT=%s UMASK=%s\\n' \"$STAY_SESSION\" \"$STAY_RUNTIME_DIR\" \"$(umask)\"".to_string(),
        ];
        let (mut child, _pgid, _) =
            spawn_in_pty(pty.user, "pty-test-sess", &rt_dir, 0o022, &cmd).unwrap();
        let mut master = unsafe {
            std::fs::File::from_raw_fd(rustix::fd::IntoRawFd::into_raw_fd(pty.controller))
        };

        let deadline = Instant::now() + Duration::from_secs(5);
        let mut output = Vec::new();
        let mut buf = [0u8; 1024];
        loop {
            match master.read(&mut buf) {
                Ok(0) => break,
                Ok(n) => output.extend_from_slice(&buf[..n]),
                Err(e) if e.kind() == io::ErrorKind::WouldBlock => {
                    if let Ok(Some(_)) = try_wait_child(child.id() as i32) {
                        std::thread::sleep(Duration::from_millis(20));
                        while let Ok(n) = master.read(&mut buf) {
                            if n == 0 {
                                break;
                            }
                            output.extend_from_slice(&buf[..n]);
                        }
                        break;
                    }
                    if Instant::now() > deadline {
                        panic!("timeout waiting for pty child output");
                    }
                    std::thread::sleep(Duration::from_millis(10));
                }
                Err(e) if e.raw_os_error() == Some(libc::EIO) => break,
                Err(e) => panic!("unexpected pty read error: {e}"),
            }
        }
        let _ = child.wait();
        let text = String::from_utf8_lossy(&output);
        assert!(text.contains("SESSION=pty-test-sess"), "got: {text:?}");
        assert!(text.contains("RT=/tmp"), "missing STAY_RUNTIME_DIR: {text:?}");
        assert!(text.contains("UMASK=0022"), "umask not restored: {text:?}");
    }

    #[test]
    fn nonexistent_command_fails_immediately_with_enoent() {
        let (pty, _, _) = open_pty(80, 24, 0, 0).unwrap();
        let rt_dir = PathBuf::from("/tmp");
        let cmd = vec!["/nonexistent__stay_cmd_check".to_string()];
        let t0 = Instant::now();
        let err = spawn_in_pty(pty.user, "bad-cmd", &rt_dir, 0o022, &cmd).unwrap_err();
        assert!(t0.elapsed() < Duration::from_secs(1));
        match err {
            PtyError::SpawnChild { source, .. } => {
                assert_eq!(source.kind(), io::ErrorKind::NotFound);
            }
            other => panic!("expected SpawnChild(NotFound), got {other:?}"),
        }
    }

    #[test]
    fn sighup_plus_sigterm_terminates_interactive_bash_group() {
        let (pty, _, _) = open_pty(80, 24, 0, 0).unwrap();
        let rt_dir = PathBuf::from("/tmp");
        let cmd = vec!["/bin/bash".to_string(), "-i".to_string()];
        let (child, pgid, _) =
            spawn_in_pty(pty.user, "bash-kill-test", &rt_dir, 0o022, &cmd).unwrap();
        let pid = child.id() as i32;

        std::thread::sleep(Duration::from_millis(150));

        kill_process_group(pgid, libc::SIGHUP).unwrap();
        kill_process_group(pgid, libc::SIGTERM).unwrap();
        kill_process_group(pgid, libc::SIGCONT).unwrap();

        let deadline = Instant::now() + Duration::from_secs(3);
        let mut exited = None;
        while Instant::now() < deadline {
            if let Some(st) = try_wait_child(pid).unwrap() {
                exited = Some(st);
                break;
            }
            std::thread::sleep(Duration::from_millis(20));
        }
        assert!(exited.is_some());
    }

    #[test]
    fn terminal_guard_owns_dup_fds_and_restores_termios() {
        let (pty, _, _) = open_pty(80, 24, 0, 0).unwrap();
        let orig = termios::tcgetattr(&pty.user).unwrap();
        {
            let mut guard = TerminalGuard::enter_raw(pty.user.as_fd(), pty.user.as_fd()).unwrap();
            let raw = termios::tcgetattr(&pty.user).unwrap();
            assert_ne!(orig.local_modes, raw.local_modes);
            guard.update_mode_state(DetachCleanupState {
                alt_screen: true,
                has_scroll_region: false,
                kitty_keyboard_depth: 0,
                primary_kitty_keyboard_depth: 0,
                mouse_active: true,
                bracketed_paste: false,
                focus_events: false,
                app_cursor: false,
                app_keypad: false,
                modify_other_keys: false,
                sync_output: false,
            });
        }
        let restored = termios::tcgetattr(&pty.user).unwrap();
        assert_eq!(orig.local_modes, restored.local_modes);
        assert_eq!(orig.input_modes, restored.input_modes);
    }
}
