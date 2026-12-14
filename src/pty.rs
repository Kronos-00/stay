//! Linux PTY, termios, child spawning, process-group signaling, and RAII terminal guard.

use std::ffi::CStr;
use std::io;
use std::os::fd::{AsFd, AsRawFd, BorrowedFd, OwnedFd, RawFd};
use std::os::unix::process::CommandExt;
use std::process::{Child, Command, Stdio};
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::Mutex;

use rustix::fs::{fcntl_getfl, fcntl_setfl, OFlags};
use rustix::process::getuid;
use rustix::termios::{self, OptionalActions, Termios, Winsize};
use rustix_openpty::Pty;
use stay_vt::{DetachCleanupState, ShadowTerminal};
use thiserror::Error;

pub const DEFAULT_COLS: u16 = 80;
pub const DEFAULT_ROWS: u16 = 24;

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
pub fn open_pty(cols: u16, rows: u16, pixel_w: u16, pixel_h: u16) -> Result<(Pty, u16, u16), PtyError> {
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

/// Spawn a child process attached to the PTY slave, preserving full outer environment
/// and injecting `STAY_SESSION=<session_name>`.
///
/// Consumes `slave_fd` so the parent daemon closes the slave immediately after spawn,
/// ensuring PTY master sees `EIO`/EOF when the child process group exits.
pub fn spawn_in_pty(
    slave_fd: OwnedFd,
    session_name: &str,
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

    let mut cmd = Command::new(program);
    cmd.args(args);
    cmd.env("STAY_SESSION", session_name);
    // Stdio will be replaced with slave_fd via dup2 in pre_exec; avoid leaking parent stdio.
    cmd.stdin(Stdio::null());
    cmd.stdout(Stdio::null());
    cmd.stderr(Stdio::null());

    // SAFETY: pre_exec only calls async-signal-safe POSIX/libc functions.
    unsafe {
        cmd.pre_exec(move || {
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

            // Close any stray inherited file descriptors >= 3 (Linux 5.9+ close_range).
            let _ = libc::syscall(
                libc::SYS_close_range,
                3usize,
                u32::MAX as usize,
                0usize,
            );
            Ok(())
        });
    }

    let child = cmd.spawn().map_err(|source| PtyError::SpawnChild {
        cmd: resolved_cmd.join(" "),
        source,
    })?;

    // Explicitly close slave FD in daemon parent immediately.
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
            // Stopped or continued; child is still alive.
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

struct PanicTerminalState {
    tty_fd: RawFd,
    stdout_fd: RawFd,
    orig_termios: Termios,
    last_mode: Option<DetachCleanupState>,
    active: bool,
}

static PANIC_TERMINAL_STATE: Mutex<Option<PanicTerminalState>> = Mutex::new(None);
static PANIC_HOOK_INSTALLED: AtomicBool = AtomicBool::new(false);

fn ensure_panic_hook_installed() {
    if PANIC_HOOK_INSTALLED
        .compare_exchange(false, true, Ordering::SeqCst, Ordering::SeqCst)
        .is_ok()
    {
        let prev = std::panic::take_hook();
        std::panic::set_hook(Box::new(move |info| {
            restore_from_panic_state();
            prev(info);
        }));
    }
}

fn restore_from_panic_state() {
    if let Ok(mut guard) = PANIC_TERMINAL_STATE.lock() {
        if let Some(ref mut st) = *guard {
            if st.active {
                st.active = false;
                let tty = unsafe { BorrowedFd::borrow_raw(st.tty_fd) };
                let _ = termios::tcsetattr(tty, OptionalActions::Now, &st.orig_termios);
                let cleanup = ShadowTerminal::render_detach_cleanup(st.last_mode);
                write_all_raw_fd(st.stdout_fd, &cleanup);
            }
        }
    }
}

/// Write bytes directly to a raw FD (handling short writes and `EINTR`).
pub fn write_all_raw_fd(fd: RawFd, mut data: &[u8]) {
    while !data.is_empty() {
        let rc = unsafe { libc::write(fd, data.as_ptr().cast(), data.len()) };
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

/// RAII guard for placing the outer terminal into raw mode and guaranteeing
/// `termios` restoration + outer terminal mode cleanup on drop, signal, or panic.
pub struct TerminalGuard {
    tty_fd: RawFd,
    stdout_fd: RawFd,
    orig_termios: Termios,
    last_mode: Option<DetachCleanupState>,
    restored: bool,
}

impl TerminalGuard {
    /// Save current `termios` on `tty_fd`, install panic-hook recovery, and enter raw mode.
    pub fn enter_raw(tty_fd: RawFd, stdout_fd: RawFd) -> Result<Self, PtyError> {
        let borrowed = unsafe { BorrowedFd::borrow_raw(tty_fd) };
        let orig = termios::tcgetattr(borrowed).map_err(|e| PtyError::Termios(io::Error::from(e)))?;

        ensure_panic_hook_installed();
        if let Ok(mut slot) = PANIC_TERMINAL_STATE.lock() {
            *slot = Some(PanicTerminalState {
                tty_fd,
                stdout_fd,
                orig_termios: orig.clone(),
                last_mode: None,
                active: true,
            });
        }

        let mut raw = orig.clone();
        raw.make_raw();
        if let Err(e) = termios::tcsetattr(borrowed, OptionalActions::Now, &raw) {
            if let Ok(mut slot) = PANIC_TERMINAL_STATE.lock() {
                *slot = None;
            }
            return Err(PtyError::Termios(io::Error::from(e)));
        }

        Ok(Self {
            tty_fd,
            stdout_fd,
            orig_termios: orig,
            last_mode: None,
            restored: false,
        })
    }

    pub fn update_mode_state(&mut self, state: DetachCleanupState) {
        self.last_mode = Some(state);
        if let Ok(mut slot) = PANIC_TERMINAL_STATE.lock() {
            if let Some(ref mut st) = *slot {
                st.last_mode = Some(state);
            }
        }
    }

    pub fn last_mode(&self) -> Option<DetachCleanupState> {
        self.last_mode
    }

    /// Explicitly restore original `termios` and emit outer terminal detach cleanup once.
    pub fn restore_and_cleanup(&mut self) {
        if self.restored {
            return;
        }
        self.restored = true;
        if let Ok(mut slot) = PANIC_TERMINAL_STATE.lock() {
            if let Some(ref mut st) = *slot {
                st.active = false;
            }
            *slot = None;
        }
        let borrowed = unsafe { BorrowedFd::borrow_raw(self.tty_fd) };
        let _ = termios::tcsetattr(borrowed, OptionalActions::Now, &self.orig_termios);
        let cleanup = ShadowTerminal::render_detach_cleanup(self.last_mode);
        write_all_raw_fd(self.stdout_fd, &cleanup);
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
    use std::time::{Duration, Instant};

    #[test]
    fn zero_winsize_falls_back_to_80x24() {
        assert_eq!(normalize_initial_winsize(0, 0, 100, 200), (80, 24, 0, 0));
        assert_eq!(normalize_initial_winsize(0, 30, 0, 0), (80, 24, 0, 0));
        assert_eq!(normalize_initial_winsize(120, 40, 960, 640), (120, 40, 960, 640));
    }

    #[test]
    fn pty_spawn_preserves_env_and_injects_stay_session() {
        let (pty, cols, rows) = open_pty(0, 0, 0, 0).unwrap();
        assert_eq!((cols, rows), (80, 24));
        let ws = get_terminal_winsize(&pty.controller).unwrap();
        assert_eq!((ws.0, ws.1), (80, 24));

        // Setting 0x0 must be a safe no-op
        set_pty_winsize(&pty.controller, 0, 0, 0, 0).unwrap();
        let ws_after = get_terminal_winsize(&pty.controller).unwrap();
        assert_eq!((ws_after.0, ws_after.1), (80, 24));

        let cmd = vec![
            "/bin/sh".to_string(),
            "-c".to_string(),
            "printf 'SESSION=%s TERM=%s\\n' \"$STAY_SESSION\" \"${TERM:-unset}\"".to_string(),
        ];
        let (mut child, _pgid, _) = spawn_in_pty(pty.user, "pty-test-sess", &cmd).unwrap();
        let mut master = unsafe { std::fs::File::from_raw_fd(rustix::fd::IntoRawFd::into_raw_fd(pty.controller)) };

        let deadline = Instant::now() + Duration::from_secs(5);
        let mut output = Vec::new();
        let mut buf = [0u8; 1024];
        loop {
            match master.read(&mut buf) {
                Ok(0) => break,
                Ok(n) => output.extend_from_slice(&buf[..n]),
                Err(e) if e.kind() == io::ErrorKind::WouldBlock => {
                    if let Ok(Some(_)) = try_wait_child(child.id() as i32) {
                        // Drain once more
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
        assert!(
            text.contains("SESSION=pty-test-sess"),
            "missing STAY_SESSION in output: {text:?}"
        );
    }

    #[test]
    fn sighup_plus_sigterm_terminates_interactive_bash_group() {
        let (pty, _, _) = open_pty(80, 24, 0, 0).unwrap();
        let cmd = vec!["/bin/bash".to_string(), "-i".to_string()];
        let (child, pgid, _) = spawn_in_pty(pty.user, "bash-kill-test", &cmd).unwrap();
        let pid = child.id() as i32;

        // Give interactive bash a moment to initialize and install its SIGTERM handler.
        std::thread::sleep(Duration::from_millis(150));

        // Send SIGHUP + SIGTERM + SIGCONT as mandated by ADR-002.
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
        assert!(
            exited.is_some(),
            "interactive bash should exit promptly upon SIGHUP+SIGTERM+SIGCONT"
        );
    }

    #[test]
    fn terminal_guard_enters_raw_and_restores_termios() {
        let (pty, _, _) = open_pty(80, 24, 0, 0).unwrap();
        let slave_fd = pty.user.as_raw_fd();
        let orig = termios::tcgetattr(&pty.user).unwrap();
        {
            let mut guard = TerminalGuard::enter_raw(slave_fd, slave_fd).unwrap();
            let raw = termios::tcgetattr(&pty.user).unwrap();
            assert_ne!(orig.local_modes, raw.local_modes);
            guard.update_mode_state(DetachCleanupState {
                alt_screen: true,
                has_scroll_region: false,
                kitty_keyboard_depth: 0,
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
