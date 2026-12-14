//! Full-stack real-PTY end-to-end integration tests for `stay` with the real
//! `alacritty_terminal 0.26.0`-backed `crates/stay-vt` engine.
//!
//! Covers `/root/plan.md` F01–F12, Chapters 3 & 4 (native outer scrollback, ANSI/SGR/BCE,
//! `\r` progress bar, CJK/Emoji wide chars, Alt Screen + mouse + Primary restoration),
//! and Chapter 7 (all 15 stability & reliability scenarios).

use std::fs;
use std::io::{self, Read, Write};
use std::os::fd::{AsRawFd, FromRawFd, IntoRawFd};
use std::os::unix::fs::PermissionsExt;
use std::os::unix::net::UnixStream;
use std::os::unix::process::CommandExt;
use std::path::{Path, PathBuf};
use std::process::{Child, Command, Stdio};
use std::sync::atomic::{AtomicUsize, Ordering};
use std::time::{Duration, Instant};

use alacritty_terminal::event::VoidListener;
use alacritty_terminal::grid::Dimensions;
use alacritty_terminal::index::{Column, Line};
use alacritty_terminal::term::cell::Flags as CellFlags;
use alacritty_terminal::term::{Config as TermConfig, Term, TermMode};
use alacritty_terminal::vte::ansi::{Color, NamedColor, Processor, Rgb, StdSyncHandler};
use rustix::termios;
use stay::daemon;
use stay::proto::{self, Frame, SessionStatus, PROTOCOL_VERSION};
use stay::pty;
use stay::runtime;
use stay_vt::{ScrollbackLimit, ShadowTerminal};

static E2E_SEQ: AtomicUsize = AtomicUsize::new(0);

/// Short workspace-local runtime dir (`<workspace>/t/f<seq>`) so AF_UNIX paths stay `< 106` bytes.
struct TestRuntimeDir {
    path: PathBuf,
}

impl TestRuntimeDir {
    fn new(tag: &str) -> Self {
        let seq = E2E_SEQ.fetch_add(1, Ordering::Relaxed);
        let cwd = std::env::current_dir().unwrap();
        let ws_root = cwd.parent().unwrap_or(&cwd);
        let path = ws_root.join("t").join(format!("{tag}{seq}"));
        let _ = fs::remove_dir_all(&path);
        fs::create_dir_all(&path).unwrap();
        fs::set_permissions(&path, fs::Permissions::from_mode(0o700)).unwrap();
        Self { path }
    }

    fn path(&self) -> &Path {
        &self.path
    }

    fn as_str(&self) -> &str {
        self.path.to_str().unwrap()
    }
}

impl Drop for TestRuntimeDir {
    fn drop(&mut self) {
        if let Ok(names) = runtime::list_session_names(&self.path) {
            for name in names {
                if let Ok(Some(meta)) = runtime::read_lock_metadata(&self.path, &name) {
                    let _ = unsafe { libc::kill(meta.daemon_pid as i32, libc::SIGKILL) };
                    let _ = pty::kill_process_group(meta.child_pgid as i32, libc::SIGKILL);
                }
            }
        }
        let _ = fs::remove_dir_all(&self.path);
    }
}

fn stay_bin() -> PathBuf {
    PathBuf::from(env!("CARGO_BIN_EXE_stay"))
}

/// Simulated outer terminal backed by real `alacritty_terminal::Term` + `stay_vt::ShadowTerminal`
/// so tests can mathematically assert native scrollback, cell contents, colors, flags, cursor,
/// and active terminal modes on the byte stream delivered to the outer PTY.
struct OuterTerm {
    term: Term<VoidListener>,
    processor: Processor<StdSyncHandler>,
    shadow: ShadowTerminal,
}

#[derive(Clone, Copy)]
struct Dims {
    cols: usize,
    rows: usize,
}

impl Dimensions for Dims {
    fn total_lines(&self) -> usize {
        self.rows
    }
    fn screen_lines(&self) -> usize {
        self.rows
    }
    fn columns(&self) -> usize {
        self.cols
    }
}

impl OuterTerm {
    fn new(cols: u16, rows: u16, history: usize) -> Self {
        let cfg = TermConfig {
            scrolling_history: history,
            kitty_keyboard: true,
            ..TermConfig::default()
        };
        let dims = Dims {
            cols: cols as usize,
            rows: rows as usize,
        };
        Self {
            term: Term::new(cfg, &dims, VoidListener),
            processor: Processor::new(),
            shadow: ShadowTerminal::new(cols, rows, ScrollbackLimit::Lines(history)),
        }
    }

    fn feed(&mut self, bytes: &[u8]) {
        self.processor.advance(&mut self.term, bytes);
        let _ = self.shadow.process_output(bytes);
    }

    fn history_size(&self) -> usize {
        self.term.grid().history_size()
    }

    fn screen_lines(&self) -> usize {
        self.term.grid().screen_lines()
    }

    fn mode(&self) -> TermMode {
        *self.term.mode()
    }

    fn cursor_point(&self) -> (i32, usize) {
        let pt = self.term.grid().cursor.point;
        (pt.line.0, pt.column.0)
    }

    fn row_text(&self, line_idx: i32) -> String {
        let grid = self.term.grid();
        let cols = grid.columns();
        let mut s = String::new();
        for c in 0..cols {
            let cell = &grid[Line(line_idx)][Column(c)];
            if cell.flags.contains(CellFlags::WIDE_CHAR_SPACER)
                || cell.flags.contains(CellFlags::LEADING_WIDE_CHAR_SPACER)
            {
                continue;
            }
            s.push(cell.c);
            if let Some(zw) = cell.zerowidth() {
                for &z in zw {
                    s.push(z);
                }
            }
        }
        s.trim_end_matches(' ').to_string()
    }

    /// Return all lines from oldest scrollback `-H` through bottom visible row `R - 1`.
    fn all_lines(&self) -> Vec<String> {
        let h = self.history_size() as i32;
        let r = self.screen_lines() as i32;
        let mut out = Vec::with_capacity((h + r) as usize);
        for line in -h..r {
            out.push(self.row_text(line));
        }
        out
    }

    /// Return visible viewport rows `0..R`.
    fn viewport_lines(&self) -> Vec<String> {
        let r = self.screen_lines() as i32;
        (0..r).map(|l| self.row_text(l)).collect()
    }
}

/// Spawn the real `stay` CLI inside a real outer PTY of size `(cols, rows)`.
fn spawn_stay_pty(
    cols: u16,
    rows: u16,
    args: &[&str],
    extra_env: &[(&str, &str)],
) -> (Child, fs::File, rustix_openpty::Pty) {
    let (outer_pty, _, _) = pty::open_pty(cols, rows, 0, 0).unwrap();
    let slave_raw = outer_pty.user.as_raw_fd();

    let mut cmd = Command::new(stay_bin());
    cmd.args(args);
    cmd.env("TERM", "xterm-256color");
    cmd.env_remove("STAY_SESSION");
    for (k, v) in extra_env {
        cmd.env(k, v);
    }
    cmd.stdin(Stdio::null())
        .stdout(Stdio::null())
        .stderr(Stdio::null());

    unsafe {
        cmd.pre_exec(move || {
            libc::setsid();
            libc::ioctl(slave_raw, libc::TIOCSCTTY as _, 0);
            libc::dup2(slave_raw, 0);
            libc::dup2(slave_raw, 1);
            libc::dup2(slave_raw, 2);
            if slave_raw > 2 {
                libc::close(slave_raw);
            }
            Ok(())
        });
    }

    let child = cmd.spawn().unwrap();
    let master_dup = rustix::io::fcntl_dupfd_cloexec(&outer_pty.controller, 3).unwrap();
    let master_file = unsafe { fs::File::from_raw_fd(master_dup.into_raw_fd()) };
    (child, master_file, outer_pty)
}

fn read_pty_until(master: &mut fs::File, needle: &[u8], timeout: Duration) -> Vec<u8> {
    let deadline = Instant::now() + timeout;
    let mut acc = Vec::new();
    let mut buf = [0u8; 8192];
    while Instant::now() < deadline {
        match master.read(&mut buf) {
            Ok(0) => break,
            Ok(n) => {
                acc.extend_from_slice(&buf[..n]);
                if acc.windows(needle.len()).any(|w| w == needle) {
                    return acc;
                }
            }
            Err(e) if e.kind() == io::ErrorKind::WouldBlock => {
                std::thread::sleep(Duration::from_millis(10));
            }
            Err(e) if e.raw_os_error() == Some(libc::EIO) => break,
            Err(e) => panic!("pty read error: {e}"),
        }
    }
    panic!(
        "timed out waiting for {:?} in PTY output (got {} bytes, tail: {:?})",
        String::from_utf8_lossy(needle),
        acc.len(),
        String::from_utf8_lossy(&acc[acc.len().saturating_sub(400)..])
    );
}

fn drain_pty_until_exit(child: &mut Child, master: &mut fs::File, timeout: Duration) -> (Vec<u8>, i32) {
    let deadline = Instant::now() + timeout;
    let mut acc = Vec::new();
    let mut buf = [0u8; 8192];
    let mut exit_code = None;

    while Instant::now() < deadline {
        loop {
            match master.read(&mut buf) {
                Ok(0) => break,
                Ok(n) => acc.extend_from_slice(&buf[..n]),
                Err(e) if e.kind() == io::ErrorKind::WouldBlock => break,
                Err(e) if e.raw_os_error() == Some(libc::EIO) => break,
                Err(e) => panic!("pty read error: {e}"),
            }
        }
        if exit_code.is_none() {
            if let Some(st) = child.try_wait().unwrap() {
                exit_code = Some(st.code().unwrap_or(-1));
                // One more brief drain for trailing cleanup bytes.
                std::thread::sleep(Duration::from_millis(30));
                loop {
                    match master.read(&mut buf) {
                        Ok(0) => break,
                        Ok(n) => acc.extend_from_slice(&buf[..n]),
                        Err(_) => break,
                    }
                }
                break;
            }
        }
        std::thread::sleep(Duration::from_millis(10));
    }

    let code = exit_code.unwrap_or_else(|| {
        let _ = child.kill();
        panic!("timed out waiting for stay client exit");
    });
    (acc, code)
}

fn query_status(rt_dir: &Path, name: &str) -> SessionStatus {
    let mut s = daemon::wait_for_daemon_socket(rt_dir, name, Duration::from_secs(3)).unwrap();
    s.set_read_timeout(Some(Duration::from_secs(2))).unwrap();
    s.set_write_timeout(Some(Duration::from_secs(2))).unwrap();
    proto::send_frame_blocking(
        &mut s,
        &Frame::StatusReq {
            version: PROTOCOL_VERSION,
        },
    )
    .unwrap();
    match proto::recv_frame_blocking(&mut s).unwrap() {
        Frame::StatusResp(st) => st,
        other => panic!("expected StatusResp, got {other:?}"),
    }
}

fn read_proc_vm_rss_kib(pid: u32) -> usize {
    let status = fs::read_to_string(format!("/proc/{pid}/status")).unwrap();
    for line in status.lines() {
        if let Some(rest) = line.strip_prefix("VmRSS:") {
            if let Some(num) = rest.split_whitespace().next() {
                return num.parse().unwrap();
            }
        }
    }
    panic!("VmRSS not found in /proc/{pid}/status");
}

fn count_proc_fds(pid: u32) -> usize {
    fs::read_dir(format!("/proc/{pid}/fd")).unwrap().count()
}

fn wait_for_status<F: Fn(&SessionStatus) -> bool>(
    rt_dir: &Path,
    name: &str,
    timeout: Duration,
    pred: F,
) -> SessionStatus {
    let deadline = Instant::now() + timeout;
    loop {
        let st = query_status(rt_dir, name);
        if pred(&st) {
            return st;
        }
        if Instant::now() >= deadline {
            panic!("timed out waiting for session status predicate; last={st:?}");
        }
        std::thread::sleep(Duration::from_millis(30));
    }
}

fn wait_until_detached(rt_dir: &Path, name: &str) -> SessionStatus {
    wait_for_status(rt_dir, name, Duration::from_secs(3), |s| !s.attached)
}

fn wait_until_attached(rt_dir: &Path, name: &str) -> SessionStatus {
    wait_for_status(rt_dir, name, Duration::from_secs(3), |s| s.attached)
}

fn kill_session_cli(rt_dir: &Path, name: &str) {
    let out = Command::new(stay_bin())
        .args(["--runtime-dir", rt_dir.to_str().unwrap(), "kill", "-f", name])
        .output()
        .unwrap();
    assert!(
        out.status.success(),
        "stay kill failed: {}",
        String::from_utf8_lossy(&out.stderr)
    );
}

#[test]
fn e2e_native_scrollback_history_restoration() {
    let rt = TestRuntimeDir::new("sb");

    // Start session at 80x24 running a script that prints 50 lines online, then waits for
    // a trigger file (or sleep) to print 250 lines while detached.
    let trigger = rt.path().join("go_offline");
    let done_file = rt.path().join("done_offline");
    let script = format!(
        "for i in $(seq -w 1 50); do echo ONLINE_$i; done; \
         echo READY_FOR_DETACH; \
         while [ ! -f '{}' ]; do sleep 0.02; done; \
         for i in $(seq -w 1 250); do echo OFFLINE_$i; done; \
         echo OFFLINE_ALL_DONE; touch '{}'; sleep 30",
        trigger.display(),
        done_file.display()
    );

    let (mut c1, mut m1, _o1) = spawn_stay_pty(
        80,
        24,
        &["--runtime-dir", rt.as_str(), "hist", "--", "/bin/sh", "-c", &script],
        &[],
    );
    read_pty_until(&mut m1, b"READY_FOR_DETACH", Duration::from_secs(5));

    // Detach cleanly via Ctrl-\.
    m1.write_all(&[0x1c]).unwrap();
    let (_, code1) = drain_pty_until_exit(&mut c1, &mut m1, Duration::from_secs(4));
    assert_eq!(code1, 0);
    wait_until_detached(rt.path(), "hist");

    // Trigger 250 lines while completely detached.
    fs::write(&trigger, b"go").unwrap();
    let deadline = Instant::now() + Duration::from_secs(5);
    while !done_file.exists() && Instant::now() < deadline {
        std::thread::sleep(Duration::from_millis(20));
    }
    assert!(done_file.exists(), "offline script did not finish");
    // Wait until daemon shadow terminal has processed all 300+ lines.
    let st = wait_for_status(rt.path(), "hist", Duration::from_secs(3), |s| {
        s.history_lines >= 270
    });
    assert!(st.history_lines >= 270);

    // Check `stay list` exposes non-zero history count.
    let list_out = Command::new(stay_bin())
        .args(["--runtime-dir", rt.as_str(), "list"])
        .output()
        .unwrap();
    assert!(list_out.status.success());
    let list_str = String::from_utf8_lossy(&list_out.stdout);
    assert!(
        list_str.contains(&format!("{}/10000", st.history_lines)),
        "stay list missing accurate history lines: {list_str}"
    );

    // Reattach in a brand new 80x24 outer PTY and feed its output into a fresh OuterTerm!
    let (mut c2, mut m2, _o2) = spawn_stay_pty(80, 24, &["--runtime-dir", rt.as_str(), "hist"], &[]);
    let reattach_bytes = read_pty_until(&mut m2, b"OFFLINE_ALL_DONE", Duration::from_secs(5));
    // Give a brief moment for end-of-snapshot cursor/mode tail bytes to arrive.
    std::thread::sleep(Duration::from_millis(60));
    let mut tail = Vec::new();
    let mut buf = [0u8; 4096];
    while let Ok(n) = m2.read(&mut buf) {
        if n == 0 {
            break;
        }
        tail.extend_from_slice(&buf[..n]);
    }

    let mut outer = OuterTerm::new(80, 24, 10_000);
    outer.feed(&reattach_bytes);
    outer.feed(&tail);

    // Mathematical native scrollback assertion: outer terminal native scrollback buffer has >= 270 lines!
    assert!(
        outer.history_size() >= 270,
        "expected >= 270 lines pushed into outer native scrollback, got {}",
        outer.history_size()
    );
    assert_eq!(outer.shadow.stats().history_lines, outer.history_size());

    let lines = outer.all_lines();
    let joined = lines.join("\n");
    for i in 1..=50 {
        let marker = format!("ONLINE_{i:02}");
        assert!(joined.contains(&marker), "missing {marker} in restored outer scrollback");
    }
    for i in 1..=250 {
        let marker = format!("OFFLINE_{i:03}");
        assert!(joined.contains(&marker), "missing {marker} in restored outer scrollback");
    }
    assert!(
        outer.viewport_lines().iter().any(|l| l.contains("OFFLINE_ALL_DONE")),
        "viewport should show most recent offline output"
    );

    m2.write_all(&[0x1c]).unwrap();
    let (_, code2) = drain_pty_until_exit(&mut c2, &mut m2, Duration::from_secs(4));
    assert_eq!(code2, 0);
    kill_session_cli(rt.path(), "hist");
}

#[test]
fn e2e_cr_progress_bar_cjk_emoji_and_truecolor_fidelity() {
    let rt = TestRuntimeDir::new("ux");
    let done_file = rt.path().join("ux_done");

    let py_script = format!(
        r#"
import sys, time
# 500 in-place \r progress bar updates
for i in range(1, 501):
    sys.stdout.write(f"\rProgress: {{i:03d}}/500 [{{'#' * (i // 25):20s}}]")
    sys.stdout.flush()
sys.stdout.write("\rProgress: 500/500 DONE                    \n")
# TrueColor RGB fg + 256-color bg + bold + italic + underline + CJK + Emoji + combining mark
sys.stdout.write("\x1b[1;3;4;38;2;255;128;64;48;5;25m你好世界🚀e\u0301\x1b[0m\n")
sys.stdout.write("UX_RENDER_COMPLETE\n")
sys.stdout.flush()
open({done:?}, "w").write("1")
time.sleep(30)
"#,
        done = done_file.to_str().unwrap()
    );

    // Start session directly via stay new (using python3) and immediately detach after start,
    // or spawn detached via real stay_pty then detach before checking, actually let's spawn
    // and let it run offline while detached!
    let (mut c1, mut m1, _o1) = spawn_stay_pty(
        80,
        24,
        &[
            "--runtime-dir",
            rt.as_str(),
            "ux",
            "--",
            "python3",
            "-c",
            &py_script,
        ],
        &[],
    );
    // Detach immediately so output happens offline (or mostly offline).
    std::thread::sleep(Duration::from_millis(50));
    m1.write_all(&[0x1c]).unwrap();
    let _ = drain_pty_until_exit(&mut c1, &mut m1, Duration::from_secs(4));

    let deadline = Instant::now() + Duration::from_secs(5);
    while !done_file.exists() && Instant::now() < deadline {
        std::thread::sleep(Duration::from_millis(20));
    }
    assert!(done_file.exists(), "python UX script did not complete");
    std::thread::sleep(Duration::from_millis(100));

    // Reattach in fresh 80x24 outer PTY and inspect restored OuterTerm grid cell-by-cell.
    let (mut c2, mut m2, _o2) = spawn_stay_pty(80, 24, &["--runtime-dir", rt.as_str(), "ux"], &[]);
    let bytes = read_pty_until(&mut m2, b"UX_RENDER_COMPLETE", Duration::from_secs(5));
    std::thread::sleep(Duration::from_millis(50));
    let mut extra = Vec::new();
    let mut buf = [0u8; 4096];
    while let Ok(n) = m2.read(&mut buf) {
        if n == 0 {
            break;
        }
        extra.extend_from_slice(&buf[..n]);
    }

    let mut outer = OuterTerm::new(80, 24, 1000);
    outer.feed(&bytes);
    outer.feed(&extra);

    let all = outer.all_lines();
    let non_empty: Vec<&String> = all.iter().filter(|l| !l.is_empty()).collect();
    assert!(
        non_empty.len() <= 5,
        "500 CR updates must collapse to 1 line, got {} non-empty lines: {non_empty:?}",
        non_empty.len()
    );
    assert!(
        all.iter().any(|l| l.contains("Progress: 500/500 DONE")),
        "missing final progress line: {all:?}"
    );
    assert!(
        !all.iter().any(|l| l.contains("Progress: 123/500")),
        "stale intermediate progress frame leaked: {all:?}"
    );

    // Find the CJK/Emoji/TrueColor row and verify exact cells + SGR attributes!
    let mut found_row = None;
    for r in 0..outer.screen_lines() as i32 {
        if outer.row_text(r).contains("你好世界") {
            found_row = Some(r);
            break;
        }
    }
    let row = found_row.expect("missing CJK/Emoji row in restored outer terminal");
    let row_str = outer.row_text(row);
    assert!(
        row_str.contains("你好世界🚀e\u{0301}"),
        "wide chars / emoji / combining accent mismatch: {row_str:?}"
    );

    let grid = outer.term.grid();
    let cell_ni = &grid[Line(row)][Column(0)];
    assert_eq!(cell_ni.c, '你');
    assert!(cell_ni.flags.contains(CellFlags::WIDE_CHAR));
    assert!(cell_ni.flags.contains(CellFlags::BOLD));
    assert!(cell_ni.flags.contains(CellFlags::ITALIC));
    assert!(cell_ni.flags.contains(CellFlags::UNDERLINE));
    assert_eq!(cell_ni.fg, Color::Spec(Rgb { r: 255, g: 128, b: 64 }));
    assert_eq!(cell_ni.bg, Color::Indexed(25));

    // Rocket emoji sits at column 8 (4 CJK chars * 2 cols = 8)
    let cell_rocket = &grid[Line(row)][Column(8)];
    assert_eq!(cell_rocket.c, '🚀');
    assert!(cell_rocket.flags.contains(CellFlags::WIDE_CHAR));

    // Combining e + U+0301 sits at column 10
    let cell_e = &grid[Line(row)][Column(10)];
    assert_eq!(cell_e.c, 'e');
    assert_eq!(cell_e.zerowidth(), Some(&['\u{0301}'][..]));

    m2.write_all(&[0x1c]).unwrap();
    let (_, code2) = drain_pty_until_exit(&mut c2, &mut m2, Duration::from_secs(4));
    assert_eq!(code2, 0);
    kill_session_cli(rt.path(), "ux");
}

#[test]
fn e2e_alt_screen_tui_mouse_modes_primary_return_and_real_vim() {
    let rt = TestRuntimeDir::new("alt");
    let exit_tui_trigger = rt.path().join("exit_tui");

    // Part A: Primary history -> Alt Screen (?1049h) + mouse + paste + focus + hidden cursor ->
    // detach -> reattach -> verify Alt Screen + all modes -> exit Alt Screen -> verify Primary history intact!
    let py_tui = format!(
        r#"
import sys, time, os
for i in range(1, 41):
    sys.stdout.write(f"PRIM_HIST_{{i:02d}}\n")
sys.stdout.write("\x1b[?1049h\x1b[?1000h\x1b[?1006h\x1b[?2004h\x1b[?1004h\x1b[?25l")
sys.stdout.write("\x1b[1;1HTUI_HEADER_ROW1")
sys.stdout.write("\x1b[24;1HTUI_FOOTER_ROW24")
sys.stdout.write("\x1b[10;15H")
sys.stdout.flush()
while not os.path.exists({trig:?}):
    time.sleep(0.02)
sys.stdout.write("\x1b[?25h\x1b[?1004l\x1b[?2004l\x1b[?1006l\x1b[?1000l\x1b[?1049l")
sys.stdout.write("BACK_TO_PRIMARY_OK\n")
sys.stdout.flush()
time.sleep(30)
"#,
        trig = exit_tui_trigger.to_str().unwrap()
    );

    let (mut c1, mut m1, _o1) = spawn_stay_pty(
        80,
        24,
        &["--runtime-dir", rt.as_str(), "tui", "--", "python3", "-c", &py_tui],
        &[],
    );
    read_pty_until(&mut m1, b"TUI_FOOTER_ROW24", Duration::from_secs(5));

    // Detach via Ctrl-\ while in Alt Screen.
    m1.write_all(&[0x1c]).unwrap();
    let (_, code1) = drain_pty_until_exit(&mut c1, &mut m1, Duration::from_secs(4));
    assert_eq!(code1, 0);
    wait_until_detached(rt.path(), "tui");

    // Reattach in fresh 80x24 outer PTY.
    let (mut c2, mut m2, _o2) = spawn_stay_pty(80, 24, &["--runtime-dir", rt.as_str(), "tui"], &[]);
    let snap = read_pty_until(&mut m2, b"TUI_FOOTER_ROW24", Duration::from_secs(5));
    std::thread::sleep(Duration::from_millis(80));
    let mut snap_tail = Vec::new();
    let mut buf = [0u8; 4096];
    while let Ok(n) = m2.read(&mut buf) {
        if n == 0 {
            break;
        }
        snap_tail.extend_from_slice(&buf[..n]);
    }

    let mut outer = OuterTerm::new(80, 24, 1000);
    outer.feed(&snap);
    outer.feed(&snap_tail);

    // Assert Alt Screen content, cursor position, hidden cursor, and ALL mouse/paste/focus modes!
    let m = outer.mode();
    assert!(m.contains(TermMode::ALT_SCREEN), "expected ALT_SCREEN active");
    assert!(m.contains(TermMode::MOUSE_REPORT_CLICK), "expected ?1000h mouse active");
    assert!(m.contains(TermMode::SGR_MOUSE), "expected ?1006h SGR mouse active");
    assert!(m.contains(TermMode::BRACKETED_PASTE), "expected ?2004h paste active");
    assert!(m.contains(TermMode::FOCUS_IN_OUT), "expected ?1004h focus active");
    assert!(!m.contains(TermMode::SHOW_CURSOR), "expected ?25l cursor hidden");
    assert_eq!(outer.cursor_point(), (9, 14), "cursor should be at 1-based (10,15)");
    assert!(outer.row_text(0).contains("TUI_HEADER_ROW1"));
    assert!(outer.row_text(23).contains("TUI_FOOTER_ROW24"));

    // Now exit Alt Screen and feed live bytes into the SAME OuterTerm!
    fs::write(&exit_tui_trigger, b"exit").unwrap();
    let live_after = read_pty_until(&mut m2, b"BACK_TO_PRIMARY_OK", Duration::from_secs(5));
    outer.feed(&live_after);

    assert!(!outer.mode().contains(TermMode::ALT_SCREEN));
    assert!(outer.mode().contains(TermMode::SHOW_CURSOR));
    assert!(!outer.mode().contains(TermMode::MOUSE_REPORT_CLICK));
    let primary_joined = outer.all_lines().join("\n");
    for i in 1..=40 {
        let marker = format!("PRIM_HIST_{i:02}");
        assert!(
            primary_joined.contains(&marker),
            "Primary history {marker} lost after exiting Alt Screen!"
        );
    }

    m2.write_all(&[0x1c]).unwrap();
    let _ = drain_pty_until_exit(&mut c2, &mut m2, Duration::from_secs(4));
    kill_session_cli(rt.path(), "tui");

    // Part B: Real `/usr/bin/vim` in Alt Screen -> edit -> detach -> reattach -> verify -> :q!
    if Path::new("/usr/bin/vim").exists() {
        let (mut vc1, mut vm1, _vo1) = spawn_stay_pty(
            80,
            24,
            &[
                "--runtime-dir",
                rt.as_str(),
                "vim_s",
                "--",
                "/usr/bin/vim",
                "-u",
                "NONE",
                "-N",
                "--cmd",
                "set noswapfile",
            ],
            &[],
        );
        std::thread::sleep(Duration::from_millis(350));
        vm1.write_all(b"iHELLO_REAL_VIM_STAY\x1b").unwrap();
        read_pty_until(&mut vm1, b"HELLO_REAL_VIM_STAY", Duration::from_secs(5));

        // Detach from live vim session.
        vm1.write_all(&[0x1c]).unwrap();
        let (_, vcode1) = drain_pty_until_exit(&mut vc1, &mut vm1, Duration::from_secs(4));
        assert_eq!(vcode1, 0);
        wait_until_detached(rt.path(), "vim_s");

        // Reattach in fresh outer PTY -> snapshot must restore vim's Alt Screen with edited buffer!
        let (mut vc2, mut vm2, _vo2) =
            spawn_stay_pty(80, 24, &["--runtime-dir", rt.as_str(), "vim_s"], &[]);
        let vbytes = read_pty_until(&mut vm2, b"HELLO_REAL_VIM_STAY", Duration::from_secs(5));
        let mut vouter = OuterTerm::new(80, 24, 500);
        vouter.feed(&vbytes);
        assert!(
            vouter.viewport_lines().iter().any(|l| l.contains("HELLO_REAL_VIM_STAY")),
            "vim buffer content not restored on reattach: {:?}",
            vouter.viewport_lines()
        );

        // Quit vim cleanly via :q!<CR> -> stay exits with 0.
        vm2.write_all(b":q!\r").unwrap();
        let (_, vcode2) = drain_pty_until_exit(&mut vc2, &mut vm2, Duration::from_secs(5));
        assert_eq!(vcode2, 0);
    }
}

#[test]
fn e2e_outer_terminal_cleanup_on_detach_remote_takeover_and_sigterm() {
    let rt = TestRuntimeDir::new("cln");

    let py_dirty_modes = r#"
import sys, time
sys.stdout.write("\x1b[?1049h\x1b[?1000h\x1b[?1006h\x1b[?2004h\x1b[?1004h\x1b[?25lMODES_ACTIVE\n")
sys.stdout.flush()
time.sleep(60)
"#;

    // Launch session with dirty TUI modes enabled.
    let (mut c0, mut m0, o0) = spawn_stay_pty(
        80,
        24,
        &[
            "--runtime-dir",
            rt.as_str(),
            "cln",
            "--",
            "python3",
            "-c",
            py_dirty_modes,
        ],
        &[],
    );
    let orig0 = termios::tcgetattr(&o0.user).unwrap();
    let pre0 = read_pty_until(&mut m0, b"MODES_ACTIVE", Duration::from_secs(5));

    // Path 1: Manual Ctrl-\ detach
    m0.write_all(&[0x1c]).unwrap();
    let (post0, code0) = drain_pty_until_exit(&mut c0, &mut m0, Duration::from_secs(4));
    assert_eq!(code0, 0);
    assert_eq!(orig0.local_modes, termios::tcgetattr(&o0.user).unwrap().local_modes);
    assert_outer_cleaned(&pre0, &post0, "manual Ctrl-\\ detach");

    // Path 2: Remote `stay detach cln`
    let (mut c1, mut m1, o1) = spawn_stay_pty(80, 24, &["--runtime-dir", rt.as_str(), "cln"], &[]);
    let orig1 = termios::tcgetattr(&o1.user).unwrap();
    let pre1 = read_pty_until(&mut m1, b"MODES_ACTIVE", Duration::from_secs(5));
    wait_until_attached(rt.path(), "cln");
    let det = Command::new(stay_bin())
        .args(["--runtime-dir", rt.as_str(), "detach", "cln"])
        .output()
        .unwrap();
    assert!(det.status.success());
    let (post1, code1) = drain_pty_until_exit(&mut c1, &mut m1, Duration::from_secs(4));
    assert_eq!(code1, 0);
    assert_eq!(orig1.local_modes, termios::tcgetattr(&o1.user).unwrap().local_modes);
    assert_outer_cleaned(&pre1, &post1, "remote stay detach");

    // Path 3: Takeover by second client
    let (mut c2, mut m2, o2) = spawn_stay_pty(80, 24, &["--runtime-dir", rt.as_str(), "cln"], &[]);
    let orig2 = termios::tcgetattr(&o2.user).unwrap();
    let pre2 = read_pty_until(&mut m2, b"MODES_ACTIVE", Duration::from_secs(5));
    wait_until_attached(rt.path(), "cln");

    let (mut c3, mut m3, o3) = spawn_stay_pty(80, 24, &["--runtime-dir", rt.as_str(), "cln"], &[]);
    let orig3 = termios::tcgetattr(&o3.user).unwrap();
    let (post2, code2) = drain_pty_until_exit(&mut c2, &mut m2, Duration::from_secs(4));
    assert_eq!(code2, 0);
    assert_eq!(orig2.local_modes, termios::tcgetattr(&o2.user).unwrap().local_modes);
    assert_outer_cleaned(&pre2, &post2, "takeover");

    // Path 4: SIGTERM delivered to attached client c3
    let pre3 = read_pty_until(&mut m3, b"MODES_ACTIVE", Duration::from_secs(5));
    unsafe {
        libc::kill(c3.id() as i32, libc::SIGTERM);
    }
    let (post3, code3) = drain_pty_until_exit(&mut c3, &mut m3, Duration::from_secs(4));
    assert_eq!(code3, 128 + libc::SIGTERM);
    assert_eq!(orig3.local_modes, termios::tcgetattr(&o3.user).unwrap().local_modes);
    assert_outer_cleaned(&pre3, &post3, "SIGTERM");

    kill_session_cli(rt.path(), "cln");
}

fn assert_outer_cleaned(pre: &[u8], post: &[u8], label: &str) {
    let mut outer = OuterTerm::new(80, 24, 500);
    outer.feed(pre);
    outer.feed(post);
    let m = outer.mode();
    assert!(!m.contains(TermMode::ALT_SCREEN), "{label}: ALT_SCREEN leaked");
    assert!(!m.contains(TermMode::MOUSE_REPORT_CLICK), "{label}: ?1000h mouse leaked");
    assert!(!m.contains(TermMode::SGR_MOUSE), "{label}: ?1006h SGR mouse leaked");
    assert!(!m.contains(TermMode::BRACKETED_PASTE), "{label}: ?2004h paste leaked");
    assert!(!m.contains(TermMode::FOCUS_IN_OUT), "{label}: ?1004h focus leaked");
    assert!(m.contains(TermMode::SHOW_CURSOR), "{label}: cursor left hidden");
}

#[test]
fn e2e_continuous_output_cutover_zero_drop_dup_or_reorder() {
    let rt = TestRuntimeDir::new("seq");
    let total_lines: usize = 1500;

    // Emit SEQ_000001..SEQ_001500 continuously across multiple mid-stream detach/reattach cutovers.
    let py_stream = format!(
        r#"
import sys, time
for i in range(1, {total} + 1):
    sys.stdout.write(f"SEQ_{{i:06d}}\n")
    if i % 10 == 0:
        sys.stdout.flush()
        time.sleep(0.005)
sys.stdout.write("STREAM_FINISHED_OK\n")
sys.stdout.flush()
time.sleep(30)
"#,
        total = total_lines
    );

    let (mut c1, mut m1, _o1) = spawn_stay_pty(
        80,
        24,
        &[
            "--runtime-dir",
            rt.as_str(),
            "--scrollback-lines",
            "5000",
            "seq",
            "--",
            "python3",
            "-c",
            &py_stream,
        ],
        &[],
    );
    // Wait until streaming has started, then detach & reattach repeatedly mid-flight!
    read_pty_until(&mut m1, b"SEQ_000050", Duration::from_secs(5));
    m1.write_all(&[0x1c]).unwrap();
    let _ = drain_pty_until_exit(&mut c1, &mut m1, Duration::from_secs(4));

    // Mid-stream reattach #1 -> brief live streaming -> detach
    let (mut c2, mut m2, _o2) = spawn_stay_pty(80, 24, &["--runtime-dir", rt.as_str(), "seq"], &[]);
    std::thread::sleep(Duration::from_millis(120));
    m2.write_all(&[0x1c]).unwrap();
    let _ = drain_pty_until_exit(&mut c2, &mut m2, Duration::from_secs(4));

    // Mid-stream reattach #2 -> stay attached through Snapshot + Live until STREAM_FINISHED_OK!
    let (mut c3, mut m3, _o3) = spawn_stay_pty(80, 24, &["--runtime-dir", rt.as_str(), "seq"], &[]);
    let bytes = read_pty_until(&mut m3, b"STREAM_FINISHED_OK", Duration::from_secs(10));

    let mut outer = OuterTerm::new(80, 24, 5000);
    outer.feed(&bytes);

    let mut seen: Vec<usize> = Vec::with_capacity(total_lines);
    for line in outer.all_lines() {
        if let Some(rest) = line.strip_prefix("SEQ_") {
            if rest.len() == 6 {
                if let Ok(n) = rest.parse::<usize>() {
                    seen.push(n);
                }
            }
        }
    }

    assert_eq!(
        seen.len(),
        total_lines,
        "expected exactly {total_lines} monotonic lines with zero drop/dup, got {}",
        seen.len()
    );
    for (idx, &val) in seen.iter().enumerate() {
        assert_eq!(
            val,
            idx + 1,
            "sequence gap/dup/reorder at position {idx}: got {val}, expected {}",
            idx + 1
        );
    }

    m3.write_all(&[0x1c]).unwrap();
    let _ = drain_pty_until_exit(&mut c3, &mut m3, Duration::from_secs(4));
    kill_session_cli(rt.path(), "seq");
}

#[test]
fn e2e_resize_reflow_cross_size_reconnect_and_zero_size_guard() {
    let rt = TestRuntimeDir::new("reflow");

    // 100-column line (soft-wraps at 80 cols, unwraps cleanly into 1 line at 120 cols).
    let long_line = format!("WRAP_START_{}_WRAP_END", "X".repeat(80));
    let (mut c1, mut m1, _o1) = spawn_stay_pty(
        80,
        24,
        &["--runtime-dir", rt.as_str(), "rf", "--", "/bin/sh"],
        &[],
    );
    std::thread::sleep(Duration::from_millis(200));
    m1.write_all(format!("printf '%s\\n' '{long_line}'\n").as_bytes())
        .unwrap();
    read_pty_until(&mut m1, b"_WRAP_END", Duration::from_secs(4));

    m1.write_all(&[0x1c]).unwrap();
    let (_, code1) = drain_pty_until_exit(&mut c1, &mut m1, Duration::from_secs(4));
    assert_eq!(code1, 0);
    wait_until_detached(rt.path(), "rf");

    // Reattach in a wider 120x40 outer PTY -> snapshot reflows the 100-col line + sends SIGWINCH!
    let (mut c2, mut m2, _o2) = spawn_stay_pty(120, 40, &["--runtime-dir", rt.as_str(), "rf"], &[]);
    let snap = read_pty_until(&mut m2, b"_WRAP_END", Duration::from_secs(4));
    let mut outer = OuterTerm::new(120, 40, 1000);
    outer.feed(&snap);

    assert!(
        outer.all_lines().iter().any(|l| l.contains(&long_line)),
        "100-col wrapped line should reflow into single unwrapped line at 120 cols: {:?}",
        outer.all_lines()
    );

    // Verify child shell actually observed the new 120x40 size via TIOCSWINSZ / SIGWINCH!
    m2.write_all(b"stty size\n").unwrap();
    let sz_out = read_pty_until(&mut m2, b"40 120", Duration::from_secs(4));
    assert!(String::from_utf8_lossy(&sz_out).contains("40 120"));

    m2.write_all(&[0x1c]).unwrap();
    let _ = drain_pty_until_exit(&mut c2, &mut m2, Duration::from_secs(4));
    wait_until_detached(rt.path(), "rf");

    // Verify 0x0 attach and 0x0 resize frames are safely ignored while session remains 120x40.
    let mut zero_client =
        UnixStream::connect(runtime::session_paths(rt.path(), "rf").unwrap().0).unwrap();
    zero_client
        .set_read_timeout(Some(Duration::from_secs(2)))
        .unwrap();
    proto::send_frame_blocking(
        &mut zero_client,
        &Frame::Attach {
            version: PROTOCOL_VERSION,
            cols: 0,
            rows: 0,
            pixel_w: 0,
            pixel_h: 0,
        },
    )
    .unwrap();
    assert!(matches!(
        proto::recv_frame_blocking(&mut zero_client).unwrap(),
        Frame::Snapshot(_)
    ));
    assert!(matches!(
        proto::recv_frame_blocking(&mut zero_client).unwrap(),
        Frame::ModeState(_)
    ));
    proto::send_frame_blocking(
        &mut zero_client,
        &Frame::Resize {
            cols: 0,
            rows: 0,
            pixel_w: 0,
            pixel_h: 0,
        },
    )
    .unwrap();
    std::thread::sleep(Duration::from_millis(40));
    let st_after_zero = query_status(rt.path(), "rf");
    assert_eq!((st_after_zero.cols, st_after_zero.rows), (120, 40));
    drop(zero_client);

    kill_session_cli(rt.path(), "rf");
}

#[test]
fn e2e_massive_output_bounded_memory_lines_and_bytes() {
    let rt = TestRuntimeDir::new("mem");

    // Case A: --scrollback-lines 1000 with 50,000 lines flood
    let done_a = rt.path().join("done_a");
    let py_flood_a = format!(
        r#"
import sys, time
chunk = "".join(f"FLOOD_A_{{i:06d}}_0123456789012345678901234567890123456789\n" for i in range(500))
for b in range(100):
    sys.stdout.write(chunk)
sys.stdout.write("FLOOD_A_DONE\n")
sys.stdout.flush()
open({done:?}, "w").write("1")
time.sleep(30)
"#,
        done = done_a.to_str().unwrap()
    );

    let (mut ca, mut ma, _oa) = spawn_stay_pty(
        80,
        24,
        &[
            "--runtime-dir",
            rt.as_str(),
            "--scrollback-lines",
            "1000",
            "mema",
            "--",
            "python3",
            "-c",
            &py_flood_a,
        ],
        &[],
    );
    std::thread::sleep(Duration::from_millis(40));
    ma.write_all(&[0x1c]).unwrap();
    let _ = drain_pty_until_exit(&mut ca, &mut ma, Duration::from_secs(4));

    let deadline = Instant::now() + Duration::from_secs(10);
    while !done_a.exists() && Instant::now() < deadline {
        std::thread::sleep(Duration::from_millis(25));
    }
    assert!(done_a.exists(), "50k line flood A blocked or timed out");

    let st_a = wait_for_status(rt.path(), "mema", Duration::from_secs(5), |s| {
        s.history_lines == 1000
    });
    assert_eq!(st_a.max_history_lines, 1000);
    let rss_a_kib = read_proc_vm_rss_kib(st_a.daemon_pid);
    assert!(
        rss_a_kib < 64 * 1024,
        "daemon VmRSS too high under 50k line flood (--scrollback-lines 1000): {rss_a_kib} KiB"
    );
    kill_session_cli(rt.path(), "mema");

    // Case B: --scrollback-bytes 512K with 50,000 lines flood
    let done_b = rt.path().join("done_b");
    let py_flood_b = format!(
        r#"
import sys, time
chunk = "".join(f"FLOOD_B_{{i:06d}}_0123456789012345678901234567890123456789\n" for i in range(500))
for b in range(100):
    sys.stdout.write(chunk)
sys.stdout.write("FLOOD_B_DONE\n")
sys.stdout.flush()
open({done:?}, "w").write("1")
time.sleep(30)
"#,
        done = done_b.to_str().unwrap()
    );

    let (mut cb, mut mb, _ob) = spawn_stay_pty(
        80,
        24,
        &[
            "--runtime-dir",
            rt.as_str(),
            "--scrollback-bytes",
            "512K",
            "memb",
            "--",
            "python3",
            "-c",
            &py_flood_b,
        ],
        &[],
    );
    std::thread::sleep(Duration::from_millis(40));
    mb.write_all(&[0x1c]).unwrap();
    let _ = drain_pty_until_exit(&mut cb, &mut mb, Duration::from_secs(4));

    let deadline_b = Instant::now() + Duration::from_secs(10);
    while !done_b.exists() && Instant::now() < deadline_b {
        std::thread::sleep(Duration::from_millis(25));
    }
    assert!(done_b.exists(), "50k line flood B blocked or timed out");

    // 512 KiB / (80 * 24 + 32) = 524288 / 1952 = 268 lines
    let expected_lines = (512 * 1024) / (80 * 24 + 32);
    let st_b = wait_for_status(rt.path(), "memb", Duration::from_secs(5), |s| {
        s.history_lines == expected_lines
    });
    assert_eq!(st_b.max_history_lines, expected_lines);
    let rss_b_kib = read_proc_vm_rss_kib(st_b.daemon_pid);
    assert!(
        rss_b_kib < 64 * 1024,
        "daemon VmRSS too high under 50k line flood (--scrollback-bytes 512K): {rss_b_kib} KiB"
    );
    kill_session_cli(rt.path(), "memb");
}

#[test]
fn e2e_repeated_detach_reattach_20_cycles_no_fd_leak() {
    let rt = TestRuntimeDir::new("cyc");

    let (mut c0, mut m0, _o0) = spawn_stay_pty(
        80,
        24,
        &["--runtime-dir", rt.as_str(), "cyc", "--", "/bin/sh"],
        &[],
    );
    std::thread::sleep(Duration::from_millis(150));
    m0.write_all(b"echo CYCLE_INIT_$$\n").unwrap();
    read_pty_until(&mut m0, b"CYCLE_INIT_", Duration::from_secs(4));
    m0.write_all(&[0x1c]).unwrap();
    let (_, code0) = drain_pty_until_exit(&mut c0, &mut m0, Duration::from_secs(4));
    assert_eq!(code0, 0);

    let st0 = wait_until_detached(rt.path(), "cyc");
    let baseline_fds = count_proc_fds(st0.daemon_pid);

    for round in 1..=20 {
        let (mut c, mut m, _o) =
            spawn_stay_pty(80, 24, &["--runtime-dir", rt.as_str(), "cyc"], &[]);
        let marker = format!("ROUND_{round:02}_OK");
        wait_until_attached(rt.path(), "cyc");
        m.write_all(format!("echo {marker}\n").as_bytes()).unwrap();
        read_pty_until(&mut m, marker.as_bytes(), Duration::from_secs(4));

        m.write_all(&[0x1c]).unwrap();
        let (_, code) = drain_pty_until_exit(&mut c, &mut m, Duration::from_secs(4));
        assert_eq!(code, 0, "cycle {round} detach failed");
        wait_until_detached(rt.path(), "cyc");
    }

    let st_end = query_status(rt.path(), "cyc");
    assert_eq!(st_end.daemon_pid, st0.daemon_pid);
    assert_eq!(st_end.child_pid, st0.child_pid);
    let end_fds = count_proc_fds(st_end.daemon_pid);
    assert_eq!(
        end_fds, baseline_fds,
        "daemon FD leak detected across 20 attach/detach cycles: baseline={baseline_fds}, end={end_fds}"
    );

    kill_session_cli(rt.path(), "cyc");
}

#[test]
fn e2e_client_sigkill_survival_custom_detach_key_and_none_passthrough() {
    let rt = TestRuntimeDir::new("keys");

    // 1. Client SIGKILL crash must NOT affect daemon or child process!
    let (mut c1, mut m1, _o1) = spawn_stay_pty(
        80,
        24,
        &["--runtime-dir", rt.as_str(), "surv", "--", "/bin/sh"],
        &[],
    );
    std::thread::sleep(Duration::from_millis(150));
    m1.write_all(b"echo BEFORE_CLIENT_KILL\n").unwrap();
    read_pty_until(&mut m1, b"BEFORE_CLIENT_KILL", Duration::from_secs(4));

    let st_before = query_status(rt.path(), "surv");
    unsafe {
        libc::kill(c1.id() as i32, libc::SIGKILL);
    }
    let _ = c1.wait();
    let st_after = wait_until_detached(rt.path(), "surv");
    assert_eq!(st_after.daemon_pid, st_before.daemon_pid);
    assert_eq!(st_after.child_pid, st_before.child_pid);

    // 2. Custom `--detach-key ctrl-a`: `0x1c` (Ctrl-\) passes through, `0x01` (Ctrl-A) detaches!
    let py_byte_echo = r#"stty -echo raw; printf 'BYTE_READY\n'; b=$(dd bs=1 count=1 2>/dev/null | od -An -tx1 | tr -d ' \n'); stty sane; printf 'SAW_HEX=%s\n' "$b"; sleep 30"#;
    let (mut c2, mut m2, _o2) = spawn_stay_pty(
        80,
        24,
        &[
            "--runtime-dir",
            rt.as_str(),
            "--detach-key",
            "ctrl-a",
            "kcustom",
            "--",
            "/bin/sh",
            "-c",
            py_byte_echo,
        ],
        &[],
    );
    read_pty_until(&mut m2, b"BYTE_READY", Duration::from_secs(4));
    // Send 0x1c -> must NOT detach, must arrive as hex 1c inside child!
    m2.write_all(&[0x1c]).unwrap();
    read_pty_until(&mut m2, b"SAW_HEX=1c", Duration::from_secs(4));
    // Send 0x01 (Ctrl-A) -> MUST detach cleanly!
    m2.write_all(&[0x01]).unwrap();
    let (_, code2) = drain_pty_until_exit(&mut c2, &mut m2, Duration::from_secs(4));
    assert_eq!(code2, 0);
    wait_until_detached(rt.path(), "kcustom");

    // 3. `--detach-key none`: `0x1c` passes through verbatim; remote `stay detach` still detaches!
    let (mut c3, mut m3, _o3) = spawn_stay_pty(
        80,
        24,
        &[
            "--runtime-dir",
            rt.as_str(),
            "--detach-key",
            "none",
            "knone",
            "--",
            "/bin/sh",
            "-c",
            py_byte_echo,
        ],
        &[],
    );
    read_pty_until(&mut m3, b"BYTE_READY", Duration::from_secs(4));
    m3.write_all(&[0x1c]).unwrap();
    read_pty_until(&mut m3, b"SAW_HEX=1c", Duration::from_secs(4));
    let det = Command::new(stay_bin())
        .args(["--runtime-dir", rt.as_str(), "detach", "knone"])
        .output()
        .unwrap();
    assert!(det.status.success());
    let (_, code3) = drain_pty_until_exit(&mut c3, &mut m3, Duration::from_secs(4));
    assert_eq!(code3, 0);

    kill_session_cli(rt.path(), "surv");
    kill_session_cli(rt.path(), "kcustom");
    kill_session_cli(rt.path(), "knone");
}

#[test]
fn e2e_audit_11_incomplete_csi_and_utf8_across_attach_cutover() {
    let rt = TestRuntimeDir::new("q11");
    let p1_done = rt.path().join("p1_done");
    let go_p2 = rt.path().join("go_p2");
    let p2_done = rt.path().join("p2_done");
    let go_p3 = rt.path().join("go_p3");

    // Stage 1 (offline): write `PREFIX_` + incomplete CSI `\x1b[31`
    // Stage 2 (after reconnect #1): write `mRED\x1b[0m ` + incomplete UTF-8 prefix `\xe4\xbd` (2/3 of '你')
    // Stage 3 (after reconnect #2): write final UTF-8 byte `\xa0` + `_DONE_11\n`
    let py = format!(
        r#"
import sys, os, time
out = sys.stdout.buffer
out.write(b"PREFIX_\x1b[31")
out.flush()
open({p1:?}, "w").write("1")
while not os.path.exists({g2:?}):
    time.sleep(0.01)
out.write(b"mRED\x1b[0m \xe4\xbd")
out.flush()
open({p2:?}, "w").write("1")
while not os.path.exists({g3:?}):
    time.sleep(0.01)
out.write(b"\xa0_DONE_11\n")
out.flush()
time.sleep(30)
"#,
        p1 = p1_done.to_str().unwrap(),
        g2 = go_p2.to_str().unwrap(),
        p2 = p2_done.to_str().unwrap(),
        g3 = go_p3.to_str().unwrap(),
    );

    // Start session and detach immediately so Stage 1 happens offline.
    let (mut c0, mut m0, _o0) = spawn_stay_pty(
        80,
        24,
        &["--runtime-dir", rt.as_str(), "split", "--", "python3", "-c", &py],
        &[],
    );
    std::thread::sleep(Duration::from_millis(30));
    m0.write_all(&[0x1c]).unwrap();
    let _ = drain_pty_until_exit(&mut c0, &mut m0, Duration::from_secs(4));

    let dl1 = Instant::now() + Duration::from_secs(5);
    while !p1_done.exists() && Instant::now() < dl1 {
        std::thread::sleep(Duration::from_millis(15));
    }
    assert!(p1_done.exists());
    std::thread::sleep(Duration::from_millis(80));

    // Reconnect #1 across incomplete CSI `\x1b[31` -> trigger `mRED\x1b[0m \xe4\xbd` -> verify red RED!
    let (mut c1, mut m1, _o1) = spawn_stay_pty(80, 24, &["--runtime-dir", rt.as_str(), "split"], &[]);
    let snap1 = read_pty_until(&mut m1, b"PREFIX_", Duration::from_secs(4));
    std::thread::sleep(Duration::from_millis(50));
    fs::write(&go_p2, b"1").unwrap();
    let live1 = read_pty_until(&mut m1, b"RED", Duration::from_secs(4));

    let mut outer1 = OuterTerm::new(80, 24, 500);
    outer1.feed(&snap1);
    outer1.feed(&live1);
    let row0 = outer1.row_text(0);
    assert!(
        row0.contains("PREFIX_RED") && !row0.contains("mRED"),
        "incomplete CSI across cutover corrupted output: {row0:?}"
    );
    // 'R' is at column 7 ("PREFIX_".len()) and must be Red!
    let cell_r = &outer1.term.grid()[Line(0)][Column(7)];
    assert_eq!(cell_r.c, 'R');
    assert_eq!(cell_r.fg, Color::Named(NamedColor::Red));

    // Wait for incomplete UTF-8 prefix `\xe4\xbd` to settle, then detach and reconnect #2!
    let dl2 = Instant::now() + Duration::from_secs(5);
    while !p2_done.exists() && Instant::now() < dl2 {
        std::thread::sleep(Duration::from_millis(15));
    }
    assert!(p2_done.exists());
    std::thread::sleep(Duration::from_millis(80));
    m1.write_all(&[0x1c]).unwrap();
    let _ = drain_pty_until_exit(&mut c1, &mut m1, Duration::from_secs(4));
    wait_until_detached(rt.path(), "split");

    // Reconnect #2 across incomplete UTF-8 `\xe4\xbd` -> trigger final byte `\xa0_DONE_11\n`!
    let (mut c2, mut m2, _o2) = spawn_stay_pty(80, 24, &["--runtime-dir", rt.as_str(), "split"], &[]);
    let snap2 = read_pty_until(&mut m2, b"PREFIX_", Duration::from_secs(4));
    std::thread::sleep(Duration::from_millis(60));
    fs::write(&go_p3, b"1").unwrap();
    let live2 = read_pty_until(&mut m2, b"_DONE_11", Duration::from_secs(4));

    let mut outer2 = OuterTerm::new(80, 24, 500);
    outer2.feed(&snap2);
    outer2.feed(&live2);
    let final_row = outer2.row_text(0);
    assert!(
        final_row.contains("PREFIX_RED 你_DONE_11"),
        "incomplete UTF-8 across cutover corrupted output: {final_row:?}"
    );
    assert!(!final_row.contains('\u{fffd}'), "replacement char leaked: {final_row:?}");

    m2.write_all(&[0x1c]).unwrap();
    let _ = drain_pty_until_exit(&mut c2, &mut m2, Duration::from_secs(4));
    kill_session_cli(rt.path(), "split");
}

#[test]
fn e2e_audit_16_unclosed_sync_output_2026_across_reconnect() {
    let rt = TestRuntimeDir::new("q16");
    let mid_done = rt.path().join("sync_mid");
    let go_close = rt.path().join("sync_close");

    // Write `A\x1b[?2026hB` while detached, then `C\x1b[?2026l\nSYNC_DONE_16\n` after reconnect!
    let py = format!(
        r#"
import sys, os, time
out = sys.stdout.buffer
out.write(b"A\x1b[?2026hB")
out.flush()
open({mid:?}, "w").write("1")
while not os.path.exists({close:?}):
    time.sleep(0.01)
out.write(b"C\x1b[?2026l\nSYNC_DONE_16\n")
out.flush()
time.sleep(30)
"#,
        mid = mid_done.to_str().unwrap(),
        close = go_close.to_str().unwrap(),
    );

    let (mut c0, mut m0, _o0) = spawn_stay_pty(
        80,
        24,
        &["--runtime-dir", rt.as_str(), "sync2026", "--", "python3", "-c", &py],
        &[],
    );
    std::thread::sleep(Duration::from_millis(30));
    m0.write_all(&[0x1c]).unwrap();
    let _ = drain_pty_until_exit(&mut c0, &mut m0, Duration::from_secs(4));

    let dl = Instant::now() + Duration::from_secs(5);
    while !mid_done.exists() && Instant::now() < dl {
        std::thread::sleep(Duration::from_millis(15));
    }
    assert!(mid_done.exists());
    std::thread::sleep(Duration::from_millis(60));

    // Reconnect while `?2026h` frame is still open and unexpired!
    let (mut c1, mut m1, _o1) =
        spawn_stay_pty(80, 24, &["--runtime-dir", rt.as_str(), "sync2026"], &[]);
    let snap = read_pty_until(&mut m1, b"\x1b[?2026hB", Duration::from_secs(4));
    // Trigger closing `C\x1b[?2026l`
    fs::write(&go_close, b"1").unwrap();
    let live = read_pty_until(&mut m1, b"SYNC_DONE_16", Duration::from_secs(4));

    let mut outer = OuterTerm::new(80, 24, 500);
    outer.feed(&snap);
    outer.feed(&live);

    let all = outer.all_lines().join("\n");
    assert!(
        outer.row_text(0) == "ABC" || all.contains("ABC"),
        "expected 'ABC' after closing ?2026h across reconnect, got lines: {:?}",
        outer.all_lines()
    );
    assert!(all.contains("SYNC_DONE_16"));

    m1.write_all(&[0x1c]).unwrap();
    let _ = drain_pty_until_exit(&mut c1, &mut m1, Duration::from_secs(4));
    kill_session_cli(rt.path(), "sync2026");
}
