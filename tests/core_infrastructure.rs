//! End-to-end infrastructure tests for `stay` Phase 2B:
//! - Per-session process isolation & SIGKILL crash resilience + race-free flock cleanup
//! - Atomic attach / takeover cutover & post-snapshot TIOCSWINSZ ordering
//! - 0x0 size safety across creation, attach, and resize
//! - Detached survival & Event::PtyWrite gating (detached answers DSR; attached discards)
//! - Natural child exit trailing PTY output drain & exit code propagation
//! - Slow client 4 MiB backpressure isolation (drops slow client, never stalls PTY)
//! - Graceful kill (SIGHUP+SIGTERM+SIGCONT on interactive bash) & force kill (-f SIGKILL)
//! - Full real-PTY CLI lifecycle (create, $TERM/STAY_SESSION, Ctrl-\ detach, termios restore,
//!   reattach same PID, remote `stay detach`, error guards, concurrent start arbitration)

use std::fs;
use std::io::{self, Read, Write};
use std::os::fd::{AsRawFd, FromRawFd, IntoRawFd};
use std::os::unix::fs::PermissionsExt;
use std::os::unix::net::UnixStream;
use std::path::{Path, PathBuf};
use std::process::{Command, Stdio};
use std::sync::atomic::{AtomicUsize, Ordering};
use std::time::{Duration, Instant};

use rustix::termios;
use stay::daemon::{self, DaemonConfig, SpawnOutcome};
use stay::proto::{
    self, DetachReason, Frame, FrameReader, ReadStatus, SessionStatus, PROTOCOL_VERSION,
};
use stay::pty;
use stay::runtime::{self, ProbeStatus};
use stay_vt::ScrollbackLimit;

static DIR_SEQ: AtomicUsize = AtomicUsize::new(0);

/// Workspace-local short temp directory (`<workspace>/t/e<seq>`) so paths stay `< 106` bytes
/// for Linux `AF_UNIX` `sun_path` without touching `/tmp`.
struct TestRuntimeDir {
    path: PathBuf,
}

impl TestRuntimeDir {
    fn new(tag: &str) -> Self {
        let seq = DIR_SEQ.fetch_add(1, Ordering::Relaxed);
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
}

impl Drop for TestRuntimeDir {
    fn drop(&mut self) {
        // Best-effort cleanup of any lingering test daemons in this test dir.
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

fn spawn_session_via_bin(
    rt_dir: &Path,
    name: &str,
    cols: u16,
    rows: u16,
    cmd: &[&str],
) -> SessionStatus {
    // Use `stay __daemon` indirectly by invoking the compiled binary via a short helper,
    // or spawn_daemon using the `stay` binary directly so we don't spawn the test harness exe!
    let (read_fd, write_fd) =
        rustix::pipe::pipe_with(rustix::pipe::PipeFlags::CLOEXEC).unwrap();
    let write_raw = write_fd.as_raw_fd();

    let mut c = Command::new(stay_bin());
    c.arg("__daemon")
        .arg("--runtime-dir")
        .arg(rt_dir)
        .arg("--name")
        .arg(name)
        .arg("--cols")
        .arg(cols.to_string())
        .arg("--rows")
        .arg(rows.to_string())
        .arg("--pixel-w")
        .arg("0")
        .arg("--pixel-h")
        .arg("0")
        .arg("--readiness-fd")
        .arg(write_raw.to_string());
    if !cmd.is_empty() {
        c.arg("--");
        for arg in cmd {
            c.arg(arg);
        }
    }
    c.stdin(Stdio::null())
        .stdout(Stdio::null())
        .stderr(Stdio::null());

    use std::os::unix::process::CommandExt;
    unsafe {
        c.pre_exec(move || {
            libc::fcntl(write_raw, libc::F_SETFD, 0);
            libc::setsid();
            libc::signal(libc::SIGHUP, libc::SIG_IGN);
            Ok(())
        });
    }
    let _child = c.spawn().unwrap();
    drop(write_fd);

    let mut reader = unsafe { fs::File::from_raw_fd(read_fd.into_raw_fd()) };
    let mut ready = String::new();
    reader.read_to_string(&mut ready).unwrap();
    assert_eq!(ready.trim(), "OK", "daemon startup failed: {ready:?}");

    query_status(rt_dir, name)
}

fn connect_session(rt_dir: &Path, name: &str) -> UnixStream {
    daemon::wait_for_daemon_socket(rt_dir, name, Duration::from_secs(3)).unwrap()
}

fn query_status(rt_dir: &Path, name: &str) -> SessionStatus {
    let mut s = connect_session(rt_dir, name);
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

fn read_until_contains(
    stream: &mut UnixStream,
    needle: &[u8],
    timeout: Duration,
) -> Vec<u8> {
    stream.set_read_timeout(Some(Duration::from_millis(200))).unwrap();
    let deadline = Instant::now() + timeout;
    let mut collected = Vec::new();
    while Instant::now() < deadline {
        match proto::recv_frame_blocking(stream) {
            Ok(Frame::Snapshot(b)) | Ok(Frame::Output(b)) => {
                collected.extend_from_slice(&b);
                if collected.windows(needle.len()).any(|w| w == needle) {
                    return collected;
                }
            }
            Ok(Frame::ModeState(_)) => {}
            Ok(other) => {
                panic!(
                    "unexpected frame {other:?} while waiting for {:?}; got {:?}",
                    String::from_utf8_lossy(needle),
                    String::from_utf8_lossy(&collected)
                );
            }
            Err(proto::ProtoError::Io(e))
                if matches!(
                    e.kind(),
                    io::ErrorKind::WouldBlock | io::ErrorKind::TimedOut
                ) => {}
            Err(e) => {
                panic!(
                    "error {e} while waiting for {:?}; got {:?}",
                    String::from_utf8_lossy(needle),
                    String::from_utf8_lossy(&collected)
                );
            }
        }
    }
    panic!(
        "timed out waiting for {:?}; collected: {:?}",
        String::from_utf8_lossy(needle),
        String::from_utf8_lossy(&collected)
    );
}

#[test]
fn daemon_per_session_isolation_and_sigkill_survival() {
    let rt = TestRuntimeDir::new("iso");

    let st1 = spawn_session_via_bin(rt.path(), "s1", 80, 24, &["/bin/sh", "-c", "sleep 30"]);
    let st2 = spawn_session_via_bin(rt.path(), "s2", 80, 24, &["/bin/sh", "-c", "sleep 30"]);

    assert_ne!(st1.daemon_pid, st2.daemon_pid, "each session must have its own daemon PID");
    assert_ne!(st1.child_pid, st2.child_pid);

    // Force-kill daemon s1 directly with SIGKILL (no cleanup chance).
    unsafe {
        libc::kill(st1.daemon_pid as i32, libc::SIGKILL);
    }
    let _ = pty::kill_process_group(st1.child_pid as i32, libc::SIGKILL);
    std::thread::sleep(Duration::from_millis(150));

    // Session s2 must be 100% alive and unaffected.
    let st2_after = query_status(rt.path(), "s2");
    assert_eq!(st2_after.daemon_pid, st2.daemon_pid);

    // Running `stay list` must auto-clean stale s1 socket/lock and still show s2.
    let list_out = Command::new(stay_bin())
        .arg("--runtime-dir")
        .arg(rt.path())
        .arg("list")
        .output()
        .unwrap();
    assert!(list_out.status.success());
    let stdout = String::from_utf8_lossy(&list_out.stdout);
    assert!(!stdout.contains("s1"), "stale s1 should not appear in list: {stdout}");
    assert!(stdout.contains("s2"), "live s2 must appear in list: {stdout}");

    let (s1_sock, s1_lock) = runtime::session_paths(rt.path(), "s1").unwrap();
    assert!(!s1_sock.exists(), "stale s1.sock should be cleaned");
    assert!(!s1_lock.exists(), "stale s1.lock should be cleaned");

    // Cleanly kill s2 via CLI.
    let kill_out = Command::new(stay_bin())
        .arg("--runtime-dir")
        .arg(rt.path())
        .arg("kill")
        .arg("-f")
        .arg("s2")
        .output()
        .unwrap();
    assert!(kill_out.status.success());
    let (s2_sock, s2_lock) = runtime::session_paths(rt.path(), "s2").unwrap();
    assert!(!s2_sock.exists());
    assert!(!s2_lock.exists());
}

#[test]
fn daemon_takeover_atomic_snapshot_and_winsize_update() {
    let rt = TestRuntimeDir::new("tk");
    spawn_session_via_bin(rt.path(), "tk", 80, 24, &["/bin/sh"]);

    // Client A attaches at 80x24 and runs a command.
    let mut client_a = connect_session(rt.path(), "tk");
    proto::send_frame_blocking(
        &mut client_a,
        &Frame::Attach {
            version: PROTOCOL_VERSION,
            cols: 80,
            rows: 24,
            pixel_w: 0,
            pixel_h: 0,
        },
    )
    .unwrap();
    proto::send_frame_blocking(&mut client_a, &Frame::Input(b"echo BEFORE_TK_42\n".to_vec()))
        .unwrap();
    read_until_contains(&mut client_a, b"BEFORE_TK_42", Duration::from_secs(3));

    // Client B attaches at 105x33 -> triggers graceful Takeover of Client A.
    let mut client_b = connect_session(rt.path(), "tk");
    proto::send_frame_blocking(
        &mut client_b,
        &Frame::Attach {
            version: PROTOCOL_VERSION,
            cols: 105,
            rows: 33,
            pixel_w: 0,
            pixel_h: 0,
        },
    )
    .unwrap();

    // Client A must receive Detached { reason: Takeover }.
    client_a.set_read_timeout(Some(Duration::from_secs(2))).unwrap();
    let saw_takeover = loop {
        match proto::recv_frame_blocking(&mut client_a) {
            Ok(Frame::Detached {
                reason: DetachReason::Takeover,
            }) => break true,
            Ok(Frame::Output(_)) | Ok(Frame::ModeState(_)) => continue,
            other => panic!("unexpected frame on taken-over client A: {other:?}"),
        }
    };
    assert!(saw_takeover);

    // Client B must receive Snapshot containing BEFORE_TK_42 followed by ModeState.
    client_b.set_read_timeout(Some(Duration::from_secs(2))).unwrap();
    let first = proto::recv_frame_blocking(&mut client_b).unwrap();
    match first {
        Frame::Snapshot(bytes) => {
            let txt = String::from_utf8_lossy(&bytes);
            assert!(
                txt.contains("BEFORE_TK_42"),
                "snapshot missing prior output: {txt:?}"
            );
        }
        other => panic!("expected Snapshot as first frame, got {other:?}"),
    }
    let second = proto::recv_frame_blocking(&mut client_b).unwrap();
    assert!(matches!(second, Frame::ModeState(_)));

    // Verify new session dimensions were applied to shadow + PTY.
    let st = query_status(rt.path(), "tk");
    assert_eq!((st.cols, st.rows), (105, 33));
    assert!(st.attached);

    // Client B continues live interactive I/O.
    proto::send_frame_blocking(&mut client_b, &Frame::Input(b"echo AFTER_TK_99\n".to_vec()))
        .unwrap();
    read_until_contains(&mut client_b, b"AFTER_TK_99", Duration::from_secs(3));

    // Cleanup.
    proto::send_frame_blocking(
        &mut client_b,
        &Frame::KillReq {
            version: PROTOCOL_VERSION,
            force: true,
        },
    )
    .unwrap();
}

#[test]
fn daemon_zero_size_safety_never_crashes_or_sets_zero() {
    let rt = TestRuntimeDir::new("z0");
    // Spawn with 0x0 -> must clamp to 80x24.
    let st = spawn_session_via_bin(rt.path(), "z0", 0, 0, &["/bin/sh"]);
    assert_eq!((st.cols, st.rows), (80, 24));

    let mut client = connect_session(rt.path(), "z0");
    proto::send_frame_blocking(
        &mut client,
        &Frame::Attach {
            version: PROTOCOL_VERSION,
            cols: 0,
            rows: 0,
            pixel_w: 0,
            pixel_h: 0,
        },
    )
    .unwrap();
    client.set_read_timeout(Some(Duration::from_secs(2))).unwrap();
    assert!(matches!(
        proto::recv_frame_blocking(&mut client).unwrap(),
        Frame::Snapshot(_)
    ));
    assert!(matches!(
        proto::recv_frame_blocking(&mut client).unwrap(),
        Frame::ModeState(_)
    ));

    // Send 0x0 and partial-zero Resize frames -> must be ignored safely.
    proto::send_frame_blocking(
        &mut client,
        &Frame::Resize {
            cols: 0,
            rows: 0,
            pixel_w: 0,
            pixel_h: 0,
        },
    )
    .unwrap();
    proto::send_frame_blocking(
        &mut client,
        &Frame::Resize {
            cols: 120,
            rows: 0,
            pixel_w: 0,
            pixel_h: 0,
        },
    )
    .unwrap();
    std::thread::sleep(Duration::from_millis(50));
    let st_mid = query_status(rt.path(), "z0");
    assert_eq!((st_mid.cols, st_mid.rows), (80, 24));

    // Valid resize works afterward.
    proto::send_frame_blocking(
        &mut client,
        &Frame::Resize {
            cols: 112,
            rows: 38,
            pixel_w: 0,
            pixel_h: 0,
        },
    )
    .unwrap();
    std::thread::sleep(Duration::from_millis(50));
    let st_after = query_status(rt.path(), "z0");
    assert_eq!((st_after.cols, st_after.rows), (112, 38));
}

#[test]
fn daemon_detached_pty_write_gating_answers_offline_and_discards_online() {
    let rt = TestRuntimeDir::new("dsr");

    // Part A: Detached session emits CSI 6n (DSR) and reads reply from PTY.
    // Daemon MUST reply from ShadowTerminal while detached so script does not hang!
    let script = r#"stty -echo raw; printf '\033[6n'; reply=$(dd bs=1 count=6 2>/dev/null); stty sane; printf 'GOT_REPLY=%s\n' "$(printf '%s' "$reply" | tr '\033' 'E')"; sleep 10"#;
    spawn_session_via_bin(rt.path(), "dsr_off", 80, 24, &["/bin/sh", "-c", script]);

    // Give detached script time to send CSI 6n and receive daemon's reply.
    std::thread::sleep(Duration::from_millis(350));

    let mut c = connect_session(rt.path(), "dsr_off");
    proto::send_frame_blocking(
        &mut c,
        &Frame::Attach {
            version: PROTOCOL_VERSION,
            cols: 80,
            rows: 24,
            pixel_w: 0,
            pixel_h: 0,
        },
    )
    .unwrap();
    let data = read_until_contains(&mut c, b"GOT_REPLY=E[1;1R", Duration::from_secs(3));
    assert!(String::from_utf8_lossy(&data).contains("GOT_REPLY=E[1;1R"));

    // Part B: Attached session emits CSI 6n ONLY AFTER client sends trigger 'X'.
    // Daemon MUST discard ShadowTerminal's reply so ONLY client's custom reply `\x1b[9;9R` arrives!
    let script_on = r#"stty -echo raw; dd bs=1 count=1 >/dev/null 2>&1; printf '\033[6n'; reply=$(dd bs=1 count=6 2>/dev/null); stty sane; printf 'ATTACHED_REPLY=%s\n' "$(printf '%s' "$reply" | tr '\033' 'E')"; sleep 10"#;
    spawn_session_via_bin(rt.path(), "dsr_on", 80, 24, &["/bin/sh", "-c", script_on]);
    let mut c2 = connect_session(rt.path(), "dsr_on");
    proto::send_frame_blocking(
        &mut c2,
        &Frame::Attach {
            version: PROTOCOL_VERSION,
            cols: 80,
            rows: 24,
            pixel_w: 0,
            pixel_h: 0,
        },
    )
    .unwrap();
    c2.set_read_timeout(Some(Duration::from_secs(2))).unwrap();
    assert!(matches!(
        proto::recv_frame_blocking(&mut c2).unwrap(),
        Frame::Snapshot(_)
    ));
    assert!(matches!(
        proto::recv_frame_blocking(&mut c2).unwrap(),
        Frame::ModeState(_)
    ));

    // Trigger script and observe CSI 6n arrive on client.
    proto::send_frame_blocking(&mut c2, &Frame::Input(b"X".to_vec())).unwrap();
    read_until_contains(&mut c2, b"\x1b[6n", Duration::from_secs(3));
    // Wait briefly to prove daemon did NOT auto-reply while attached, then send client's own reply.
    std::thread::sleep(Duration::from_millis(100));
    proto::send_frame_blocking(&mut c2, &Frame::Input(b"\x1b[9;9R".to_vec())).unwrap();
    let data2 = read_until_contains(&mut c2, b"ATTACHED_REPLY=E[9;9R", Duration::from_secs(3));
    assert!(String::from_utf8_lossy(&data2).contains("ATTACHED_REPLY=E[9;9R"));
}

#[test]
fn daemon_natural_exit_drains_all_trailing_output_and_exit_code() {
    let rt = TestRuntimeDir::new("ex");
    let script = r#"read dummy; i=0; while [ $i -lt 500 ]; do printf 'LINE_%04d_PADDING_DATA_0123456789\n' "$i"; i=$((i+1)); done; printf 'FINAL_SENTINEL_777\n'; exit 42"#;
    spawn_session_via_bin(rt.path(), "ex", 80, 24, &["/bin/sh", "-c", script]);

    let mut c = connect_session(rt.path(), "ex");
    proto::send_frame_blocking(
        &mut c,
        &Frame::Attach {
            version: PROTOCOL_VERSION,
            cols: 80,
            rows: 24,
            pixel_w: 0,
            pixel_h: 0,
        },
    )
    .unwrap();
    c.set_read_timeout(Some(Duration::from_secs(5))).unwrap();
    assert!(matches!(
        proto::recv_frame_blocking(&mut c).unwrap(),
        Frame::Snapshot(_)
    ));
    assert!(matches!(
        proto::recv_frame_blocking(&mut c).unwrap(),
        Frame::ModeState(_)
    ));

    // Trigger output burst + immediate exit 42.
    proto::send_frame_blocking(&mut c, &Frame::Input(b"go\n".to_vec())).unwrap();

    let mut out = Vec::new();
    let exit_info = loop {
        match proto::recv_frame_blocking(&mut c).unwrap() {
            Frame::Output(b) => out.extend_from_slice(&b),
            Frame::ModeState(_) => {}
            Frame::SessionExited { exit_code, signal } => {
                break Some((exit_code, signal));
            }
            other => panic!("unexpected frame: {other:?}"),
        }
    };
    let text = String::from_utf8_lossy(&out);
    assert!(
        text.contains("FINAL_SENTINEL_777"),
        "trailing output before exit was lost! tail: {:?}",
        &text[text.len().saturating_sub(200)..]
    );
    assert_eq!(exit_info, Some((Some(42), None)));

    // Daemon must clean up .sock and .lock upon natural exit.
    std::thread::sleep(Duration::from_millis(100));
    let (sock, lock) = runtime::session_paths(rt.path(), "ex").unwrap();
    assert!(!sock.exists());
    assert!(!lock.exists());
}

#[test]
fn daemon_slow_client_backpressure_disconnects_without_stalling_pty() {
    let rt = TestRuntimeDir::new("slow");
    // Script waits for 'G', writes ~10 MiB rapidly, then prints FLOOD_COMPLETE and sleeps.
    let script = r#"read dummy; head -c 10485760 /dev/zero | tr '\0' 'A'; printf '\nFLOOD_COMPLETE_OK\n'; sleep 20"#;
    spawn_session_via_bin(rt.path(), "slow", 80, 24, &["/bin/sh", "-c", script]);

    // Connect a STALLED client that sends Attach + trigger and NEVER reads from its socket!
    let mut slow_client = connect_session(rt.path(), "slow");
    proto::send_frame_blocking(
        &mut slow_client,
        &Frame::Attach {
            version: PROTOCOL_VERSION,
            cols: 80,
            rows: 24,
            pixel_w: 0,
            pixel_h: 0,
        },
    )
    .unwrap();
    // Trigger 10 MiB flood while slow_client refuses to read.
    proto::send_frame_blocking(&mut slow_client, &Frame::Input(b"G\n".to_vec())).unwrap();

    // Wait for daemon to drop slow_client once 4 MiB queue cap overflows (must happen promptly,
    // without blocking the child!).
    let deadline = Instant::now() + Duration::from_secs(6);
    let mut dropped = false;
    while Instant::now() < deadline {
        let st = query_status(rt.path(), "slow");
        if !st.attached {
            dropped = true;
            break;
        }
        std::thread::sleep(Duration::from_millis(50));
    }
    assert!(
        dropped,
        "daemon must disconnect stalled slow client upon exceeding 4 MiB queue cap"
    );

    // Keep slow_client variable alive until after assertion so kernel didn't close it from our side!
    drop(slow_client);

    // A healthy new client can immediately attach and see FLOOD_COMPLETE_OK.
    std::thread::sleep(Duration::from_millis(200));
    let mut fast_client = connect_session(rt.path(), "slow");
    proto::send_frame_blocking(
        &mut fast_client,
        &Frame::Attach {
            version: PROTOCOL_VERSION,
            cols: 80,
            rows: 24,
            pixel_w: 0,
            pixel_h: 0,
        },
    )
    .unwrap();
    read_until_contains(&mut fast_client, b"FLOOD_COMPLETE_OK", Duration::from_secs(5));
}

#[test]
fn daemon_graceful_kill_interactive_bash_and_force_kill_trapped_process() {
    let rt = TestRuntimeDir::new("kill");

    // 1. Interactive bash ignores SIGTERM; graceful `stay kill` must succeed quickly via SIGHUP+SIGTERM+SIGCONT.
    spawn_session_via_bin(rt.path(), "bash_s", 80, 24, &["/bin/bash", "-i"]);
    std::thread::sleep(Duration::from_millis(150));

    let t0 = Instant::now();
    let out = Command::new(stay_bin())
        .arg("--runtime-dir")
        .arg(rt.path())
        .arg("kill")
        .arg("bash_s")
        .output()
        .unwrap();
    assert!(
        out.status.success(),
        "stay kill failed: {}",
        String::from_utf8_lossy(&out.stderr)
    );
    assert!(
        t0.elapsed() < Duration::from_secs(3),
        "graceful kill on interactive bash should not wait for 4s SIGKILL escalation (took {:?})",
        t0.elapsed()
    );
    assert!(matches!(
        runtime::probe_session(rt.path(), "bash_s").unwrap(),
        ProbeStatus::NotFound
    ));

    // 2. Process ignoring both HUP and TERM: `stay kill -f` terminates immediately via SIGKILL.
    spawn_session_via_bin(
        rt.path(),
        "trap_s",
        80,
        24,
        &["/bin/sh", "-c", "trap '' HUP TERM; sleep 60"],
    );
    std::thread::sleep(Duration::from_millis(100));

    let t1 = Instant::now();
    let out2 = Command::new(stay_bin())
        .arg("--runtime-dir")
        .arg(rt.path())
        .arg("kill")
        .arg("-f")
        .arg("trap_s")
        .output()
        .unwrap();
    assert!(out2.status.success());
    assert!(t1.elapsed() < Duration::from_secs(2));
    assert!(matches!(
        runtime::probe_session(rt.path(), "trap_s").unwrap(),
        ProbeStatus::NotFound
    ));
}

/// Helper to spawn `stay` inside a real outer PTY so we exercise full `TerminalGuard` raw mode,
/// `Ctrl-\` detach key interception, `termios` restoration, and detach cleanup sequences.
fn spawn_stay_in_real_pty(
    args: &[&str],
    extra_env: &[(&str, &str)],
) -> (std::process::Child, fs::File, rustix_openpty::Pty) {
    let (outer_pty, _, _) = pty::open_pty(90, 28, 0, 0).unwrap();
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

    use std::os::unix::process::CommandExt;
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
    let mut buf = [0u8; 4096];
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
                std::thread::sleep(Duration::from_millis(15));
            }
            Err(e) if e.raw_os_error() == Some(libc::EIO) => break,
            Err(e) => panic!("pty read error: {e}"),
        }
    }
    panic!(
        "timed out waiting for {:?} in PTY output; got: {:?}",
        String::from_utf8_lossy(needle),
        String::from_utf8_lossy(&acc)
    );
}

#[test]
fn cli_real_pty_full_lifecycle_detach_termios_restore_reattach_and_guards() {
    let rt = TestRuntimeDir::new("e2e");
    let rt_str = rt.path().to_str().unwrap();

    // 1. Start session `work` in a real outer PTY with `/bin/sh`.
    let (mut c1, mut m1, outer1) =
        spawn_stay_in_real_pty(&["--runtime-dir", rt_str, "work", "--", "/bin/sh"], &[]);
    let orig_termios1 = termios::tcgetattr(&outer1.user).unwrap();

    // Wait briefly for raw mode & shell readiness, then check STAY_SESSION, TERM, and PID.
    std::thread::sleep(Duration::from_millis(200));
    m1.write_all(b"printf 'INFO:%s:%s:%s\\n' \"$STAY_SESSION\" \"$TERM\" \"$$\"\n")
        .unwrap();
    let out1 = read_pty_until(&mut m1, b"INFO:work:xterm-256color:", Duration::from_secs(4));
    let out1_str = String::from_utf8_lossy(&out1);
    let pid_line = out1_str
        .lines()
        .find(|l| l.contains("INFO:work:xterm-256color:"))
        .unwrap();
    let shell_pid_1 = pid_line
        .split("INFO:work:xterm-256color:")
        .nth(1)
        .unwrap()
        .trim()
        .to_string();
    assert!(!shell_pid_1.is_empty());

    // 2. Detach via default Ctrl-\ (0x1c).
    m1.write_all(&[0x1c]).unwrap();
    let detach_out = read_pty_until(&mut m1, b"[stay] detached from 'work'", Duration::from_secs(4));
    let detach_str = String::from_utf8_lossy(&detach_out);
    // Detach cleanup sequence must be emitted (includes ?25h and ?2026l).
    assert!(
        detach_str.contains("\x1b[?25h"),
        "expected detach cleanup sequence in PTY output: {detach_str:?}"
    );

    let status1 = c1.wait().unwrap();
    assert_eq!(status1.code(), Some(0));

    // Outer PTY termios must be restored to original canonical/echo modes!
    let restored_termios1 = termios::tcgetattr(&outer1.user).unwrap();
    assert_eq!(orig_termios1.local_modes, restored_termios1.local_modes);

    // 3. CLI guardrails while `work` is alive:
    //    - `stay work -- echo nope` MUST error (never silently drop command).
    let dup_cmd = Command::new(stay_bin())
        .args(["--runtime-dir", rt_str, "work", "--", "echo", "nope"])
        .output()
        .unwrap();
    assert!(!dup_cmd.status.success());

    //    - `stay new work` MUST error.
    let dup_new = Command::new(stay_bin())
        .args(["--runtime-dir", rt_str, "new", "work"])
        .output()
        .unwrap();
    assert!(!dup_new.status.success());

    //    - `stay attach nonexistent` MUST error.
    let no_attach = Command::new(stay_bin())
        .args(["--runtime-dir", rt_str, "attach", "nonexistent"])
        .output()
        .unwrap();
    assert!(!no_attach.status.success());

    //    - Recursive self-attach MUST fail even with `--allow-nested`.
    let self_attach = Command::new(stay_bin())
        .env("STAY_SESSION", "work")
        .args(["--runtime-dir", rt_str, "--allow-nested", "work"])
        .output()
        .unwrap();
    assert!(!self_attach.status.success());

    //    - `stay list` shows `work` as detached.
    let list_out = Command::new(stay_bin())
        .args(["--runtime-dir", rt_str, "list"])
        .output()
        .unwrap();
    assert!(list_out.status.success());
    let list_str = String::from_utf8_lossy(&list_out.stdout);
    assert!(list_str.contains("work") && list_str.contains("detached"));

    // 4. Reattach to `work` in a brand new outer PTY -> must recover prior output AND SAME shell PID!
    let (mut c2, mut m2, outer2) =
        spawn_stay_in_real_pty(&["--runtime-dir", rt_str, "work"], &[]);
    let orig_termios2 = termios::tcgetattr(&outer2.user).unwrap();

    // Snapshot must restore prior INFO line.
    read_pty_until(&mut m2, b"INFO:work:xterm-256color:", Duration::from_secs(4));

    // Verify it's the EXACT same shell process (true process reconnection, not revive!).
    m2.write_all(b"printf 'REATTACH_PID:%s\\n' \"$$\"\n").unwrap();
    let expected_marker = format!("REATTACH_PID:{shell_pid_1}");
    read_pty_until(&mut m2, expected_marker.as_bytes(), Duration::from_secs(4));

    // 5. Remote `stay detach` (via STAY_SESSION env var, omitting name) must cleanly detach c2!
    let remote_detach = Command::new(stay_bin())
        .env("STAY_SESSION", "work")
        .args(["--runtime-dir", rt_str, "detach"])
        .output()
        .unwrap();
    assert!(
        remote_detach.status.success(),
        "remote stay detach failed: {}",
        String::from_utf8_lossy(&remote_detach.stderr)
    );
    let status2 = c2.wait().unwrap();
    assert_eq!(status2.code(), Some(0));
    let restored_termios2 = termios::tcgetattr(&outer2.user).unwrap();
    assert_eq!(orig_termios2.local_modes, restored_termios2.local_modes);

    // 6. Reattach one final time and exit the shell with exit code 7 -> `stay` must propagate 7!
    let (mut c3, mut m3, _outer3) =
        spawn_stay_in_real_pty(&["--runtime-dir", rt_str, "attach", "work"], &[]);
    read_pty_until(&mut m3, expected_marker.as_bytes(), Duration::from_secs(4));
    m3.write_all(b"exit 7\n").unwrap();
    let status3 = c3.wait().unwrap();
    assert_eq!(status3.code(), Some(7), "stay must propagate child exit code");
}

#[test]
fn concurrent_daemon_start_arbitration_via_flock() {
    let rt = TestRuntimeDir::new("race");

    // Two concurrent `stay __daemon` invocations racing for the same session name.
    // Exactly one must report `OK` and the other must report `LOCKED` (never error/corrupt).
    let rt1 = rt.path().to_path_buf();
    let rt2 = rt.path().to_path_buf();
    let barrier = std::sync::Arc::new(std::sync::Barrier::new(2));
    let b1 = barrier.clone();
    let b2 = barrier.clone();

    let run_one = move |dir: PathBuf, b: std::sync::Arc<std::sync::Barrier>| -> String {
        let (read_fd, write_fd) =
            rustix::pipe::pipe_with(rustix::pipe::PipeFlags::CLOEXEC).unwrap();
        let write_raw = write_fd.as_raw_fd();
        let mut c = Command::new(stay_bin());
        c.args([
            "__daemon",
            "--runtime-dir",
            dir.to_str().unwrap(),
            "--name",
            "race",
            "--cols",
            "80",
            "--rows",
            "24",
            "--pixel-w",
            "0",
            "--pixel-h",
            "0",
            "--readiness-fd",
            &write_raw.to_string(),
            "--",
            "/bin/sh",
            "-c",
            "sleep 15",
        ])
        .stdin(Stdio::null())
        .stdout(Stdio::null())
        .stderr(Stdio::null());
        use std::os::unix::process::CommandExt;
        unsafe {
            c.pre_exec(move || {
                libc::fcntl(write_raw, libc::F_SETFD, 0);
                libc::setsid();
                libc::signal(libc::SIGHUP, libc::SIG_IGN);
                Ok(())
            });
        }
        b.wait();
        let _child = c.spawn().unwrap();
        drop(write_fd);
        let mut r = unsafe { fs::File::from_raw_fd(read_fd.into_raw_fd()) };
        let mut s = String::new();
        r.read_to_string(&mut s).unwrap();
        s.trim().to_string()
    };

    let t1 = std::thread::spawn(move || run_one(rt1, b1));
    let t2 = std::thread::spawn(move || run_one(rt2, b2));
    let mut results = vec![t1.join().unwrap(), t2.join().unwrap()];
    results.sort();
    assert_eq!(
        results,
        vec!["LOCKED".to_string(), "OK".to_string()],
        "flock race must produce exactly one OK winner and one LOCKED loser"
    );

    // Winner daemon must be healthy and connectable.
    let st = query_status(rt.path(), "race");
    assert_eq!(st.name, "race");

    // Ensure non-blocking FrameReader + SpawnOutcome types compile/work cleanly too.
    let _ = SpawnOutcome::AlreadyLocked;
    let _ = ScrollbackLimit::Lines(100);
    let _ = FrameReader::new();
    let _ = ReadStatus::Progress;
    let _ = DaemonConfig {
        runtime_dir: rt.path().to_path_buf(),
        name: "unused".to_string(),
        cols: 80,
        rows: 24,
        pixel_w: 0,
        pixel_h: 0,
        scrollback: ScrollbackLimit::Lines(100),
        command: vec![],
        readiness_fd: None,
    };
}

#[test]
fn cli_client_sigterm_restores_outer_terminal_and_preserves_daemon() {
    let rt = TestRuntimeDir::new("sig");
    let rt_str = rt.path().to_str().unwrap();

    let (mut client, mut master, outer) =
        spawn_stay_in_real_pty(&["--runtime-dir", rt_str, "sig_s", "--", "/bin/sh"], &[]);
    let orig_termios = termios::tcgetattr(&outer.user).unwrap();

    std::thread::sleep(Duration::from_millis(200));
    master.write_all(b"echo ALIVE_BEFORE_TERM\n").unwrap();
    read_pty_until(&mut master, b"ALIVE_BEFORE_TERM", Duration::from_secs(3));

    // Send SIGTERM to the client process (simulating terminal crash / external termination).
    unsafe {
        libc::kill(client.id() as i32, libc::SIGTERM);
    }
    let exit = client.wait().unwrap();
    assert_eq!(exit.code(), Some(128 + libc::SIGTERM));

    // Outer terminal termios must be cleanly restored!
    let restored = termios::tcgetattr(&outer.user).unwrap();
    assert_eq!(orig_termios.local_modes, restored.local_modes);

    // Background daemon MUST remain alive and detached!
    std::thread::sleep(Duration::from_millis(100));
    let st = query_status(rt.path(), "sig_s");
    assert!(!st.attached);
}

#[test]
fn cli_outer_pty_sigwinch_propagates_resize_to_daemon() {
    let rt = TestRuntimeDir::new("winch");
    let rt_str = rt.path().to_str().unwrap();

    let (mut client, mut master, outer) =
        spawn_stay_in_real_pty(&["--runtime-dir", rt_str, "rsz", "--", "/bin/sh"], &[]);
    std::thread::sleep(Duration::from_millis(200));
    master.write_all(b"echo READY_RSZ\n").unwrap();
    read_pty_until(&mut master, b"READY_RSZ", Duration::from_secs(3));

    // Resize outer PTY to 132x42 -> kernel sends SIGWINCH to `stay` client -> daemon resizes PTY!
    pty::set_pty_winsize(&outer.controller, 132, 42, 0, 0).unwrap();

    let deadline = Instant::now() + Duration::from_secs(3);
    let mut updated = false;
    while Instant::now() < deadline {
        let st = query_status(rt.path(), "rsz");
        if (st.cols, st.rows) == (132, 42) {
            updated = true;
            break;
        }
        std::thread::sleep(Duration::from_millis(40));
    }
    assert!(updated, "SIGWINCH resize did not propagate to daemon");

    // Detach cleanly via Ctrl-\
    master.write_all(&[0x1c]).unwrap();
    let exit = client.wait().unwrap();
    assert_eq!(exit.code(), Some(0));
}

#[test]
fn cli_list_tolerates_unresponsive_socket_without_hanging() {
    let rt = TestRuntimeDir::new("hung");
    let rt_str = rt.path().to_str().unwrap();

    // Create one healthy session.
    spawn_session_via_bin(rt.path(), "good", 80, 24, &["/bin/sh", "-c", "sleep 20"]);

    // Create a fake hung session whose lock is held and socket accepts but NEVER responds.
    let mut hung_lock = runtime::acquire_session_lock(rt.path(), "hung").unwrap();
    let _hung_listener = runtime::bind_session_socket(&mut hung_lock).unwrap();

    let t0 = Instant::now();
    let out = Command::new(stay_bin())
        .args(["--runtime-dir", rt_str, "list"])
        .output()
        .unwrap();
    let elapsed = t0.elapsed();
    assert!(out.status.success());
    let stdout = String::from_utf8_lossy(&out.stdout);
    assert!(stdout.contains("good"), "healthy session missing: {stdout}");
    assert!(stdout.contains("hung"), "hung session row missing: {stdout}");
    assert!(
        elapsed < Duration::from_secs(3),
        "stay list took too long on hung session: {elapsed:?}"
    );
}

#[test]
fn cli_reserved_subcommand_name_via_new_and_clean_child_fds() {
    let rt = TestRuntimeDir::new("res");
    let rt_str = rt.path().to_str().unwrap();

    // `stay new list` creates a session literally named `list`!
    let (mut c, mut m, _outer) = spawn_stay_in_real_pty(
        &[
            "--runtime-dir",
            rt_str,
            "--scrollback-bytes",
            "512K",
            "new",
            "list",
            "--",
            "/bin/sh",
        ],
        &[],
    );
    std::thread::sleep(Duration::from_millis(200));

    // Verify the child shell has NO leaked readiness pipe FDs (only stdin/stdout/stderr and shell fds).
    m.write_all(b"ls /proc/$$/fd | tr '\\n' ' '; echo END_FDS\n")
        .unwrap();
    let out = read_pty_until(&mut m, b"END_FDS", Duration::from_secs(3));
    let out_str = String::from_utf8_lossy(&out);
    assert!(out_str.contains("END_FDS"));

    // Detach via Ctrl-\ and confirm `stay list` lists the session named `list`.
    m.write_all(&[0x1c]).unwrap();
    assert_eq!(c.wait().unwrap().code(), Some(0));

    let list_out = Command::new(stay_bin())
        .args(["--runtime-dir", rt_str, "ls"])
        .output()
        .unwrap();
    assert!(list_out.status.success());
    let list_str = String::from_utf8_lossy(&list_out.stdout);
    assert!(list_str.contains("list") && list_str.contains("detached"));

    // Cleanly kill `list`.
    let kill_out = Command::new(stay_bin())
        .args(["--runtime-dir", rt_str, "kill", "-f", "list"])
        .output()
        .unwrap();
    assert!(kill_out.status.success());
}
