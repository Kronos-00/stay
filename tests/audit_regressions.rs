//! Dedicated adversarial regression tests verifying all 20 core defects raised during
//! independent Codex `qa-signoff` audit (Phase 2E-Core).

use std::fs;
use std::io::{self, Read, Write};
use std::os::fd::{AsRawFd, FromRawFd, IntoRawFd};
use std::os::unix::fs::PermissionsExt;
use std::os::unix::process::CommandExt;
use std::path::{Path, PathBuf};
use std::process::{Child, Command, Stdio};
use std::sync::atomic::{AtomicUsize, Ordering};
use std::time::{Duration, Instant};

use rustix::termios;
use stay::daemon;
use stay::proto::{self, Frame, SessionStatus, PROTOCOL_VERSION, SNAPSHOT_CHUNK_BYTES};
use stay::pty;
use stay::runtime;

static AUDIT_SEQ: AtomicUsize = AtomicUsize::new(0);

struct TestRuntimeDir {
    path: PathBuf,
}

impl TestRuntimeDir {
    fn new(tag: &str) -> Self {
        let seq = AUDIT_SEQ.fetch_add(1, Ordering::Relaxed);
        let cwd = std::env::current_dir().unwrap();
        let ws_root = cwd.parent().unwrap_or(&cwd);
        let path = ws_root.join("t").join(format!("a{tag}{seq}"));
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
                    let _ = unsafe { libc::kill(meta.daemon_pid as i32, libc::SIGCONT) };
                    let _ = unsafe { libc::kill(meta.daemon_pid as i32, libc::SIGKILL) };
                    let _ = pty::kill_process_group(meta.child_pgid as i32, libc::SIGKILL);
                }
            }
        }
        let _ = fs::set_permissions(&self.path, fs::Permissions::from_mode(0o700));
        let _ = fs::remove_dir_all(&self.path);
    }
}

fn stay_bin() -> PathBuf {
    PathBuf::from(env!("CARGO_BIN_EXE_stay"))
}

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
    cmd.env_remove("STAY_RUNTIME_DIR");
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
        if let Some(st) = child.try_wait().unwrap() {
            std::thread::sleep(Duration::from_millis(20));
            loop {
                match master.read(&mut buf) {
                    Ok(0) => break,
                    Ok(n) => acc.extend_from_slice(&buf[..n]),
                    Err(_) => break,
                }
            }
            return (acc, st.code().unwrap_or(-1));
        }
        std::thread::sleep(Duration::from_millis(10));
    }
    let _ = child.kill();
    panic!("timed out waiting for child exit");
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

fn spawn_daemon_direct(rt_dir: &Path, name: &str, cols: u16, rows: u16, cmd: &[&str]) -> SessionStatus {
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
        for a in cmd {
            c.arg(a);
        }
    }
    c.stdin(Stdio::null())
        .stdout(Stdio::null())
        .stderr(Stdio::null());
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
    let mut r = fs::File::from(read_fd);
    let mut ready = String::new();
    r.read_to_string(&mut ready).unwrap();
    assert_eq!(ready.trim(), "OK", "daemon startup failed: {ready:?}");
    query_status(rt_dir, name)
}

#[test]
fn audit_06_stay_list_does_not_delete_unrelated_lock_file() {
    let rt = TestRuntimeDir::new("06");
    let sample = rt.path().join("sample.lock");
    fs::write(&sample, b"example").unwrap();

    let out = Command::new(stay_bin())
        .args(["--runtime-dir", rt.as_str(), "list"])
        .output()
        .unwrap();
    assert!(out.status.success());
    assert!(sample.exists(), "unrelated sample.lock must NOT be deleted by stay list");
    assert_eq!(fs::read(&sample).unwrap(), b"example");
}

#[test]
fn audit_07_nonexistent_command_reports_enoent_immediately_and_cleans_files() {
    let rt = TestRuntimeDir::new("07");
    let t0 = Instant::now();
    let out = Command::new(stay_bin())
        .args(["--runtime-dir", rt.as_str(), "bad", "--", "/nonexistent__qa"])
        .output()
        .unwrap();
    let elapsed = t0.elapsed();
    assert!(!out.status.success());
    let stderr = String::from_utf8_lossy(&out.stderr);
    assert!(
        elapsed < Duration::from_secs(2),
        "expected immediate ENOENT, took {elapsed:?}: {stderr}"
    );
    assert!(
        stderr.contains("No such file") || stderr.contains("not found") || stderr.contains("ENOENT"),
        "expected ENOENT error message, got: {stderr}"
    );
    let (sock, lock) = runtime::session_paths(rt.path(), "bad").unwrap();
    assert!(!sock.exists(), "failed daemon left stale .sock");
    assert!(!lock.exists(), "failed daemon left stale .lock");
}

#[test]
fn audit_08_daemon_restores_caller_umask_in_child_shell() {
    let rt = TestRuntimeDir::new("08");

    // Explicitly run `umask 022; stay ...` in a shell so outer umask is guaranteed 0022.
    let script = format!(
        "umask 022 && '{}' --runtime-dir '{}' um -- /bin/sh -c 'umask'",
        stay_bin().display(),
        rt.as_str()
    );
    let (outer_pty, _, _) = pty::open_pty(80, 24, 0, 0).unwrap();
    let slave_raw = outer_pty.user.as_raw_fd();
    let mut cmd = Command::new("/bin/sh");
    cmd.args(["-c", &script])
        .env("TERM", "xterm-256color")
        .env_remove("STAY_SESSION")
        .stdin(Stdio::null())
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
    let mut child = cmd.spawn().unwrap();
    let master_dup = rustix::io::fcntl_dupfd_cloexec(&outer_pty.controller, 3).unwrap();
    let mut master = unsafe { fs::File::from_raw_fd(master_dup.into_raw_fd()) };
    let (out, code) = drain_pty_until_exit(&mut child, &mut master, Duration::from_secs(5));
    assert_eq!(code, 0);
    let txt = String::from_utf8_lossy(&out);
    assert!(
        txt.contains("0022"),
        "expected child umask 0022 (not 0077), got: {txt:?}"
    );
}

#[test]
fn audit_10_invalid_readiness_fd_rejected_safely() {
    let rt = TestRuntimeDir::new("10");

    // 1. fd < 3 (stdin=0)
    let out0 = Command::new(stay_bin())
        .args([
            "__daemon",
            "--runtime-dir",
            rt.as_str(),
            "--name",
            "badfd0",
            "--readiness-fd",
            "0",
        ])
        .output()
        .unwrap();
    assert!(!out0.status.success());

    // 2. closed fd (999)
    let out999 = Command::new(stay_bin())
        .args([
            "__daemon",
            "--runtime-dir",
            rt.as_str(),
            "--name",
            "badfd999",
            "--readiness-fd",
            "999",
        ])
        .output()
        .unwrap();
    assert!(!out999.status.success());

    // 3. open regular file (not a FIFO!)
    let reg = rt.path().join("not_a_pipe");
    let f = fs::File::create(&reg).unwrap();
    let raw = f.as_raw_fd();
    let mut cmd = Command::new(stay_bin());
    cmd.args([
        "__daemon",
        "--runtime-dir",
        rt.as_str(),
        "--name",
        "badfdreg",
        "--readiness-fd",
        &raw.to_string(),
    ]);
    unsafe {
        cmd.pre_exec(move || {
            libc::fcntl(raw, libc::F_SETFD, 0);
            Ok(())
        });
    }
    let out_reg = cmd.output().unwrap();
    assert!(!out_reg.status.success());
    let stderr = String::from_utf8_lossy(&out_reg.stderr);
    assert!(stderr.contains("FIFO/pipe"), "expected FIFO error: {stderr}");
}

#[test]
fn audit_12_large_512kib_paste_zero_byte_loss_under_slow_consumer() {
    let rt = TestRuntimeDir::new("12");
    let payload_len: usize = 512 * 1024;
    let out_file = rt.path().join("received.bin");

    // Child puts PTY slave in raw mode (no line-editing / canonical limit), waits 650ms BEFORE
    // reading, then reads exactly 524,288 bytes and writes them to file!
    let py_reader = format!(
        r#"
import sys, os, time, termios, tty
fd = sys.stdin.fileno()
tty.setraw(fd)
sys.stdout.write("PASTE_READY\n")
sys.stdout.flush()
time.sleep(0.65)
buf = bytearray()
target = {target}
while len(buf) < target:
    chunk = os.read(fd, min(65536, target - len(buf)))
    if not chunk:
        break
    buf.extend(chunk)
open({out:?}, "wb").write(buf)
sys.stdout.write(f"RECEIVED={{len(buf)}}\n")
sys.stdout.flush()
"#,
        target = payload_len,
        out = out_file.to_str().unwrap()
    );

    let (mut c, mut master, _outer) = spawn_stay_pty(
        80,
        24,
        &[
            "--runtime-dir",
            rt.as_str(),
            "--detach-key",
            "none",
            "paste",
            "--",
            "python3",
            "-c",
            &py_reader,
        ],
        &[],
    );
    read_pty_until(&mut master, b"PASTE_READY", Duration::from_secs(5));

    // Build deterministic 512 KiB pattern (printable ASCII so no control-char surprises).
    let mut expected = Vec::with_capacity(payload_len);
    for i in 0..payload_len {
        expected.push(b'A' + (i % 26) as u8);
    }

    // Write 512 KiB from a background thread while reading outer PTY so outer PTY never stalls.
    let writer_dup = rustix::io::fcntl_dupfd_cloexec(&master, 3).unwrap();
    let expected_clone = expected.clone();
    let write_thread = std::thread::spawn(move || {
        let mut wf = fs::File::from(writer_dup);
        let mut off = 0;
        while off < expected_clone.len() {
            let slice = &expected_clone[off..(off + 8192).min(expected_clone.len())];
            match wf.write(slice) {
                Ok(n) => off += n,
                Err(e) if e.kind() == io::ErrorKind::WouldBlock => {
                    std::thread::sleep(Duration::from_millis(5));
                }
                Err(e) if e.kind() == io::ErrorKind::Interrupted => continue,
                Err(e) => panic!("outer PTY write error: {e}"),
            }
        }
    });

    let (out, code) = drain_pty_until_exit(&mut c, &mut master, Duration::from_secs(15));
    write_thread.join().unwrap();
    assert_eq!(code, 0);
    let txt = String::from_utf8_lossy(&out);
    assert!(
        txt.contains(&format!("RECEIVED={payload_len}")),
        "child did not receive all 512 KiB: {txt:?}"
    );
    let actual = fs::read(&out_file).unwrap();
    assert_eq!(actual.len(), expected.len());
    assert_eq!(actual, expected, "512 KiB paste content corrupted!");
}

#[test]
fn audit_13_stay_kill_escalates_sigkill_to_surviving_pgid_descendants() {
    let rt = TestRuntimeDir::new("13");
    let desc_pid_file = rt.path().join("desc.pid");

    // Leader forks a same-PGID descendant that ignores HUP & TERM; leader itself responds to HUP
    // and exits immediately! `stay kill` MUST NOT exit early while descendant survives, and MUST
    // escalate to SIGKILL after the 4s grace period!
    let script = format!(
        "sh -c \"trap '' HUP TERM; echo \\$\\$ > '{}'; sleep 60\" & exec sleep 60",
        desc_pid_file.display()
    );
    spawn_daemon_direct(rt.path(), "pgid", 80, 24, &["/bin/sh", "-c", &script]);

    let deadline = Instant::now() + Duration::from_secs(3);
    while !desc_pid_file.exists() && Instant::now() < deadline {
        std::thread::sleep(Duration::from_millis(20));
    }
    let desc_pid: i32 = fs::read_to_string(&desc_pid_file)
        .unwrap()
        .trim()
        .parse()
        .unwrap();
    assert_eq!(unsafe { libc::kill(desc_pid, 0) }, 0, "descendant should be alive before kill");

    let out = Command::new(stay_bin())
        .args(["--runtime-dir", rt.as_str(), "kill", "pgid"])
        .output()
        .unwrap();
    assert!(
        out.status.success(),
        "stay kill failed: {}",
        String::from_utf8_lossy(&out.stderr)
    );

    // Wait briefly for kernel reap, then assert descendant is DEAD (ESRCH)!
    let dead_deadline = Instant::now() + Duration::from_secs(2);
    let mut is_dead = false;
    while Instant::now() < dead_deadline {
        if unsafe { libc::kill(desc_pid, 0) } == -1
            && io::Error::last_os_error().raw_os_error() == Some(libc::ESRCH)
        {
            is_dead = true;
            break;
        }
        std::thread::sleep(Duration::from_millis(30));
    }
    assert!(
        is_dead,
        "same-PGID descendant pid {desc_pid} leaked alive after `stay kill`!"
    );
}

#[test]
fn audit_14_sigterm_exits_and_restores_termios_even_when_outer_stdout_is_blocked() {
    let rt = TestRuntimeDir::new("14");

    // Hosted child floods output continuously while outer PTY master STOPS reading completely!
    let script = "yes XXXXXXXXXXXXXXXXXXXXXXXXXXXXXXXXXXXXXXXXXXXXXXXXXXXXXXXXXXXXXXXXXXXXXXXX";
    let (mut client, mut master, outer) = spawn_stay_pty(
        80,
        24,
        &["--runtime-dir", rt.as_str(), "blk", "--", "/bin/sh", "-c", script],
        &[],
    );
    let orig_termios = termios::tcgetattr(&outer.user).unwrap();

    // Read just a small bit to ensure client entered raw mode and output is flowing, then STOP reading!
    read_pty_until(&mut master, b"XXXX", Duration::from_secs(3));
    // Give the kernel outer PTY buffer time to fill completely while we refuse to read `master`.
    std::thread::sleep(Duration::from_millis(250));

    let t0 = Instant::now();
    unsafe {
        libc::kill(client.id() as i32, libc::SIGTERM);
    }
    let exit_status = loop {
        if let Some(st) = client.try_wait().unwrap() {
            break st;
        }
        if t0.elapsed() > Duration::from_secs(2) {
            let _ = client.kill();
            panic!("stay client wedged on blocked outer stdout and ignored SIGTERM!");
        }
        std::thread::sleep(Duration::from_millis(20));
    };

    assert_eq!(exit_status.code(), Some(128 + libc::SIGTERM));
    let restored = termios::tcgetattr(&outer.user).unwrap();
    assert_eq!(
        orig_termios.local_modes, restored.local_modes,
        "outer termios was NOT restored when exiting under blocked stdout!"
    );
}

#[test]
fn audit_25_stay_detach_inside_custom_runtime_dir_session() {
    let rt = TestRuntimeDir::new("25");

    // Start session under custom `--runtime-dir` (with STAY_RUNTIME_DIR unset in outer env).
    // Inside the session, run bare `stay detach` (no flags, no args!) -> must find session via
    // daemon-injected STAY_RUNTIME_DIR + STAY_SESSION and cleanly detach the client!
    let (mut c, mut m, _o) = spawn_stay_pty(
        80,
        24,
        &["--runtime-dir", rt.as_str(), "innerdet", "--", "/bin/sh"],
        &[],
    );
    std::thread::sleep(Duration::from_millis(200));
    m.write_all(format!("'{}' detach\n", stay_bin().display()).as_bytes())
        .unwrap();
    let (_out, code) = drain_pty_until_exit(&mut c, &mut m, Duration::from_secs(5));
    assert_eq!(code, 0, "bare `stay detach` inside custom --runtime-dir session failed");

    // Daemon must still be alive and detached.
    std::thread::sleep(Duration::from_millis(100));
    let st = query_status(rt.path(), "innerdet");
    assert!(!st.attached);
}

#[test]
fn audit_26_active_client_rejects_bad_protocol_version() {
    let rt = TestRuntimeDir::new("26");
    spawn_daemon_direct(rt.path(), "ver", 80, 24, &["/bin/sh", "-c", "sleep 20"]);

    let mut s = daemon::wait_for_daemon_socket(rt.path(), "ver", Duration::from_secs(3)).unwrap();
    s.set_read_timeout(Some(Duration::from_secs(2))).unwrap();
    proto::send_frame_blocking(
        &mut s,
        &Frame::Attach {
            version: PROTOCOL_VERSION,
            cols: 80,
            rows: 24,
            pixel_w: 0,
            pixel_h: 0,
        },
    )
    .unwrap();
    assert!(matches!(
        proto::recv_frame_blocking(&mut s).unwrap(),
        Frame::Snapshot(_)
    ));
    assert!(matches!(
        proto::recv_frame_blocking(&mut s).unwrap(),
        Frame::ModeState(_)
    ));

    // Now send an invalid version on an ALREADY ATTACHED connection!
    proto::send_frame_blocking(&mut s, &Frame::StatusReq { version: 999 }).unwrap();
    match proto::recv_frame_blocking(&mut s).unwrap() {
        Frame::Error(msg) => assert!(msg.contains("unsupported protocol version"), "got: {msg}"),
        other => panic!("expected Error for bad active version, got {other:?}"),
    }
}

#[test]
fn audit_27_rejects_0500_runtime_dir_via_cli() {
    let rt = TestRuntimeDir::new("27");
    let d500 = rt.path().join("r500");
    fs::create_dir(&d500).unwrap();
    fs::set_permissions(&d500, fs::Permissions::from_mode(0o500)).unwrap();

    let out = Command::new(stay_bin())
        .args(["--runtime-dir", d500.to_str().unwrap(), "list"])
        .output()
        .unwrap();
    let _ = fs::set_permissions(&d500, fs::Permissions::from_mode(0o700));
    assert!(!out.status.success(), "0500 runtime dir must be rejected");
    let stderr = String::from_utf8_lossy(&out.stderr);
    assert!(stderr.contains("0700"), "expected strict 0700 error: {stderr}");
}

#[test]
fn audit_28_chunked_snapshot_streams_over_32mib_rich_color_history() {
    let rt = TestRuntimeDir::new("28");
    let done = rt.path().join("rich_done");

    // Generate 9,000 rows of 130 unique TrueColor cells (~33-36 MiB serialized snapshot > 32 MiB!).
    let py_rich = format!(
        r#"
import sys, time
# Build 130 distinct RGB fg+bg cells per row so SGR delta emits on every cell (~35 bytes/cell -> ~4.5 KiB/row)
row_parts = []
for c in range(130):
    r = (c * 7) % 256
    g = (c * 13) % 256
    b = (c * 29) % 256
    row_parts.append(f"\x1b[38;2;{{r}};{{g}};{{b}};48;2;{{b}};{{r}};{{g}}mX")
row_str = "".join(row_parts) + "\x1b[0m\n"
batch = row_str * 100
for _ in range(90):
    sys.stdout.write(batch)
sys.stdout.write("RICH_END_MARKER\n")
sys.stdout.flush()
open({done:?}, "w").write("1")
time.sleep(30)
"#,
        done = done.to_str().unwrap()
    );

    spawn_daemon_direct(
        rt.path(),
        "bigsnap",
        130,
        24,
        &["python3", "-c", &py_rich],
    );

    let deadline = Instant::now() + Duration::from_secs(30);
    while !done.exists() && Instant::now() < deadline {
        std::thread::sleep(Duration::from_millis(50));
    }
    assert!(done.exists(), "rich color producer timed out");

    // Wait until shadow terminal absorbed all 9,000 rows.
    let wait_hist_deadline = Instant::now() + Duration::from_secs(15);
    loop {
        let st = query_status(rt.path(), "bigsnap");
        if st.history_lines >= 8900 {
            break;
        }
        assert!(
            Instant::now() < wait_hist_deadline,
            "daemon shadow did not finish absorbing 9000 rows; history={}",
            st.history_lines
        );
        std::thread::sleep(Duration::from_millis(50));
    }

    // Now attach and receive chunked Snapshot frames until ModeState!
    let mut s = daemon::wait_for_daemon_socket(rt.path(), "bigsnap", Duration::from_secs(3)).unwrap();
    s.set_read_timeout(Some(Duration::from_secs(15))).unwrap();
    proto::send_frame_blocking(
        &mut s,
        &Frame::Attach {
            version: PROTOCOL_VERSION,
            cols: 130,
            rows: 24,
            pixel_w: 0,
            pixel_h: 0,
        },
    )
    .unwrap();

    let mut total_snapshot_bytes = 0usize;
    let mut chunk_count = 0usize;
    let mut saw_end_marker = false;

    let saw_mode_state = loop {
        match proto::recv_frame_blocking(&mut s).unwrap() {
            Frame::Snapshot(chunk) => {
                assert!(
                    chunk.len() <= SNAPSHOT_CHUNK_BYTES,
                    "snapshot chunk {} exceeded SNAPSHOT_CHUNK_BYTES ({})",
                    chunk.len(),
                    SNAPSHOT_CHUNK_BYTES
                );
                total_snapshot_bytes += chunk.len();
                chunk_count += 1;
                if chunk.windows(b"RICH_END_MARKER".len()).any(|w| w == b"RICH_END_MARKER") {
                    saw_end_marker = true;
                }
            }
            Frame::ModeState(_) => break true,
            other => panic!("unexpected frame during chunked snapshot: {other:?}"),
        }
    };

    assert!(saw_mode_state);
    assert!(saw_end_marker, "snapshot missing RICH_END_MARKER");
    assert!(
        total_snapshot_bytes > 32 * 1024 * 1024,
        "expected >32 MiB total snapshot to prove #28 chunked streaming, got {} bytes",
        total_snapshot_bytes
    );
    assert!(chunk_count > 128, "expected many <=256KiB chunks, got {chunk_count}");
}

#[test]
fn audit_29_short_lived_command_preserves_output_and_exit_code_reliably() {
    let rt = TestRuntimeDir::new("29");

    // Repeat 5 times back-to-back: must succeed 5/5 with output "FAST" and exit code 37!
    for i in 0..5 {
        let name = format!("fast{i}");
        let (mut c, mut m, _o) = spawn_stay_pty(
            80,
            24,
            &[
                "--runtime-dir",
                rt.as_str(),
                &name,
                "--",
                "/bin/sh",
                "-c",
                "echo FAST; exit 37",
            ],
            &[],
        );
        let (out, code) = drain_pty_until_exit(&mut c, &mut m, Duration::from_secs(5));
        assert_eq!(code, 37, "iteration {i}: expected exit code 37, got {code}");
        let txt = String::from_utf8_lossy(&out);
        assert!(
            txt.contains("FAST"),
            "iteration {i}: missing FAST output: {txt:?}"
        );
    }
}

#[test]
fn audit_31_stay_list_does_not_hang_on_sigstop_frozen_daemon_with_full_backlog() {
    let rt = TestRuntimeDir::new("31");

    let st_frozen = spawn_daemon_direct(rt.path(), "frozen", 80, 24, &["/bin/sh", "-c", "sleep 30"]);
    let _st_good = spawn_daemon_direct(rt.path(), "healthy", 80, 24, &["/bin/sh", "-c", "sleep 30"]);

    // Freeze `frozen` daemon with SIGSTOP and saturate its AF_UNIX accept backlog!
    unsafe {
        libc::kill(st_frozen.daemon_pid as i32, libc::SIGSTOP);
    }
    let frozen_sock = runtime::session_paths(rt.path(), "frozen").unwrap().0;
    let mut backlog_fillers = Vec::new();
    for _ in 0..256 {
        match runtime::connect_unix_with_timeout(&frozen_sock, Duration::from_millis(20)) {
            Ok(s) => backlog_fillers.push(s),
            Err(_) => break,
        }
    }

    let t0 = Instant::now();
    let out = Command::new(stay_bin())
        .args(["--runtime-dir", rt.as_str(), "list"])
        .output()
        .unwrap();
    let elapsed = t0.elapsed();

    // Resume frozen daemon before asserting so Drop cleans it up cleanly.
    unsafe {
        libc::kill(st_frozen.daemon_pid as i32, libc::SIGCONT);
    }
    drop(backlog_fillers);

    assert!(out.status.success());
    let stdout = String::from_utf8_lossy(&out.stdout);
    assert!(stdout.contains("healthy"), "healthy session missing: {stdout}");
    assert!(stdout.contains("frozen"), "frozen session row missing: {stdout}");
    assert!(
        elapsed < Duration::from_secs(2),
        "stay list hung on SIGSTOP frozen daemon with full backlog: took {elapsed:?}"
    );
}

#[test]
fn audit_32_status_req_spam_bounded_by_client_queue_cap() {
    let rt = TestRuntimeDir::new("32");
    spawn_daemon_direct(rt.path(), "spam", 80, 24, &["/bin/sh", "-c", "sleep 30"]);

    let mut s = daemon::wait_for_daemon_socket(rt.path(), "spam", Duration::from_secs(3)).unwrap();
    proto::send_frame_blocking(
        &mut s,
        &Frame::Attach {
            version: PROTOCOL_VERSION,
            cols: 80,
            rows: 24,
            pixel_w: 0,
            pixel_h: 0,
        },
    )
    .unwrap();

    // Spam StatusReq without reading responses -> daemon MUST drop client once 4 MiB cap trips!
    let wire = Frame::StatusReq {
        version: PROTOCOL_VERSION,
    }
    .encode()
    .unwrap();
    let batch: Vec<u8> = wire.repeat(200);
    let _ = s.set_write_timeout(Some(Duration::from_millis(500)));

    let mut disconnected = false;
    for _ in 0..500 {
        if s.write_all(&batch).is_err() {
            disconnected = true;
            break;
        }
        let st = query_status(rt.path(), "spam");
        if !st.attached {
            disconnected = true;
            break;
        }
    }
    if !disconnected {
        let deadline = Instant::now() + Duration::from_secs(3);
        while Instant::now() < deadline {
            if !query_status(rt.path(), "spam").attached {
                disconnected = true;
                break;
            }
            std::thread::sleep(Duration::from_millis(30));
        }
    }
    assert!(
        disconnected,
        "daemon must disconnect active client spamming StatusReq past 4 MiB cap"
    );
}

#[test]
fn audit_33_stay_list_sanitizes_control_chars_in_command_column() {
    let rt = TestRuntimeDir::new("33");
    spawn_daemon_direct(
        rt.path(),
        "ctrl",
        80,
        24,
        &["/bin/sh", "-c", "sleep 20 # line1\nline2\r\x1b[31mRED"],
    );

    let out = Command::new(stay_bin())
        .args(["--runtime-dir", rt.as_str(), "list"])
        .output()
        .unwrap();
    assert!(out.status.success());
    let stdout = String::from_utf8_lossy(&out.stdout);
    // Table must have exactly 2 lines (header + 1 session row), and zero raw ESC bytes!
    let lines: Vec<&str> = stdout.lines().collect();
    assert_eq!(lines.len(), 2, "newlines in command broke stay list table:\n{stdout}");
    assert!(!stdout.contains('\x1b'), "raw ESC leaked into stay list output");
    assert!(stdout.contains("\\n"), "escaped newline missing: {stdout}");
    assert!(stdout.contains("\\x1b"), "escaped ESC missing: {stdout}");
}

#[test]
fn audit_35_oversized_dimensions_rejected_preserving_existing_session() {
    let rt = TestRuntimeDir::new("35");
    spawn_daemon_direct(rt.path(), "cap", 80, 24, &["/bin/sh", "-c", "sleep 20"]);

    // 1. Valid client attaches at 80x24
    let mut good = daemon::wait_for_daemon_socket(rt.path(), "cap", Duration::from_secs(3)).unwrap();
    good.set_read_timeout(Some(Duration::from_secs(2))).unwrap();
    proto::send_frame_blocking(
        &mut good,
        &Frame::Attach {
            version: PROTOCOL_VERSION,
            cols: 80,
            rows: 24,
            pixel_w: 0,
            pixel_h: 0,
        },
    )
    .unwrap();
    assert!(matches!(
        proto::recv_frame_blocking(&mut good).unwrap(),
        Frame::Snapshot(_)
    ));
    assert!(matches!(
        proto::recv_frame_blocking(&mut good).unwrap(),
        Frame::ModeState(_)
    ));

    // 2. Hostile new client attempts Attach at 65535x65535 -> rejected with Error WITHOUT
    //    taking over `good` or changing dimensions!
    let mut bad = daemon::wait_for_daemon_socket(rt.path(), "cap", Duration::from_secs(3)).unwrap();
    bad.set_read_timeout(Some(Duration::from_secs(2))).unwrap();
    proto::send_frame_blocking(
        &mut bad,
        &Frame::Attach {
            version: PROTOCOL_VERSION,
            cols: 65535,
            rows: 65535,
            pixel_w: 0,
            pixel_h: 0,
        },
    )
    .unwrap();
    match proto::recv_frame_blocking(&mut bad).unwrap() {
        Frame::Error(msg) => assert!(msg.contains("exceed maximum"), "got: {msg}"),
        other => panic!("expected Error for 65535x65535 Attach, got {other:?}"),
    }

    // 3. Active client sends over-cap Resize (1000x500 = 500,000 cells > 262,144) -> Error, keeps 80x24!
    proto::send_frame_blocking(
        &mut good,
        &Frame::Resize {
            cols: 1000,
            rows: 500,
            pixel_w: 0,
            pixel_h: 0,
        },
    )
    .unwrap();
    match proto::recv_frame_blocking(&mut good).unwrap() {
        Frame::Error(msg) => assert!(msg.contains("exceed maximum"), "got: {msg}"),
        other => panic!("expected Error for over-cap Resize, got {other:?}"),
    }
    let st = query_status(rt.path(), "cap");
    assert!(st.attached, "valid client should still be attached");
    assert_eq!((st.cols, st.rows), (80, 24));
}

#[test]
fn audit_70_and_92_empty_lock_and_foreign_socket_never_deleted_or_adopted() {
    let rt = TestRuntimeDir::new("7092");

    // #70: Empty 0-byte `sample.lock` + closed 0600 non-stay `sample.sock` -> `stay list` MUST keep BOTH!
    let sample_lock = rt.path().join("sample.lock");
    let sample_sock = rt.path().join("sample.sock");
    fs::write(&sample_lock, b"").unwrap();
    {
        let l = std::os::unix::net::UnixListener::bind(&sample_sock).unwrap();
        fs::set_permissions(&sample_sock, fs::Permissions::from_mode(0o600)).unwrap();
        drop(l);
    }

    let list_out = Command::new(stay_bin())
        .args(["--runtime-dir", rt.as_str(), "list"])
        .output()
        .unwrap();
    assert!(list_out.status.success());
    assert!(
        sample_lock.exists(),
        "#70: empty sample.lock must NOT be deleted by stay list"
    );
    assert!(
        sample_sock.exists(),
        "#70: foreign sample.sock must NOT be deleted by stay list"
    );

    // #92: Pre-existing empty 0-byte `pre.lock` -> `stay new pre -- /bin/true` MUST refuse and preserve it!
    let pre_lock = rt.path().join("pre.lock");
    fs::write(&pre_lock, b"").unwrap();

    let new_out = Command::new(stay_bin())
        .args(["--runtime-dir", rt.as_str(), "new", "pre", "--", "/bin/true"])
        .output()
        .unwrap();
    assert!(
        !new_out.status.success(),
        "#92: stay new must fail when pre-existing empty .lock exists"
    );
    assert!(
        pre_lock.exists(),
        "#92: pre-existing empty pre.lock must NOT be deleted!"
    );
    assert!(
        fs::read(&pre_lock).unwrap().is_empty(),
        "#92: pre-existing empty pre.lock must NOT be overwritten!"
    );
}

#[test]
fn audit_71_cleanup_files_never_deletes_replaced_regular_file_at_sock_path() {
    let rt = TestRuntimeDir::new("71");
    let st = spawn_daemon_direct(rt.path(), "repl", 80, 24, &["/bin/cat"]);

    let sock_path = runtime::session_paths(rt.path(), "repl").unwrap().0;
    let moved_sock = rt.path().join("repl.moved.sock");
    fs::rename(&sock_path, &moved_sock).unwrap();
    fs::write(&sock_path, b"KEEP").unwrap();

    // Connect to the daemon via the moved socket path and kill it cleanly so daemon runs cleanup_files().
    let mut s = runtime::connect_unix_with_timeout(&moved_sock, Duration::from_secs(2)).unwrap();
    s.set_read_timeout(Some(Duration::from_secs(5))).unwrap();
    proto::send_frame_blocking(
        &mut s,
        &Frame::KillReq {
            version: PROTOCOL_VERSION,
            force: true,
        },
    )
    .unwrap();
    let _ = proto::recv_frame_blocking(&mut s);

    // Wait for daemon process to exit completely.
    let deadline = Instant::now() + Duration::from_secs(3);
    while Instant::now() < deadline {
        if unsafe { libc::kill(st.daemon_pid as i32, 0) } == -1 {
            break;
        }
        std::thread::sleep(Duration::from_millis(20));
    }

    assert!(
        sock_path.exists(),
        "#71: daemon cleanup_files deleted replaced regular file at repl.sock!"
    );
    assert_eq!(fs::read(&sock_path).unwrap(), b"KEEP");
    let _ = fs::remove_file(&moved_sock);
}

#[test]
fn audit_72_safe_validate_readiness_pipe_accepts_owned_fd_only() {
    let rt = TestRuntimeDir::new("72");

    // Valid writable pipe OwnedFd succeeds and arms FD_CLOEXEC.
    let (r_fd, w_fd) = rustix::pipe::pipe().unwrap();
    let validated = daemon::validate_readiness_pipe(w_fd).unwrap();
    let flags = unsafe { libc::fcntl(validated.as_raw_fd(), libc::F_GETFD) };
    assert_ne!(flags & libc::FD_CLOEXEC, 0);

    // Read-only pipe end fails validation.
    assert!(matches!(
        daemon::validate_readiness_pipe(r_fd),
        Err(daemon::DaemonError::InvalidReadinessFd { .. })
    ));

    // Regular file OwnedFd fails validation.
    let reg = fs::File::create(rt.path().join("regfile")).unwrap();
    let reg_owned: std::os::fd::OwnedFd = reg.into();
    assert!(matches!(
        daemon::validate_readiness_pipe(reg_owned),
        Err(daemon::DaemonError::InvalidReadinessFd { .. })
    ));
}

#[test]
fn audit_74_stay_list_enforces_strict_500ms_deadline_against_trickle_peer() {
    let rt = TestRuntimeDir::new("74");
    spawn_daemon_direct(rt.path(), "ok_sess", 80, 24, &["/bin/sh", "-c", "sleep 20"]);

    // Malicious 0600 listener trickling 1 byte of Frame::Error("abc") every 180ms (~1.4s total!).
    let trickle_sock = rt.path().join("aa_trickle.sock");
    let listener = std::os::unix::net::UnixListener::bind(&trickle_sock).unwrap();
    fs::set_permissions(&trickle_sock, fs::Permissions::from_mode(0o600)).unwrap();

    let server_thread = std::thread::spawn(move || {
        if let Ok((mut stream, _)) = listener.accept() {
            let mut req_buf = [0u8; 64];
            let _ = stream.read(&mut req_buf);
            let wire = Frame::Error("abc".to_string()).encode().unwrap();
            for &b in &wire {
                std::thread::sleep(Duration::from_millis(180));
                if stream.write_all(&[b]).is_err() {
                    break;
                }
            }
        }
    });

    let t0 = Instant::now();
    let out = Command::new(stay_bin())
        .args(["--runtime-dir", rt.as_str(), "list"])
        .output()
        .unwrap();
    let elapsed = t0.elapsed();

    assert!(out.status.success());
    let stdout = String::from_utf8_lossy(&out.stdout);
    assert!(stdout.contains("ok_sess"), "healthy session missing: {stdout}");
    assert!(stdout.contains("aa_trickle"), "trickle row missing: {stdout}");
    assert!(
        elapsed < Duration::from_millis(900),
        "#74: stay list exceeded 500ms per-session total deadline against 180ms trickle peer: {elapsed:?}"
    );

    let _ = server_thread.join();
}

fn read_proc_cpu_ticks(pid: u32) -> u64 {
    let stat = fs::read_to_string(format!("/proc/{pid}/stat")).unwrap();
    let after_comm = stat.rsplit_once(')').unwrap().1;
    let fields: Vec<&str> = after_comm.split_whitespace().collect();
    // fields[11] = utime, fields[12] = stime (0-indexed after ')')
    let utime: u64 = fields[11].parse().unwrap();
    let stime: u64 = fields[12].parse().unwrap();
    utime + stime
}

#[test]
fn audit_75_sigwinch_while_stdout_blocked_does_not_busy_spin_cpu() {
    let rt = TestRuntimeDir::new("75");

    let script = "yes XXXXXXXXXXXXXXXXXXXXXXXXXXXXXXXXXXXXXXXXXXXXXXXXXXXXXXXXXXXXXXXXXXXXXXXX";
    let (mut client, mut master, _outer) = spawn_stay_pty(
        80,
        24,
        &["--runtime-dir", rt.as_str(), "spin", "--", "/bin/sh", "-c", script],
        &[],
    );
    let client_pid = client.id();

    read_pty_until(&mut master, b"XXXX", Duration::from_secs(3));
    // Stop reading outer PTY so outer stdout blocks completely.
    std::thread::sleep(Duration::from_millis(200));

    // Send SIGWINCH while stdout is blocked -> MUST NOT trigger busy-spin!
    unsafe {
        libc::kill(client_pid as i32, libc::SIGWINCH);
    }
    std::thread::sleep(Duration::from_millis(50));
    let ticks_before = read_proc_cpu_ticks(client_pid);
    std::thread::sleep(Duration::from_millis(450));
    let ticks_after = read_proc_cpu_ticks(client_pid);
    let delta_ticks = ticks_after.saturating_sub(ticks_before);

    // Cleanly terminate client with SIGTERM.
    unsafe {
        libc::kill(client_pid as i32, libc::SIGTERM);
    }
    let st = client.wait().unwrap();
    assert_eq!(st.code(), Some(128 + libc::SIGTERM));

    // At 100 Hz (USER_HZ), 450ms of 100% spin would be ~45 ticks; idle poll is 0-3 ticks.
    assert!(
        delta_ticks < 15,
        "#75: SIGWINCH while stdout blocked caused CPU busy-spin ({delta_ticks} ticks in 450ms)"
    );
}

#[test]
fn audit_76_outer_stdout_hard_error_enospc_reports_error_and_nonzero_exit() {
    if !Path::new("/dev/full").exists() {
        return;
    }
    let rt = TestRuntimeDir::new("76");
    let dev_full = fs::OpenOptions::new().write(true).open("/dev/full").unwrap();

    let out = Command::new(stay_bin())
        .args([
            "--runtime-dir",
            rt.as_str(),
            "wfull",
            "--",
            "/bin/sh",
            "-c",
            "echo KEEP_OUTPUT; sleep 0.1",
        ])
        .stdin(Stdio::null())
        .stdout(Stdio::from(dev_full))
        .stderr(Stdio::piped())
        .output()
        .unwrap();

    assert!(
        !out.status.success(),
        "#76: stay must exit non-zero on /dev/full ENOSPC stdout write error"
    );
    let stderr = String::from_utf8_lossy(&out.stderr);
    assert!(
        stderr.contains("outer stdout write failed") || stderr.contains("No space left"),
        "#76: expected explicit stdout write error on stderr, got: {stderr:?}"
    );
}

/// Helper: create a raw `AF_UNIX` `SOCK_STREAM` socket bound at `path` with mode `0600`
/// WITHOUT calling `listen()` (exact reproducer of Codex `#111` `repro3/files.py foreign_socket`).
fn bind_nonlistening_unix_socket(path: &Path) -> std::os::fd::OwnedFd {
    use std::os::fd::FromRawFd;
    use std::os::unix::ffi::OsStrExt;

    let raw_fd = unsafe { libc::socket(libc::AF_UNIX, libc::SOCK_STREAM | libc::SOCK_CLOEXEC, 0) };
    assert!(raw_fd >= 0, "socket() failed: {}", io::Error::last_os_error());
    let fd = unsafe { std::os::fd::OwnedFd::from_raw_fd(raw_fd) };

    let mut addr: libc::sockaddr_un = unsafe { std::mem::zeroed() };
    addr.sun_family = libc::AF_UNIX as libc::sa_family_t;
    let bytes = path.as_os_str().as_bytes();
    assert!(bytes.len() < addr.sun_path.len());
    for (dst, &b) in addr.sun_path.iter_mut().zip(bytes.iter()) {
        *dst = b as libc::c_char;
    }
    let addr_len = (std::mem::offset_of!(libc::sockaddr_un, sun_path) + bytes.len() + 1)
        as libc::socklen_t;
    let rc = unsafe {
        libc::bind(
            fd.as_raw_fd(),
            (&addr as *const libc::sockaddr_un).cast::<libc::sockaddr>(),
            addr_len,
        )
    };
    assert_eq!(rc, 0, "bind() failed: {}", io::Error::last_os_error());
    fs::set_permissions(path, fs::Permissions::from_mode(0o600)).unwrap();
    fd
}

#[test]
fn audit_111_foreign_bound_nonlistening_socket_never_deleted_by_list_or_new() {
    use std::os::unix::fs::MetadataExt;

    let rt = TestRuntimeDir::new("111f");
    let own_sock = rt.path().join("own.sock");
    let own_lock = rt.path().join("own.lock");

    // External process binds 0600 AF_UNIX socket without listen() and without any .lock file.
    let foreign_fd = bind_nonlistening_unix_socket(&own_sock);
    let orig_meta = fs::symlink_metadata(&own_sock).unwrap();

    // 1. `stay list` must preserve own.sock untouched.
    let list_out = Command::new(stay_bin())
        .args(["--runtime-dir", rt.as_str(), "list"])
        .output()
        .unwrap();
    assert!(list_out.status.success());
    let after_list = fs::symlink_metadata(&own_sock).unwrap();
    assert_eq!(
        (after_list.dev(), after_list.ino()),
        (orig_meta.dev(), orig_meta.ino()),
        "#111: stay list altered or removed foreign own.sock"
    );

    // 2. `stay new own -- /bin/true` must fail non-zero, preserve own.sock with identical inode,
    //    and roll back own.lock cleanly.
    let new_out = Command::new(stay_bin())
        .args(["--runtime-dir", rt.as_str(), "new", "own", "--", "/bin/true"])
        .output()
        .unwrap();
    assert!(
        !new_out.status.success(),
        "#111: stay new must fail when foreign own.sock exists without stay lock provenance"
    );
    let after_new = fs::symlink_metadata(&own_sock).unwrap();
    assert_eq!(
        (after_new.dev(), after_new.ino()),
        (orig_meta.dev(), orig_meta.ino()),
        "#111: stay new deleted or replaced foreign own.sock!"
    );
    assert!(
        !own_lock.exists(),
        "#111: failed stay new must roll back newly created own.lock"
    );

    // 3. Original external socket FD must still be able to listen() normally.
    let listen_rc = unsafe { libc::listen(foreign_fd.as_raw_fd(), 4) };
    assert_eq!(
        listen_rc,
        0,
        "#111: external socket FD could no longer listen(): {}",
        io::Error::last_os_error()
    );
}

#[test]
fn audit_111_sigkilled_stay_replaced_socket_preserved_and_own_stale_recovered() {
    use std::os::unix::fs::MetadataExt;

    let rt = TestRuntimeDir::new("111r");

    // Part A: Real stay session SIGKILLed, then its .sock is replaced with a foreign 0600 socket.
    // Neither `stay new` (with stale .lock present) nor `stay list` may delete the foreign socket!
    for (name, use_list_first) in [("rep_new", false), ("rep_lst", true)] {
        let st = spawn_daemon_direct(rt.path(), name, 80, 24, &["/bin/sh", "-c", "sleep 15"]);
        let (sock_path, lock_path) = runtime::session_paths(rt.path(), name).unwrap();

        // Confirm lock metadata persists the bound socket inode.
        let lock_meta = runtime::read_lock_metadata(rt.path(), name).unwrap().unwrap();
        let stay_sock_meta = fs::symlink_metadata(&sock_path).unwrap();
        assert_eq!(lock_meta.sock_dev, Some(stay_sock_meta.dev()));
        assert_eq!(lock_meta.sock_ino, Some(stay_sock_meta.ino()));

        // SIGKILL the daemon and its child process group (leaving stale stay .lock + .sock).
        unsafe {
            libc::kill(-(lock_meta.child_pgid as i32), libc::SIGKILL);
            libc::kill(st.daemon_pid as i32, libc::SIGKILL);
        }
        let deadline = Instant::now() + Duration::from_secs(3);
        while Instant::now() < deadline {
            if unsafe { libc::kill(st.daemon_pid as i32, 0) } == -1 {
                break;
            }
            std::thread::sleep(Duration::from_millis(15));
        }

        // Move away stay's stale socket and place a foreign 0600 non-listening socket at sock_path.
        let moved = rt.path().join(format!("{name}.moved.sock"));
        fs::rename(&sock_path, &moved).unwrap();
        let _foreign_fd = bind_nonlistening_unix_socket(&sock_path);
        let foreign_meta = fs::symlink_metadata(&sock_path).unwrap();

        if use_list_first {
            let list_out = Command::new(stay_bin())
                .args(["--runtime-dir", rt.as_str(), "list"])
                .output()
                .unwrap();
            assert!(list_out.status.success());
            assert!(
                !lock_path.exists(),
                "stale stay .lock should be cleaned by stay list"
            );
            let after = fs::symlink_metadata(&sock_path).unwrap();
            assert_eq!(
                (after.dev(), after.ino()),
                (foreign_meta.dev(), foreign_meta.ino()),
                "#111: stay list deleted replaced foreign socket!"
            );
        } else {
            let new_out = Command::new(stay_bin())
                .args(["--runtime-dir", rt.as_str(), "new", name, "--", "/bin/true"])
                .output()
                .unwrap();
            assert!(
                !new_out.status.success(),
                "#111: stay new must reject replaced foreign socket!"
            );
            assert!(
                !lock_path.exists(),
                "stale stay .lock should be cleaned on failure"
            );
            let after = fs::symlink_metadata(&sock_path).unwrap();
            assert_eq!(
                (after.dev(), after.ino()),
                (foreign_meta.dev(), foreign_meta.ino()),
                "#111: stay new deleted replaced foreign socket!"
            );
        }
        let _ = fs::remove_file(&moved);
    }

    // Part B: Normal stale stay session (SIGKILLed, unreplaced) MUST still recover seamlessly
    // via both `stay list` and `stay new <same-name>`!
    let st1 = spawn_daemon_direct(rt.path(), "ok_list", 80, 24, &["/bin/sh", "-c", "sleep 15"]);
    let (sock1, lock1) = runtime::session_paths(rt.path(), "ok_list").unwrap();
    let lm1 = runtime::read_lock_metadata(rt.path(), "ok_list").unwrap().unwrap();
    unsafe {
        libc::kill(-(lm1.child_pgid as i32), libc::SIGKILL);
        libc::kill(st1.daemon_pid as i32, libc::SIGKILL);
    }
    let deadline = Instant::now() + Duration::from_secs(3);
    while Instant::now() < deadline {
        if unsafe { libc::kill(st1.daemon_pid as i32, 0) } == -1 {
            break;
        }
        std::thread::sleep(Duration::from_millis(15));
    }
    assert!(sock1.exists() && lock1.exists());
    let list_out = Command::new(stay_bin())
        .args(["--runtime-dir", rt.as_str(), "list"])
        .output()
        .unwrap();
    assert!(list_out.status.success());
    assert!(!sock1.exists(), "stay's own stale socket must be cleaned by stay list");
    assert!(!lock1.exists(), "stay's own stale lock must be cleaned by stay list");

    let st2 = spawn_daemon_direct(rt.path(), "ok_new", 80, 24, &["/bin/sh", "-c", "sleep 15"]);
    let lm2 = runtime::read_lock_metadata(rt.path(), "ok_new").unwrap().unwrap();
    unsafe {
        libc::kill(-(lm2.child_pgid as i32), libc::SIGKILL);
        libc::kill(st2.daemon_pid as i32, libc::SIGKILL);
    }
    let deadline = Instant::now() + Duration::from_secs(3);
    while Instant::now() < deadline {
        if unsafe { libc::kill(st2.daemon_pid as i32, 0) } == -1 {
            break;
        }
        std::thread::sleep(Duration::from_millis(15));
    }
    let new_out = Command::new(stay_bin())
        .args([
            "--runtime-dir",
            rt.as_str(),
            "new",
            "ok_new",
            "--",
            "/bin/sh",
            "-c",
            "echo RECOVERED_111",
        ])
        .stdin(Stdio::null())
        .output()
        .unwrap();
    assert!(
        new_out.status.success(),
        "stay new must recover own stale session; stderr={}",
        String::from_utf8_lossy(&new_out.stderr)
    );
    assert!(
        String::from_utf8_lossy(&new_out.stdout).contains("RECOVERED_111"),
        "stdout={:?}",
        String::from_utf8_lossy(&new_out.stdout)
    );
}

fn count_stay_ref_files(dir: &Path) -> usize {
    fs::read_dir(dir)
        .unwrap()
        .filter_map(|e| e.ok())
        .filter(|e| {
            e.file_name()
                .to_string_lossy()
                .starts_with(runtime::SOCK_REF_PREFIX)
        })
        .count()
}

fn verify_external_socket_accepts_roundtrip(
    sock_path: &Path,
    foreign_fd: std::os::fd::OwnedFd,
    payload: &[u8],
) {
    let listen_rc = unsafe { libc::listen(foreign_fd.as_raw_fd(), 4) };
    assert_eq!(
        listen_rc,
        0,
        "preserved external socket listen() failed: {}",
        io::Error::last_os_error()
    );
    let listener = std::os::unix::net::UnixListener::from(foreign_fd);
    let mut client = std::os::unix::net::UnixStream::connect(sock_path).unwrap();
    let (mut server, _) = listener.accept().unwrap();
    client.write_all(payload).unwrap();
    let mut got = vec![0u8; payload.len()];
    server.read_exact(&mut got).unwrap();
    assert_eq!(got, payload);
}

#[test]
fn audit_136_unlink_and_immediate_rebind_foreign_socket_never_deleted() {
    use std::os::unix::fs::MetadataExt;

    let rt = TestRuntimeDir::new("136u");

    // Exact reproduction of Codex `repro4/files.py foreign`:
    // Start real stay daemon -> SIGKILL -> unlink("<name>.sock") (NO rename!) -> immediately bind
    // foreign 0600 non-listening socket at "<name>.sock".
    for (name, use_list) in [("own_list", true), ("own_new", false)] {
        let st = spawn_daemon_direct(rt.path(), name, 80, 24, &["/bin/cat"]);
        let (sock_path, lock_path) = runtime::session_paths(rt.path(), name).unwrap();
        let lm = runtime::read_lock_metadata(rt.path(), name).unwrap().unwrap();
        let ref_name = lm
            .sock_ref
            .clone()
            .expect("#136: lock metadata must persist sock_ref hardlink anchor");
        let ref_path = rt.path().join(&ref_name);
        assert!(ref_path.exists());
        assert_eq!(fs::symlink_metadata(&sock_path).unwrap().nlink(), 2);

        // SIGKILL daemon and its child PGID.
        unsafe {
            libc::kill(-(lm.child_pgid as i32), libc::SIGKILL);
            libc::kill(st.daemon_pid as i32, libc::SIGKILL);
        }
        let deadline = Instant::now() + Duration::from_secs(3);
        while Instant::now() < deadline {
            if unsafe { libc::kill(st.daemon_pid as i32, 0) } == -1 {
                break;
            }
            std::thread::sleep(Duration::from_millis(15));
        }

        // Unlink (NOT rename!) and immediately bind a foreign 0600 non-listening socket!
        let old_ino = fs::symlink_metadata(&sock_path).unwrap().ino();
        fs::remove_file(&sock_path).unwrap();
        let foreign_fd = bind_nonlistening_unix_socket(&sock_path);
        let foreign_meta = fs::symlink_metadata(&sock_path).unwrap();
        assert_ne!(
            foreign_meta.ino(),
            old_ino,
            "#136: hardlink anchor must prevent kernel inode reuse on unlink+bind"
        );

        if use_list {
            let list_out = Command::new(stay_bin())
                .args(["--runtime-dir", rt.as_str(), "list"])
                .output()
                .unwrap();
            assert!(list_out.status.success());
        } else {
            let new_out = Command::new(stay_bin())
                .args(["--runtime-dir", rt.as_str(), "new", name, "--", "/bin/true"])
                .output()
                .unwrap();
            assert!(
                !new_out.status.success(),
                "#136: stay new must fail when foreign socket replaced unlinked stay socket"
            );
        }

        let after = fs::symlink_metadata(&sock_path).unwrap();
        assert_eq!(
            (after.dev(), after.ino()),
            (foreign_meta.dev(), foreign_meta.ino()),
            "#136: foreign socket was deleted or altered!"
        );
        assert!(!lock_path.exists(), "stale/failed lock must be cleaned");
        assert!(!ref_path.exists(), "stale hardlink anchor must be cleaned");
        assert_eq!(
            count_stay_ref_files(rt.path()),
            0,
            "zero .stay-ref-* anchors should remain"
        );

        // Verify the external socket FD is still 100% functional end-to-end.
        verify_external_socket_accepts_roundtrip(&sock_path, foreign_fd, b"PING_136");
        let _ = fs::remove_file(&sock_path);
    }
}

#[test]
fn audit_136_missing_anchor_even_with_reused_inode_never_deletes_foreign_socket() {
    use std::os::unix::fs::MetadataExt;

    let rt = TestRuntimeDir::new("136m");

    for (name, use_list) in [("ma_list", true), ("ma_new", false)] {
        let st = spawn_daemon_direct(rt.path(), name, 80, 24, &["/bin/cat"]);
        let (sock_path, lock_path) = runtime::session_paths(rt.path(), name).unwrap();
        let lm = runtime::read_lock_metadata(rt.path(), name).unwrap().unwrap();
        let ref_path = rt.path().join(lm.sock_ref.clone().unwrap());

        unsafe {
            libc::kill(-(lm.child_pgid as i32), libc::SIGKILL);
            libc::kill(st.daemon_pid as i32, libc::SIGKILL);
        }
        let deadline = Instant::now() + Duration::from_secs(3);
        while Instant::now() < deadline {
            if unsafe { libc::kill(st.daemon_pid as i32, 0) } == -1 {
                break;
            }
            std::thread::sleep(Duration::from_millis(15));
        }

        // Remove anchor first, then unlink + immediate bind (forcing inode reuse on ext4!).
        fs::remove_file(&ref_path).unwrap();
        fs::remove_file(&sock_path).unwrap();
        let foreign_fd = bind_nonlistening_unix_socket(&sock_path);
        let foreign_meta = fs::symlink_metadata(&sock_path).unwrap();

        if use_list {
            let list_out = Command::new(stay_bin())
                .args(["--runtime-dir", rt.as_str(), "list"])
                .output()
                .unwrap();
            assert!(list_out.status.success());
        } else {
            let new_out = Command::new(stay_bin())
                .args(["--runtime-dir", rt.as_str(), "new", name, "--", "/bin/true"])
                .output()
                .unwrap();
            assert!(
                !new_out.status.success(),
                "#136: stay new must fail-closed when hardlink anchor is missing"
            );
        }

        let after = fs::symlink_metadata(&sock_path).unwrap();
        assert_eq!(
            (after.dev(), after.ino()),
            (foreign_meta.dev(), foreign_meta.ino()),
            "#136: missing anchor must fail-closed and never delete foreign socket even on inode reuse!"
        );
        assert!(!lock_path.exists());
        assert_eq!(count_stay_ref_files(rt.path()), 0);
        verify_external_socket_accepts_roundtrip(&sock_path, foreign_fd, b"PING_ANCH");
        let _ = fs::remove_file(&sock_path);
    }
}

#[test]
fn audit_136_normal_exit_and_sigkill_recovery_leave_zero_stay_ref_files() {
    let rt = TestRuntimeDir::new("136c");

    // 1. Normal short-lived session exit leaves zero files (including zero .stay-ref-*).
    let out = Command::new(stay_bin())
        .args(["--runtime-dir", rt.as_str(), "new", "clean_exit", "--", "/bin/true"])
        .stdin(Stdio::null())
        .output()
        .unwrap();
    assert!(out.status.success());
    assert_eq!(fs::read_dir(rt.path()).unwrap().count(), 0);

    // 2. Real SIGKILL stale session recovered via `stay list` -> zero leftovers, then `stay new` works.
    let st1 = spawn_daemon_direct(rt.path(), "rec_l", 80, 24, &["/bin/cat"]);
    let lm1 = runtime::read_lock_metadata(rt.path(), "rec_l").unwrap().unwrap();
    assert_eq!(count_stay_ref_files(rt.path()), 1);
    unsafe {
        libc::kill(-(lm1.child_pgid as i32), libc::SIGKILL);
        libc::kill(st1.daemon_pid as i32, libc::SIGKILL);
    }
    let deadline = Instant::now() + Duration::from_secs(3);
    while Instant::now() < deadline {
        if unsafe { libc::kill(st1.daemon_pid as i32, 0) } == -1 {
            break;
        }
        std::thread::sleep(Duration::from_millis(15));
    }
    let list_out = Command::new(stay_bin())
        .args(["--runtime-dir", rt.as_str(), "list"])
        .output()
        .unwrap();
    assert!(list_out.status.success());
    assert_eq!(
        fs::read_dir(rt.path()).unwrap().count(),
        0,
        "stay list stale cleanup must leave zero files (.sock/.lock/.stay-ref-*)"
    );

    // 3. Real SIGKILL stale session recovered directly by `stay new` -> succeeds & leaves zero files.
    let st2 = spawn_daemon_direct(rt.path(), "rec_n", 80, 24, &["/bin/cat"]);
    let lm2 = runtime::read_lock_metadata(rt.path(), "rec_n").unwrap().unwrap();
    assert_eq!(count_stay_ref_files(rt.path()), 1);
    unsafe {
        libc::kill(-(lm2.child_pgid as i32), libc::SIGKILL);
        libc::kill(st2.daemon_pid as i32, libc::SIGKILL);
    }
    let deadline = Instant::now() + Duration::from_secs(3);
    while Instant::now() < deadline {
        if unsafe { libc::kill(st2.daemon_pid as i32, 0) } == -1 {
            break;
        }
        std::thread::sleep(Duration::from_millis(15));
    }
    let new_out = Command::new(stay_bin())
        .args([
            "--runtime-dir",
            rt.as_str(),
            "new",
            "rec_n",
            "--",
            "/bin/sh",
            "-c",
            "echo REC136_OK",
        ])
        .stdin(Stdio::null())
        .output()
        .unwrap();
    assert!(new_out.status.success());
    assert!(String::from_utf8_lossy(&new_out.stdout).contains("REC136_OK"));
    assert_eq!(
        fs::read_dir(rt.path()).unwrap().count(),
        0,
        "direct stay new recovery + normal exit must leave zero files"
    );
}
