//! Persistent runtime directory resolution, permission validation, session naming,
//! and race-free `flock` arbitration + stale socket cleanup.

use std::collections::BTreeSet;
use std::ffi::CStr;
use std::fs::{self, DirBuilder, File, OpenOptions};
use std::io::{self, Read, Seek, SeekFrom, Write};
use std::os::unix::ffi::OsStrExt;
use std::os::unix::fs::{DirBuilderExt, MetadataExt, OpenOptionsExt, PermissionsExt};
use std::os::unix::net::{UnixListener, UnixStream};
use std::path::{Path, PathBuf};

use rustix::fs::{flock, FlockOperation};
use rustix::process::geteuid;
use thiserror::Error;

/// Maximum length of a Linux `AF_UNIX` `sockaddr_un.sun_path` (108 minus NUL).
pub const MAX_SUN_PATH_BYTES: usize = 106;
/// Maximum allowed session name length in bytes.
pub const MAX_SESSION_NAME_LEN: usize = 64;

#[derive(Debug, Error)]
pub enum RuntimeError {
    #[error("invalid session name '{name}': {reason}")]
    InvalidSessionName { name: String, reason: String },

    #[error("socket path too long ({len} bytes, max {max} bytes): {path}")]
    SocketPathTooLong {
        path: String,
        len: usize,
        max: usize,
    },

    #[error("insecure runtime directory '{path}': {reason}")]
    InsecureRuntimeDir { path: PathBuf, reason: String },

    #[error("session '{name}' lock is already held by an active daemon")]
    AlreadyLocked { name: String },

    #[error("I/O error on '{path}': {source}")]
    Io {
        path: PathBuf,
        #[source]
        source: io::Error,
    },
}

/// Metadata written to `<name>.lock` while the daemon holds the exclusive `flock`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct LockMetadata {
    pub daemon_pid: u32,
    pub child_pgid: u32,
    pub created_at: u64,
}

impl LockMetadata {
    pub fn serialize(&self) -> String {
        format!(
            "daemon_pid={}\nchild_pgid={}\ncreated_at={}\n",
            self.daemon_pid, self.child_pgid, self.created_at
        )
    }

    pub fn parse(input: &str) -> Option<Self> {
        let mut daemon_pid = None;
        let mut child_pgid = None;
        let mut created_at = None;
        for line in input.lines() {
            let (k, v) = line.split_once('=')?;
            match k.trim() {
                "daemon_pid" => daemon_pid = v.trim().parse().ok(),
                "child_pgid" => child_pgid = v.trim().parse().ok(),
                "created_at" => created_at = v.trim().parse().ok(),
                _ => {}
            }
        }
        Some(Self {
            daemon_pid: daemon_pid?,
            child_pgid: child_pgid?,
            created_at: created_at?,
        })
    }
}

/// Exclusive lifetime lock handle for `<name>.lock`.
/// Dropping this handle releases the kernel `flock`.
#[derive(Debug)]
pub struct SessionLock {
    file: File,
    lock_path: PathBuf,
    sock_path: PathBuf,
    dev: u64,
    ino: u64,
}

impl SessionLock {
    pub fn lock_path(&self) -> &Path {
        &self.lock_path
    }

    pub fn sock_path(&self) -> &Path {
        &self.sock_path
    }

    pub fn write_metadata(&mut self, meta: &LockMetadata) -> Result<(), RuntimeError> {
        let content = meta.serialize();
        self.file
            .set_len(0)
            .and_then(|()| self.file.seek(SeekFrom::Start(0)))
            .and_then(|_| self.file.write_all(content.as_bytes()))
            .and_then(|()| self.file.flush())
            .map_err(|source| RuntimeError::Io {
                path: self.lock_path.clone(),
                source,
            })
    }

    /// Cleanly unlink `<name>.sock` and `<name>.lock` while still holding the lock,
    /// verifying inode identity first to eliminate any `flock`/`unlink` ABA race.
    pub fn cleanup_files(self) {
        let _ = remove_if_exists(&self.sock_path);
        if path_matches_inode(&self.lock_path, self.dev, self.ino) {
            let _ = remove_if_exists(&self.lock_path);
        }
        drop(self.file);
    }
}

/// Result of probing a named session socket with race-free stale cleanup.
#[derive(Debug)]
pub enum ProbeStatus {
    /// Connected to an active session daemon.
    Alive(UnixStream),
    /// Confirmed stale via `flock` and removed stale `.sock`/`.lock`.
    CleanedStale,
    /// Socket is not accepting yet, but `.lock` is held (daemon starting or busy).
    StartingOrBusy,
    /// Neither `.sock` nor `.lock` exists.
    NotFound,
}

/// Resolve the runtime directory according to ADR-002 priority:
/// 1. `explicit` (`--runtime-dir`)
/// 2. `$STAY_RUNTIME_DIR`
/// 3. `$XDG_STATE_HOME/stay` (only if absolute)
/// 4. `$HOME/.local/state/stay` (only if absolute)
/// 5. `getpwuid_r(geteuid()).pw_dir/.local/state/stay` (only if absolute)
/// 6. `/tmp/stay-<uid>`
pub fn resolve_runtime_dir(explicit: Option<&Path>) -> PathBuf {
    resolve_runtime_dir_with(
        explicit,
        std::env::var_os("STAY_RUNTIME_DIR").map(PathBuf::from),
        std::env::var_os("XDG_STATE_HOME").map(PathBuf::from),
        std::env::var_os("HOME").map(PathBuf::from),
        passwd_home_dir(),
        geteuid().as_raw(),
    )
}

/// Deterministic helper for testing runtime directory priority resolution.
pub fn resolve_runtime_dir_with(
    explicit: Option<&Path>,
    stay_runtime_dir: Option<PathBuf>,
    xdg_state_home: Option<PathBuf>,
    home: Option<PathBuf>,
    passwd_home: Option<PathBuf>,
    uid: u32,
) -> PathBuf {
    if let Some(dir) = explicit {
        if !dir.as_os_str().is_empty() {
            return dir.to_path_buf();
        }
    }
    if let Some(dir) = stay_runtime_dir {
        if !dir.as_os_str().is_empty() {
            return dir;
        }
    }
    if let Some(xdg) = xdg_state_home {
        if xdg.is_absolute() {
            return xdg.join("stay");
        }
    }
    if let Some(home_dir) = home {
        if home_dir.is_absolute() {
            return home_dir.join(".local").join("state").join("stay");
        }
    }
    if let Some(pw_dir) = passwd_home {
        if pw_dir.is_absolute() {
            return pw_dir.join(".local").join("state").join("stay");
        }
    }
    PathBuf::from(format!("/tmp/stay-{uid}"))
}

fn passwd_home_dir() -> Option<PathBuf> {
    let uid = geteuid().as_raw();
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
        if pw.pw_dir.is_null() {
            return None;
        }
        let dir_bytes = unsafe { CStr::from_ptr(pw.pw_dir) }.to_bytes();
        if dir_bytes.is_empty() {
            return None;
        }
        return Some(PathBuf::from(std::ffi::OsStr::from_bytes(dir_bytes)));
    }
}

/// Ensure the runtime directory exists with `0700` permissions and validate
/// ownership (`st_uid == geteuid()`) and permissions (`(st_mode & 0o077) == 0`).
pub fn ensure_runtime_dir(dir: &Path) -> Result<(), RuntimeError> {
    if !dir.exists() {
        if let Some(parent) = dir.parent() {
            if !parent.as_os_str().is_empty() {
                fs::create_dir_all(parent).map_err(|source| RuntimeError::Io {
                    path: parent.to_path_buf(),
                    source,
                })?;
            }
        }
        match DirBuilder::new().mode(0o700).create(dir) {
            Ok(()) => {
                // Ensure mode is strictly 0700 regardless of process umask.
                fs::set_permissions(dir, fs::Permissions::from_mode(0o700)).map_err(|source| {
                    RuntimeError::Io {
                        path: dir.to_path_buf(),
                        source,
                    }
                })?;
            }
            Err(e) if e.kind() == io::ErrorKind::AlreadyExists => {}
            Err(source) => {
                return Err(RuntimeError::Io {
                    path: dir.to_path_buf(),
                    source,
                });
            }
        }
    }

    validate_runtime_dir(dir)
}

/// Validate an existing runtime directory: must be a real directory (not a symlink),
/// owned by `geteuid()`, with `(mode & 0o077) == 0`.
pub fn validate_runtime_dir(dir: &Path) -> Result<(), RuntimeError> {
    let meta = fs::symlink_metadata(dir).map_err(|source| RuntimeError::Io {
        path: dir.to_path_buf(),
        source,
    })?;

    if meta.file_type().is_symlink() {
        return Err(RuntimeError::InsecureRuntimeDir {
            path: dir.to_path_buf(),
            reason: "runtime directory must not be a symlink".to_string(),
        });
    }
    if !meta.is_dir() {
        return Err(RuntimeError::InsecureRuntimeDir {
            path: dir.to_path_buf(),
            reason: "runtime path exists but is not a directory".to_string(),
        });
    }

    let expected_uid = geteuid().as_raw();
    if meta.uid() != expected_uid {
        return Err(RuntimeError::InsecureRuntimeDir {
            path: dir.to_path_buf(),
            reason: format!(
                "owned by uid {}, expected uid {}",
                meta.uid(),
                expected_uid
            ),
        });
    }

    let mode = meta.mode() & 0o777;
    if (mode & 0o077) != 0 {
        return Err(RuntimeError::InsecureRuntimeDir {
            path: dir.to_path_buf(),
            reason: format!("permissions {:04o} are accessible to group/others (must be 0700)", mode),
        });
    }

    Ok(())
}

/// Validate a session name strictly:
/// non-empty, `<= MAX_SESSION_NAME_LEN`, ASCII `[A-Za-z0-9._-]`,
/// must not start with `.`, must not contain `..` or `/`.
pub fn validate_session_name(name: &str) -> Result<(), RuntimeError> {
    if name.is_empty() {
        return Err(RuntimeError::InvalidSessionName {
            name: name.to_string(),
            reason: "session name cannot be empty".to_string(),
        });
    }
    if name.len() > MAX_SESSION_NAME_LEN {
        return Err(RuntimeError::InvalidSessionName {
            name: name.to_string(),
            reason: format!(
                "session name exceeds maximum length of {} bytes",
                MAX_SESSION_NAME_LEN
            ),
        });
    }
    if name.starts_with('.') {
        return Err(RuntimeError::InvalidSessionName {
            name: name.to_string(),
            reason: "session name must not start with '.'".to_string(),
        });
    }
    if name.contains("..") {
        return Err(RuntimeError::InvalidSessionName {
            name: name.to_string(),
            reason: "session name must not contain '..'".to_string(),
        });
    }
    if !name
        .bytes()
        .all(|b| b.is_ascii_alphanumeric() || b == b'.' || b == b'_' || b == b'-')
    {
        return Err(RuntimeError::InvalidSessionName {
            name: name.to_string(),
            reason: "only ASCII letters, digits, '.', '_', and '-' are allowed".to_string(),
        });
    }
    Ok(())
}

/// Compute and validate `<dir>/<name>.sock` and `<dir>/<name>.lock` paths,
/// ensuring Linux `AF_UNIX` `sun_path` limit (`< 107` bytes).
pub fn session_paths(dir: &Path, name: &str) -> Result<(PathBuf, PathBuf), RuntimeError> {
    validate_session_name(name)?;
    let sock_path = dir.join(format!("{name}.sock"));
    let lock_path = dir.join(format!("{name}.lock"));

    let sock_len = sock_path.as_os_str().as_bytes().len();
    if sock_len > MAX_SUN_PATH_BYTES {
        return Err(RuntimeError::SocketPathTooLong {
            path: sock_path.display().to_string(),
            len: sock_len,
            max: MAX_SUN_PATH_BYTES,
        });
    }
    Ok((sock_path, lock_path))
}

/// Acquire the exclusive lifetime `flock` on `<name>.lock`.
/// Retries if the file was unlinked concurrently between `open` and `flock`.
pub fn acquire_session_lock(dir: &Path, name: &str) -> Result<SessionLock, RuntimeError> {
    ensure_runtime_dir(dir)?;
    let (sock_path, lock_path) = session_paths(dir, name)?;

    for _ in 0..8 {
        let file = OpenOptions::new()
            .create(true)
            .read(true)
            .write(true)
            .mode(0o600)
            .custom_flags(libc::O_NOFOLLOW | libc::O_CLOEXEC)
            .open(&lock_path)
            .map_err(|source| RuntimeError::Io {
                path: lock_path.clone(),
                source,
            })?;

        match flock(&file, FlockOperation::NonBlockingLockExclusive) {
            Ok(()) => {}
            Err(rustix::io::Errno::WOULDBLOCK) => {
                return Err(RuntimeError::AlreadyLocked {
                    name: name.to_string(),
                });
            }
            Err(err) => {
                return Err(RuntimeError::Io {
                    path: lock_path.clone(),
                    source: io::Error::from(err),
                });
            }
        }

        let fd_meta = file.metadata().map_err(|source| RuntimeError::Io {
            path: lock_path.clone(),
            source,
        })?;

        // Verify the lock file path still points to this exact inode (ABA protection).
        if path_matches_inode(&lock_path, fd_meta.dev(), fd_meta.ino()) {
            let _ = fs::set_permissions(&lock_path, fs::Permissions::from_mode(0o600));
            return Ok(SessionLock {
                file,
                lock_path,
                sock_path,
                dev: fd_meta.dev(),
                ino: fd_meta.ino(),
            });
        }
        // Inode was unlinked while we were acquiring the lock; drop and retry.
    }

    Err(RuntimeError::Io {
        path: lock_path,
        source: io::Error::new(
            io::ErrorKind::Other,
            "failed to stabilize session lock file after concurrent cleanup",
        ),
    })
}

/// Bind `<name>.sock` with `0600` permissions. Caller MUST already hold `SessionLock`.
pub fn bind_session_socket(lock: &SessionLock) -> Result<UnixListener, RuntimeError> {
    let sock_path = lock.sock_path();
    remove_if_exists(sock_path).map_err(|source| RuntimeError::Io {
        path: sock_path.to_path_buf(),
        source,
    })?;

    let listener = UnixListener::bind(sock_path).map_err(|source| RuntimeError::Io {
        path: sock_path.to_path_buf(),
        source,
    })?;

    fs::set_permissions(sock_path, fs::Permissions::from_mode(0o600)).map_err(|source| {
        RuntimeError::Io {
            path: sock_path.to_path_buf(),
            source,
        }
    })?;

    Ok(listener)
}

/// Probe a session socket and perform race-free stale cleanup if confirmed dead via `flock`.
pub fn probe_session(dir: &Path, name: &str) -> Result<ProbeStatus, RuntimeError> {
    if !dir.exists() {
        validate_session_name(name)?;
        return Ok(ProbeStatus::NotFound);
    }
    validate_runtime_dir(dir)?;
    let (sock_path, lock_path) = session_paths(dir, name)?;

    match UnixStream::connect(&sock_path) {
        Ok(stream) => return Ok(ProbeStatus::Alive(stream)),
        Err(err) => match err.kind() {
            io::ErrorKind::ConnectionRefused | io::ErrorKind::NotFound => {}
            io::ErrorKind::WouldBlock => return Ok(ProbeStatus::StartingOrBusy),
            _ => {
                // Other errors (e.g. PermissionDenied) must be surfaced explicitly.
                return Err(RuntimeError::Io {
                    path: sock_path,
                    source: err,
                });
            }
        },
    }

    let sock_exists = fs::symlink_metadata(&sock_path).is_ok();
    let lock_exists = fs::symlink_metadata(&lock_path).is_ok();
    if !sock_exists && !lock_exists {
        return Ok(ProbeStatus::NotFound);
    }

    // Attempt non-blocking exclusive flock on `<name>.lock` to prove the daemon is dead.
    let lock_file = OpenOptions::new()
        .create(true)
        .read(true)
        .write(true)
        .mode(0o600)
        .custom_flags(libc::O_NOFOLLOW | libc::O_CLOEXEC)
        .open(&lock_path)
        .map_err(|source| RuntimeError::Io {
            path: lock_path.clone(),
            source,
        })?;

    match flock(&lock_file, FlockOperation::NonBlockingLockExclusive) {
        Ok(()) => {
            let fd_meta = lock_file.metadata().map_err(|source| RuntimeError::Io {
                path: lock_path.clone(),
                source,
            })?;
            // Confirm lock inode still matches path before removing anything.
            if !path_matches_inode(&lock_path, fd_meta.dev(), fd_meta.ino()) {
                return Ok(ProbeStatus::StartingOrBusy);
            }
            // Re-check connect once while holding lock (defensive against socket-only orphan).
            if let Ok(stream) = UnixStream::connect(&sock_path) {
                return Ok(ProbeStatus::Alive(stream));
            }
            let _ = remove_if_exists(&sock_path);
            let _ = remove_if_exists(&lock_path);
            drop(lock_file);
            Ok(ProbeStatus::CleanedStale)
        }
        Err(rustix::io::Errno::WOULDBLOCK) => Ok(ProbeStatus::StartingOrBusy),
        Err(err) => Err(RuntimeError::Io {
            path: lock_path,
            source: io::Error::from(err),
        }),
    }
}

/// Read metadata from `<name>.lock` if present and parseable.
pub fn read_lock_metadata(dir: &Path, name: &str) -> Result<Option<LockMetadata>, RuntimeError> {
    let (_, lock_path) = session_paths(dir, name)?;
    let mut file = match File::open(&lock_path) {
        Ok(f) => f,
        Err(e) if e.kind() == io::ErrorKind::NotFound => return Ok(None),
        Err(source) => {
            return Err(RuntimeError::Io {
                path: lock_path,
                source,
            });
        }
    };
    let mut content = String::new();
    file.read_to_string(&mut content)
        .map_err(|source| RuntimeError::Io {
            path: lock_path,
            source,
        })?;
    Ok(LockMetadata::parse(&content))
}

/// Discover all candidate session names from `<dir>/*.sock` and `<dir>/*.lock`.
pub fn list_session_names(dir: &Path) -> Result<Vec<String>, RuntimeError> {
    if !dir.exists() {
        return Ok(Vec::new());
    }
    validate_runtime_dir(dir)?;
    let mut names = BTreeSet::new();
    let entries = fs::read_dir(dir).map_err(|source| RuntimeError::Io {
        path: dir.to_path_buf(),
        source,
    })?;
    for entry in entries {
        let entry = entry.map_err(|source| RuntimeError::Io {
            path: dir.to_path_buf(),
            source,
        })?;
        let file_name = entry.file_name();
        let Some(s) = file_name.to_str() else {
            continue;
        };
        let candidate = s
            .strip_suffix(".sock")
            .or_else(|| s.strip_suffix(".lock"));
        if let Some(name) = candidate {
            if validate_session_name(name).is_ok() {
                names.insert(name.to_string());
            }
        }
    }
    Ok(names.into_iter().collect())
}

fn path_matches_inode(path: &Path, dev: u64, ino: u64) -> bool {
    match fs::symlink_metadata(path) {
        Ok(meta) => meta.dev() == dev && meta.ino() == ino,
        Err(_) => false,
    }
}

fn remove_if_exists(path: &Path) -> io::Result<()> {
    match fs::remove_file(path) {
        Ok(()) => Ok(()),
        Err(e) if e.kind() == io::ErrorKind::NotFound => Ok(()),
        Err(e) => Err(e),
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::sync::atomic::{AtomicUsize, Ordering};

    static TEST_COUNTER: AtomicUsize = AtomicUsize::new(0);

    fn make_temp_dir(label: &str) -> PathBuf {
        let id = TEST_COUNTER.fetch_add(1, Ordering::Relaxed);
        let cwd = std::env::current_dir().unwrap();
        let ws_root = cwd.parent().unwrap_or(&cwd);
        let dir = ws_root.join("t").join(format!("{label}{id}"));
        let _ = fs::remove_dir_all(&dir);
        fs::create_dir_all(&dir).unwrap();
        fs::set_permissions(&dir, fs::Permissions::from_mode(0o700)).unwrap();
        dir
    }

    #[test]
    fn runtime_dir_priority_order() {
        let explicit = PathBuf::from("/explicit/stay");
        let env_rt = PathBuf::from("/env/stay");
        let xdg = PathBuf::from("/xdg/state");
        let home = PathBuf::from("/home/alice");
        let pw = PathBuf::from("/pw/alice");

        assert_eq!(
            resolve_runtime_dir_with(
                Some(&explicit),
                Some(env_rt.clone()),
                Some(xdg.clone()),
                Some(home.clone()),
                Some(pw.clone()),
                1000
            ),
            explicit
        );
        assert_eq!(
            resolve_runtime_dir_with(
                None,
                Some(env_rt.clone()),
                Some(xdg.clone()),
                Some(home.clone()),
                Some(pw.clone()),
                1000
            ),
            env_rt
        );
        assert_eq!(
            resolve_runtime_dir_with(
                None,
                None,
                Some(xdg.clone()),
                Some(home.clone()),
                Some(pw.clone()),
                1000
            ),
            PathBuf::from("/xdg/state/stay")
        );
        // Relative XDG_STATE_HOME must be ignored
        assert_eq!(
            resolve_runtime_dir_with(
                None,
                None,
                Some(PathBuf::from("relative/xdg")),
                Some(home.clone()),
                Some(pw.clone()),
                1000
            ),
            PathBuf::from("/home/alice/.local/state/stay")
        );
        assert_eq!(
            resolve_runtime_dir_with(None, None, None, None, Some(pw), 1000),
            PathBuf::from("/pw/alice/.local/state/stay")
        );
        assert_eq!(
            resolve_runtime_dir_with(None, None, None, None, None, 4242),
            PathBuf::from("/tmp/stay-4242")
        );
    }

    #[test]
    fn session_name_validation_rules() {
        assert!(validate_session_name("work").is_ok());
        assert!(validate_session_name("dev-01_a.b").is_ok());
        assert!(validate_session_name("").is_err());
        assert!(validate_session_name(".hidden").is_err());
        assert!(validate_session_name("a..b").is_err());
        assert!(validate_session_name("a/b").is_err());
        assert!(validate_session_name("bad name").is_err());
        assert!(validate_session_name(&"a".repeat(MAX_SESSION_NAME_LEN + 1)).is_err());

        let long_dir = PathBuf::from(format!("/{}", "x".repeat(100)));
        assert!(matches!(
            session_paths(&long_dir, "work"),
            Err(RuntimeError::SocketPathTooLong { .. })
        ));
    }

    #[test]
    fn rejects_insecure_permissions_and_symlinks() {
        let base = make_temp_dir("perm");
        let insecure = base.join("wide");
        fs::create_dir(&insecure).unwrap();
        fs::set_permissions(&insecure, fs::Permissions::from_mode(0o755)).unwrap();
        assert!(matches!(
            validate_runtime_dir(&insecure),
            Err(RuntimeError::InsecureRuntimeDir { .. })
        ));

        let real_dir = base.join("real");
        ensure_runtime_dir(&real_dir).unwrap();
        let link = base.join("link");
        std::os::unix::fs::symlink(&real_dir, &link).unwrap();
        assert!(matches!(
            validate_runtime_dir(&link),
            Err(RuntimeError::InsecureRuntimeDir { .. })
        ));

        let _ = fs::remove_dir_all(&base);
    }

    #[test]
    fn flock_arbitration_and_stale_cleanup() {
        let dir = make_temp_dir("flock");
        let rt = dir.join("rt");
        ensure_runtime_dir(&rt).unwrap();

        let mut lock = acquire_session_lock(&rt, "alpha").unwrap();
        let meta = LockMetadata {
            daemon_pid: 1234,
            child_pgid: 1235,
            created_at: 1700000000,
        };
        lock.write_metadata(&meta).unwrap();
        assert_eq!(read_lock_metadata(&rt, "alpha").unwrap(), Some(meta));

        // Second lock attempt must fail with AlreadyLocked
        assert!(matches!(
            acquire_session_lock(&rt, "alpha"),
            Err(RuntimeError::AlreadyLocked { .. })
        ));

        // Before socket is bound, probe sees StartingOrBusy and does NOT delete lock
        assert!(matches!(
            probe_session(&rt, "alpha").unwrap(),
            ProbeStatus::StartingOrBusy
        ));
        assert!(lock.lock_path().exists());

        // Bind socket and drop listener while keeping lock -> still StartingOrBusy
        let listener = bind_session_socket(&lock).unwrap();
        let sock_mode = fs::metadata(lock.sock_path()).unwrap().mode() & 0o777;
        assert_eq!(sock_mode, 0o600);
        assert!(matches!(
            probe_session(&rt, "alpha").unwrap(),
            ProbeStatus::Alive(_)
        ));
        drop(listener);
        assert!(matches!(
            probe_session(&rt, "alpha").unwrap(),
            ProbeStatus::StartingOrBusy
        ));

        // Drop lock without cleaning files -> simulates SIGKILL daemon crash
        let sock_path = lock.sock_path().to_path_buf();
        let lock_path = lock.lock_path().to_path_buf();
        drop(lock);
        assert!(sock_path.exists());
        assert!(lock_path.exists());

        // Probe must prove dead via flock and clean both files
        assert!(matches!(
            probe_session(&rt, "alpha").unwrap(),
            ProbeStatus::CleanedStale
        ));
        assert!(!sock_path.exists());
        assert!(!lock_path.exists());

        let _ = fs::remove_dir_all(&dir);
    }
}
