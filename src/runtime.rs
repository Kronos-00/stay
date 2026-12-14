//! Persistent runtime directory resolution, strict `0700`/`0600` permission & socket validation,
//! magic-verified `flock` arbitration, non-blocking timed Unix connect, and race-free stale cleanup.

use std::collections::BTreeSet;
use std::ffi::CStr;
use std::fs::{self, DirBuilder, File, OpenOptions};
use std::io::{self, Read, Seek, SeekFrom, Write};
use std::os::fd::{AsRawFd, FromRawFd, OwnedFd};
use std::os::unix::ffi::OsStrExt;
use std::os::unix::fs::{DirBuilderExt, FileTypeExt, MetadataExt, OpenOptionsExt, PermissionsExt};
use std::os::unix::net::{UnixListener, UnixStream};
use std::path::{Path, PathBuf};
use std::time::{Duration, Instant};

use rustix::fs::{flock, FlockOperation};
use rustix::process::geteuid;
use thiserror::Error;

/// Maximum length of a Linux `AF_UNIX` `sockaddr_un.sun_path` (108 minus NUL).
pub const MAX_SUN_PATH_BYTES: usize = 106;
/// Maximum allowed session name length in bytes.
pub const MAX_SESSION_NAME_LEN: usize = 64;
/// Magic header identifying lock files owned by `stay`.
pub const LOCK_MAGIC: &str = "stay-session-lock-v1";
/// Default connect timeout for non-blocking socket probes.
pub const DEFAULT_CONNECT_TIMEOUT: Duration = Duration::from_millis(500);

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

    #[error("insecure session socket '{path}': {reason}")]
    InsecureSocket { path: PathBuf, reason: String },

    #[error("unrecognized or foreign lock file '{path}': {reason}")]
    ForeignLockFile { path: PathBuf, reason: String },

    #[error("session '{name}' lock is already held by an active daemon")]
    AlreadyLocked { name: String },

    #[error("timed out connecting to session socket '{path}'")]
    ConnectTimeout { path: PathBuf },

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
    pub session: String,
    pub daemon_pid: u32,
    pub child_pgid: u32,
    pub created_at: u64,
    pub sock_dev: Option<u64>,
    pub sock_ino: Option<u64>,
}

impl LockMetadata {
    pub fn serialize(&self) -> String {
        let mut out = format!(
            "magic={LOCK_MAGIC}\nsession={}\ndaemon_pid={}\nchild_pgid={}\ncreated_at={}\n",
            self.session, self.daemon_pid, self.child_pgid, self.created_at
        );
        if let (Some(dev), Some(ino)) = (self.sock_dev, self.sock_ino) {
            out.push_str(&format!("sock_dev={dev}\nsock_ino={ino}\n"));
        }
        out
    }

    /// Parse a lock file, strictly requiring the `stay-session-lock-v1` magic header.
    pub fn parse(input: &str) -> Option<Self> {
        let mut magic_ok = false;
        let mut session = None;
        let mut daemon_pid = None;
        let mut child_pgid = None;
        let mut created_at = None;
        let mut sock_dev = None;
        let mut sock_ino = None;
        for line in input.lines() {
            let (k, v) = line.split_once('=')?;
            match k.trim() {
                "magic" => magic_ok = v.trim() == LOCK_MAGIC,
                "session" => session = Some(v.trim().to_string()),
                "daemon_pid" => daemon_pid = v.trim().parse().ok(),
                "child_pgid" => child_pgid = v.trim().parse().ok(),
                "created_at" => created_at = v.trim().parse().ok(),
                "sock_dev" => sock_dev = Some(v.trim().parse().ok()?),
                "sock_ino" => sock_ino = Some(v.trim().parse().ok()?),
                _ => {}
            }
        }
        if !magic_ok {
            return None;
        }
        Some(Self {
            session: session?,
            daemon_pid: daemon_pid?,
            child_pgid: child_pgid?,
            created_at: created_at?,
            sock_dev,
            sock_ino,
        })
    }

    /// Check whether a lock file contains the `stay` magic header for `expected_session`
    /// (even if metadata fields are still being written during early daemon startup).
    pub fn is_stay_lock_content(input: &str, expected_session: &str) -> bool {
        let mut magic_ok = false;
        let mut session_ok = false;
        for line in input.lines() {
            let Some((k, v)) = line.split_once('=') else {
                return false;
            };
            match k.trim() {
                "magic" => magic_ok = v.trim() == LOCK_MAGIC,
                "session" => session_ok = v.trim() == expected_session,
                "daemon_pid" | "child_pgid" | "created_at" | "sock_dev" | "sock_ino" => {
                    if v.trim().parse::<u64>().is_err() {
                        return false;
                    }
                }
                _ => return false,
            }
        }
        magic_ok && session_ok
    }

    /// Parse `(sock_dev, sock_ino)` from a verified `stay-session-lock-v1` lock file (`#111`).
    pub fn parse_stay_lock_sock_inode(input: &str, expected_session: &str) -> Option<(u64, u64)> {
        if !Self::is_stay_lock_content(input, expected_session) {
            return None;
        }
        let mut sock_dev = None;
        let mut sock_ino = None;
        for line in input.lines() {
            let (k, v) = line.split_once('=')?;
            match k.trim() {
                "sock_dev" => sock_dev = v.trim().parse().ok(),
                "sock_ino" => sock_ino = v.trim().parse().ok(),
                _ => {}
            }
        }
        Some((sock_dev?, sock_ino?))
    }
}

/// Exclusive lifetime lock handle for `<name>.lock`.
/// Dropping this handle releases the kernel `flock`.
#[derive(Debug)]
pub struct SessionLock {
    file: File,
    name: String,
    lock_path: PathBuf,
    sock_path: PathBuf,
    dev: u64,
    ino: u64,
    sock_inode: Option<(u64, u64)>,
    stale_sock_inode: Option<(u64, u64)>,
    last_meta: Option<LockMetadata>,
}

impl SessionLock {
    pub fn lock_path(&self) -> &Path {
        &self.lock_path
    }

    pub fn sock_path(&self) -> &Path {
        &self.sock_path
    }

    pub fn sock_inode(&self) -> Option<(u64, u64)> {
        self.sock_inode
    }

    fn write_raw(&mut self, content: &str) -> Result<(), RuntimeError> {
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

    pub fn write_metadata(&mut self, meta: &LockMetadata) -> Result<(), RuntimeError> {
        let mut effective = meta.clone();
        if effective.sock_dev.is_none() || effective.sock_ino.is_none() {
            if let Some((dev, ino)) = self.sock_inode {
                effective.sock_dev = Some(dev);
                effective.sock_ino = Some(ino);
            }
        }
        let content = effective.serialize();
        self.write_raw(&content)?;
        self.last_meta = Some(effective);
        Ok(())
    }

    fn write_initial_header(&mut self) -> Result<(), RuntimeError> {
        let mut content = format!("magic={LOCK_MAGIC}\nsession={}\n", self.name);
        if let Some((sdev, sino)) = self.stale_sock_inode {
            content.push_str(&format!("sock_dev={sdev}\nsock_ino={sino}\n"));
        }
        self.write_raw(&content)
    }

    fn persist_bound_socket_inode(&mut self, dev: u64, ino: u64) -> Result<(), RuntimeError> {
        if let Some(mut meta) = self.last_meta.clone() {
            meta.sock_dev = Some(dev);
            meta.sock_ino = Some(ino);
            let content = meta.serialize();
            self.write_raw(&content)?;
            self.last_meta = Some(meta);
        } else {
            let content = format!(
                "magic={LOCK_MAGIC}\nsession={}\nsock_dev={dev}\nsock_ino={ino}\n",
                self.name
            );
            self.write_raw(&content)?;
        }
        Ok(())
    }

    /// Cleanly unlink `<name>.sock` and `<name>.lock` while still holding the lock,
    /// strictly verifying file type (`S_ISSOCK`/`S_ISREG`) and `(st_dev, st_ino)` identity
    /// so replaced files at either path are never deleted (`#71`).
    pub fn cleanup_files(self) {
        if let Some((sdev, sino)) = self.sock_inode {
            if path_matches_socket_inode(&self.sock_path, sdev, sino) {
                let _ = remove_if_exists(&self.sock_path);
            }
        }
        if path_matches_regular_inode(&self.lock_path, self.dev, self.ino) {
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
    /// Confirmed stale via `flock` + magic verification and removed stale `.sock`/`.lock`.
    CleanedStale,
    /// Socket is not accepting yet, but `.lock` is held (daemon starting or busy).
    StartingOrBusy,
    /// Neither a valid `.sock` nor a stay-owned `.lock` exists.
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

/// Ensure the runtime directory exists with strict `0700` permissions and validate
/// ownership (`st_uid == geteuid()`) and exact mode (`(st_mode & 0o7777) == 0o700`).
pub fn ensure_runtime_dir(dir: &Path) -> Result<(), RuntimeError> {
    if fs::symlink_metadata(dir).is_err() {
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
/// owned by `geteuid()`, with exact mode `0o700` (`(st_mode & 0o7777) == 0o700`).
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

    let mode = meta.mode() & 0o7777;
    if mode != 0o700 {
        return Err(RuntimeError::InsecureRuntimeDir {
            path: dir.to_path_buf(),
            reason: format!("permissions {:04o} do not match required 0700", mode),
        });
    }

    Ok(())
}

/// Strictly validate a Unix domain socket path via `lstat` before connecting or cleaning:
/// - Must NOT be a symlink
/// - Must be a Unix socket (`S_ISSOCK`)
/// - Must be owned by `geteuid()`
/// - Must have exact permissions `0o600` (`(st_mode & 0o7777) == 0o600`)
pub fn validate_socket_path(path: &Path) -> Result<(), RuntimeError> {
    let meta = fs::symlink_metadata(path).map_err(|source| RuntimeError::Io {
        path: path.to_path_buf(),
        source,
    })?;

    if meta.file_type().is_symlink() {
        return Err(RuntimeError::InsecureSocket {
            path: path.to_path_buf(),
            reason: "socket path must not be a symlink".to_string(),
        });
    }
    if !meta.file_type().is_socket() {
        return Err(RuntimeError::InsecureSocket {
            path: path.to_path_buf(),
            reason: "path exists but is not a Unix domain socket".to_string(),
        });
    }

    let expected_uid = geteuid().as_raw();
    if meta.uid() != expected_uid {
        return Err(RuntimeError::InsecureSocket {
            path: path.to_path_buf(),
            reason: format!(
                "socket owned by uid {}, expected uid {}",
                meta.uid(),
                expected_uid
            ),
        });
    }

    let mode = meta.mode() & 0o7777;
    if mode != 0o600 {
        return Err(RuntimeError::InsecureSocket {
            path: path.to_path_buf(),
            reason: format!("socket permissions {:04o} do not match required 0600", mode),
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
/// ensuring Linux `AF_UNIX` `sun_path` limit (`<= MAX_SUN_PATH_BYTES`).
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

/// Connect to a validated Unix domain socket using non-blocking `connect()` with a strict deadline.
/// Prevents blocking indefinitely when a frozen daemon's listen backlog is full.
pub fn connect_unix_with_timeout(
    path: &Path,
    timeout: Duration,
) -> Result<UnixStream, RuntimeError> {
    validate_socket_path(path)?;

    let path_bytes = path.as_os_str().as_bytes();
    if path_bytes.len() > MAX_SUN_PATH_BYTES {
        return Err(RuntimeError::SocketPathTooLong {
            path: path.display().to_string(),
            len: path_bytes.len(),
            max: MAX_SUN_PATH_BYTES,
        });
    }

    let mut addr: libc::sockaddr_un = unsafe { std::mem::zeroed() };
    addr.sun_family = libc::AF_UNIX as libc::sa_family_t;
    for (dst, &src) in addr.sun_path.iter_mut().zip(path_bytes.iter()) {
        *dst = src as libc::c_char;
    }
    let addr_len = (std::mem::offset_of!(libc::sockaddr_un, sun_path) + path_bytes.len() + 1)
        as libc::socklen_t;

    let deadline = Instant::now() + timeout;

    loop {
        let raw_fd = unsafe {
            libc::socket(
                libc::AF_UNIX,
                libc::SOCK_STREAM | libc::SOCK_NONBLOCK | libc::SOCK_CLOEXEC,
                0,
            )
        };
        if raw_fd == -1 {
            return Err(RuntimeError::Io {
                path: path.to_path_buf(),
                source: io::Error::last_os_error(),
            });
        }
        let owned_fd = unsafe { OwnedFd::from_raw_fd(raw_fd) };

        let rc = unsafe {
            libc::connect(
                owned_fd.as_raw_fd(),
                (&addr as *const libc::sockaddr_un).cast::<libc::sockaddr>(),
                addr_len,
            )
        };
        if rc == 0 {
            let stream = UnixStream::from(owned_fd);
            stream
                .set_nonblocking(false)
                .map_err(|source| RuntimeError::Io {
                    path: path.to_path_buf(),
                    source,
                })?;
            return Ok(stream);
        }

        let err = io::Error::last_os_error();
        match err.raw_os_error() {
            Some(libc::EINTR) => continue,
            Some(libc::EINPROGRESS) => {
                // Wait for POLLOUT up to remaining deadline, then inspect SO_ERROR.
                loop {
                    let now = Instant::now();
                    if now >= deadline {
                        return Err(RuntimeError::ConnectTimeout {
                            path: path.to_path_buf(),
                        });
                    }
                    let rem_ms = deadline
                        .saturating_duration_since(now)
                        .as_millis()
                        .clamp(1, i32::MAX as u128) as i32;
                    let mut pfd = libc::pollfd {
                        fd: owned_fd.as_raw_fd(),
                        events: libc::POLLOUT,
                        revents: 0,
                    };
                    let prc = unsafe { libc::poll(&mut pfd, 1, rem_ms) };
                    if prc == 0 {
                        return Err(RuntimeError::ConnectTimeout {
                            path: path.to_path_buf(),
                        });
                    }
                    if prc == -1 {
                        let pe = io::Error::last_os_error();
                        if pe.kind() == io::ErrorKind::Interrupted {
                            continue;
                        }
                        return Err(RuntimeError::Io {
                            path: path.to_path_buf(),
                            source: pe,
                        });
                    }
                    let mut so_err: libc::c_int = 0;
                    let mut len = std::mem::size_of::<libc::c_int>() as libc::socklen_t;
                    let grc = unsafe {
                        libc::getsockopt(
                            owned_fd.as_raw_fd(),
                            libc::SOL_SOCKET,
                            libc::SO_ERROR,
                            (&mut so_err as *mut libc::c_int).cast(),
                            &mut len,
                        )
                    };
                    if grc == -1 {
                        return Err(RuntimeError::Io {
                            path: path.to_path_buf(),
                            source: io::Error::last_os_error(),
                        });
                    }
                    if so_err == 0 {
                        let stream = UnixStream::from(owned_fd);
                        stream
                            .set_nonblocking(false)
                            .map_err(|source| RuntimeError::Io {
                                path: path.to_path_buf(),
                                source,
                            })?;
                        return Ok(stream);
                    }
                    return Err(RuntimeError::Io {
                        path: path.to_path_buf(),
                        source: io::Error::from_raw_os_error(so_err),
                    });
                }
            }
            Some(libc::EAGAIN) => {
                // Linux AF_UNIX returns EAGAIN when the listener's accept backlog is full.
                let now = Instant::now();
                if now >= deadline {
                    return Err(RuntimeError::ConnectTimeout {
                        path: path.to_path_buf(),
                    });
                }
                let step = deadline
                    .saturating_duration_since(now)
                    .min(Duration::from_millis(10));
                std::thread::sleep(step);
                // Re-validate before retrying.
                validate_socket_path(path)?;
                continue;
            }
            _ => {
                return Err(RuntimeError::Io {
                    path: path.to_path_buf(),
                    source: err,
                });
            }
        }
    }
}

/// Acquire the exclusive lifetime `flock` on `<name>.lock`.
/// Uses `create_new(true)` first so pre-existing empty or foreign `.lock` files are NEVER
/// overwritten or adopted (`#70`, `#92`). Existing `.lock` files are only adopted when they
/// are owned regular files carrying valid `stay-session-lock-v1` magic matching `name`.
pub fn acquire_session_lock(dir: &Path, name: &str) -> Result<SessionLock, RuntimeError> {
    ensure_runtime_dir(dir)?;
    let (sock_path, lock_path) = session_paths(dir, name)?;
    let expected_uid = geteuid().as_raw();

    for _ in 0..8 {
        let (mut file, newly_created) = match OpenOptions::new()
            .create_new(true)
            .read(true)
            .write(true)
            .mode(0o600)
            .custom_flags(libc::O_NOFOLLOW | libc::O_CLOEXEC)
            .open(&lock_path)
        {
            Ok(f) => (f, true),
            Err(e) if e.kind() == io::ErrorKind::AlreadyExists => {
                if let Ok(meta) = fs::symlink_metadata(&lock_path) {
                    if meta.file_type().is_symlink() || !meta.is_file() {
                        return Err(RuntimeError::ForeignLockFile {
                            path: lock_path,
                            reason: "existing lock path is not a regular file".to_string(),
                        });
                    }
                    if meta.uid() != expected_uid {
                        return Err(RuntimeError::ForeignLockFile {
                            path: lock_path,
                            reason: format!(
                                "owned by uid {}, expected uid {}",
                                meta.uid(),
                                expected_uid
                            ),
                        });
                    }
                }
                match OpenOptions::new()
                    .read(true)
                    .write(true)
                    .custom_flags(libc::O_NOFOLLOW | libc::O_CLOEXEC)
                    .open(&lock_path)
                {
                    Ok(f) => (f, false),
                    Err(e2) if e2.kind() == io::ErrorKind::NotFound => continue,
                    Err(source) => {
                        return Err(RuntimeError::Io {
                            path: lock_path.clone(),
                            source,
                        });
                    }
                }
            }
            Err(source) => {
                return Err(RuntimeError::Io {
                    path: lock_path.clone(),
                    source,
                });
            }
        };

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

        if !fd_meta.is_file() || fd_meta.uid() != expected_uid {
            return Err(RuntimeError::ForeignLockFile {
                path: lock_path,
                reason: "lock file failed regular-file / owner verification".to_string(),
            });
        }

        // Verify the lock file path still points to this exact regular-file inode (ABA protection).
        if !path_matches_regular_inode(&lock_path, fd_meta.dev(), fd_meta.ino()) {
            continue;
        }

        // If the file already existed BEFORE our open, strictly require valid `stay-session-lock-v1`
        // magic matching `name` — empty (0-byte) or foreign files are explicitly rejected (`#92`).
        // Also extract the stale socket `(sock_dev, sock_ino)` provenance before rewriting (`#111`).
        let stale_sock_inode = if !newly_created {
            let mut existing = String::new();
            file.seek(SeekFrom::Start(0))
                .and_then(|_| file.read_to_string(&mut existing))
                .map_err(|source| RuntimeError::Io {
                    path: lock_path.clone(),
                    source,
                })?;
            if !LockMetadata::is_stay_lock_content(&existing, name) {
                return Err(RuntimeError::ForeignLockFile {
                    path: lock_path,
                    reason: "existing .lock file is empty or does not carry valid stay-session-lock-v1 magic"
                        .to_string(),
                });
            }
            LockMetadata::parse_stay_lock_sock_inode(&existing, name)
        } else {
            None
        };

        let _ = fs::set_permissions(&lock_path, fs::Permissions::from_mode(0o600));
        let mut lock = SessionLock {
            file,
            name: name.to_string(),
            lock_path,
            sock_path,
            dev: fd_meta.dev(),
            ino: fd_meta.ino(),
            sock_inode: None,
            stale_sock_inode,
            last_meta: None,
        };
        lock.write_initial_header()?;
        return Ok(lock);
    }

    Err(RuntimeError::Io {
        path: lock_path,
        source: io::Error::new(
            io::ErrorKind::Other,
            "failed to stabilize session lock file after concurrent cleanup",
        ),
    })
}

/// Bind `<name>.sock` with `0600` permissions, record its `(st_dev, st_ino)` on `lock`, and
/// immediately persist `sock_dev`/`sock_ino` into `<name>.lock` (`#71`, `#111`).
///
/// Only removes a pre-existing socket at `<name>.sock` when `lock` adopted a verified stale
/// `stay-session-lock-v1` file whose recorded `(sock_dev, sock_ino)` matches the existing
/// owned `S_ISSOCK` inode. Foreign/unowned sockets are NEVER unlinked (`#111`).
/// Caller MUST already hold `SessionLock`.
pub fn bind_session_socket(lock: &mut SessionLock) -> Result<UnixListener, RuntimeError> {
    let sock_path = lock.sock_path().to_path_buf();
    match fs::symlink_metadata(&sock_path) {
        Ok(meta) => {
            if meta.file_type().is_symlink() || !meta.file_type().is_socket() {
                return Err(RuntimeError::InsecureSocket {
                    path: sock_path,
                    reason: "refusing to overwrite non-socket or symlink at socket path"
                        .to_string(),
                });
            }
            match lock.stale_sock_inode {
                Some((sdev, sino)) if path_matches_socket_inode(&sock_path, sdev, sino) => {
                    remove_if_exists(&sock_path).map_err(|source| RuntimeError::Io {
                        path: sock_path.clone(),
                        source,
                    })?;
                    lock.stale_sock_inode = None;
                }
                _ => {
                    return Err(RuntimeError::InsecureSocket {
                        path: sock_path,
                        reason: "refusing to remove existing socket without matching stay lock provenance"
                            .to_string(),
                    });
                }
            }
        }
        Err(e) if e.kind() == io::ErrorKind::NotFound => {}
        Err(source) => {
            return Err(RuntimeError::Io {
                path: sock_path,
                source,
            });
        }
    }

    let listener = UnixListener::bind(&sock_path).map_err(|source| RuntimeError::Io {
        path: sock_path.clone(),
        source,
    })?;

    let bound_meta = fs::symlink_metadata(&sock_path).map_err(|source| RuntimeError::Io {
        path: sock_path.clone(),
        source,
    })?;
    lock.sock_inode = Some((bound_meta.dev(), bound_meta.ino()));
    lock.stale_sock_inode = None;

    ensure_cloexec(listener.as_raw_fd()).map_err(|source| RuntimeError::Io {
        path: sock_path.clone(),
        source,
    })?;

    fs::set_permissions(&sock_path, fs::Permissions::from_mode(0o600)).map_err(|source| {
        RuntimeError::Io {
            path: sock_path.clone(),
            source,
        }
    })?;

    lock.persist_bound_socket_inode(bound_meta.dev(), bound_meta.ino())?;

    Ok(listener)
}

/// Ensure `FD_CLOEXEC` is set on a file descriptor.
pub fn ensure_cloexec(fd: libc::c_int) -> io::Result<()> {
    let flags = unsafe { libc::fcntl(fd, libc::F_GETFD) };
    if flags == -1 {
        return Err(io::Error::last_os_error());
    }
    if (flags & libc::FD_CLOEXEC) == 0 {
        if unsafe { libc::fcntl(fd, libc::F_SETFD, flags | libc::FD_CLOEXEC) } == -1 {
            return Err(io::Error::last_os_error());
        }
    }
    Ok(())
}

/// Probe a session socket with the default connect timeout.
pub fn probe_session(dir: &Path, name: &str) -> Result<ProbeStatus, RuntimeError> {
    probe_session_with_timeout(dir, name, DEFAULT_CONNECT_TIMEOUT)
}

/// Probe a session socket and perform race-free stale cleanup ONLY when confirmed dead via `flock`
/// AND verified as `stay`-owned (never deletes unrelated user `.lock` files or unsafe sockets).
pub fn probe_session_with_timeout(
    dir: &Path,
    name: &str,
    connect_timeout: Duration,
) -> Result<ProbeStatus, RuntimeError> {
    if fs::symlink_metadata(dir).is_err() {
        validate_session_name(name)?;
        return Ok(ProbeStatus::NotFound);
    }
    validate_runtime_dir(dir)?;
    let (sock_path, lock_path) = session_paths(dir, name)?;

    let sock_meta = match fs::symlink_metadata(&sock_path) {
        Ok(m) => Some(m),
        Err(e) if e.kind() == io::ErrorKind::NotFound => None,
        Err(source) => {
            return Err(RuntimeError::Io {
                path: sock_path,
                source,
            });
        }
    };

    if sock_meta.is_some() {
        // Strict lstat validation BEFORE connecting or cleaning.
        validate_socket_path(&sock_path)?;
        match connect_unix_with_timeout(&sock_path, connect_timeout) {
            Ok(stream) => return Ok(ProbeStatus::Alive(stream)),
            Err(RuntimeError::Io { source, .. })
                if matches!(
                    source.kind(),
                    io::ErrorKind::ConnectionRefused | io::ErrorKind::NotFound
                ) => {}
            Err(e) => return Err(e),
        }
    }

    let lock_meta = match fs::symlink_metadata(&lock_path) {
        Ok(m) => Some(m),
        Err(e) if e.kind() == io::ErrorKind::NotFound => None,
        Err(source) => {
            return Err(RuntimeError::Io {
                path: lock_path,
                source,
            });
        }
    };

    if sock_meta.is_none() && lock_meta.is_none() {
        return Ok(ProbeStatus::NotFound);
    }

    let expected_uid = geteuid().as_raw();

    if let Some(lm) = lock_meta {
        // Never touch symlinks, directories, or foreign-owned files.
        if lm.file_type().is_symlink() || !lm.is_file() || lm.uid() != expected_uid {
            return Ok(ProbeStatus::NotFound);
        }

        // Open existing `.lock` WITHOUT O_CREAT; acquire non-blocking flock.
        let mut lock_file = match OpenOptions::new()
            .read(true)
            .write(true)
            .custom_flags(libc::O_NOFOLLOW | libc::O_CLOEXEC)
            .open(&lock_path)
        {
            Ok(f) => f,
            Err(e) if e.kind() == io::ErrorKind::NotFound => return Ok(ProbeStatus::NotFound),
            Err(source) => {
                return Err(RuntimeError::Io {
                    path: lock_path,
                    source,
                });
            }
        };

        match flock(&lock_file, FlockOperation::NonBlockingLockExclusive) {
            Ok(()) => {
                let fd_meta = lock_file.metadata().map_err(|source| RuntimeError::Io {
                    path: lock_path.clone(),
                    source,
                })?;
                if !path_matches_regular_inode(&lock_path, fd_meta.dev(), fd_meta.ino()) {
                    return Ok(ProbeStatus::StartingOrBusy);
                }

                // Read lock content and strictly require `stay-session-lock-v1` magic matching `name`
                // before EVER deleting `.lock` or `.sock` — zero exemption for empty files (`#70`).
                let mut content = String::new();
                lock_file
                    .read_to_string(&mut content)
                    .map_err(|source| RuntimeError::Io {
                        path: lock_path.clone(),
                        source,
                    })?;

                if !LockMetadata::is_stay_lock_content(&content, name) {
                    return Ok(ProbeStatus::NotFound);
                }

                // Re-check connect once while holding the lock, and ONLY remove `.sock` if the
                // verified stale `stay` lock records its exact `(sock_dev, sock_ino)` (`#111`).
                if let Some(sm) = sock_meta {
                    if let Ok(stream) = connect_unix_with_timeout(&sock_path, connect_timeout) {
                        return Ok(ProbeStatus::Alive(stream));
                    }
                    if let Some((rdev, rino)) =
                        LockMetadata::parse_stay_lock_sock_inode(&content, name)
                    {
                        if rdev == sm.dev()
                            && rino == sm.ino()
                            && path_matches_socket_inode(&sock_path, rdev, rino)
                        {
                            let _ = remove_if_exists(&sock_path);
                        }
                    }
                }
                if path_matches_regular_inode(&lock_path, fd_meta.dev(), fd_meta.ino()) {
                    let _ = remove_if_exists(&lock_path);
                }
                drop(lock_file);
                Ok(ProbeStatus::CleanedStale)
            }
            Err(rustix::io::Errno::WOULDBLOCK) => Ok(ProbeStatus::StartingOrBusy),
            Err(err) => Err(RuntimeError::Io {
                path: lock_path,
                source: io::Error::from(err),
            }),
        }
    } else {
        // Standalone `.sock` without a `stay-session-lock-v1` `.lock` file: provenance is
        // unverified, so never delete unknown sockets (`#70`).
        Ok(ProbeStatus::NotFound)
    }
}

/// Read metadata from `<name>.lock` if present and carrying valid `stay-session-lock-v1` magic.
pub fn read_lock_metadata(dir: &Path, name: &str) -> Result<Option<LockMetadata>, RuntimeError> {
    let (_, lock_path) = session_paths(dir, name)?;
    let mut file = match OpenOptions::new()
        .read(true)
        .custom_flags(libc::O_NOFOLLOW | libc::O_CLOEXEC)
        .open(&lock_path)
    {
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
    if fs::symlink_metadata(dir).is_err() {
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

fn path_matches_regular_inode(path: &Path, dev: u64, ino: u64) -> bool {
    let expected_uid = geteuid().as_raw();
    match fs::symlink_metadata(path) {
        Ok(meta) => {
            !meta.file_type().is_symlink()
                && meta.is_file()
                && meta.uid() == expected_uid
                && meta.dev() == dev
                && meta.ino() == ino
        }
        Err(_) => false,
    }
}

fn path_matches_socket_inode(path: &Path, dev: u64, ino: u64) -> bool {
    let expected_uid = geteuid().as_raw();
    match fs::symlink_metadata(path) {
        Ok(meta) => {
            !meta.file_type().is_symlink()
                && meta.file_type().is_socket()
                && meta.uid() == expected_uid
                && meta.dev() == dev
                && meta.ino() == ino
        }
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
    fn rejects_non_0700_dirs_and_symlinks() {
        let base = make_temp_dir("perm");

        for bad_mode in [0o755, 0o770, 0o500, 0o711] {
            let d = base.join(format!("m{bad_mode:o}"));
            fs::create_dir(&d).unwrap();
            fs::set_permissions(&d, fs::Permissions::from_mode(bad_mode)).unwrap();
            assert!(
                matches!(
                    validate_runtime_dir(&d),
                    Err(RuntimeError::InsecureRuntimeDir { .. })
                ),
                "mode {:04o} must be rejected",
                bad_mode
            );
            // Restore 0700 so remove_dir_all succeeds
            let _ = fs::set_permissions(&d, fs::Permissions::from_mode(0o700));
        }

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
    fn preserves_unrelated_user_lock_files_and_validates_sockets() {
        let base = make_temp_dir("userf");
        let rt = base.join("rt");
        ensure_runtime_dir(&rt).unwrap();

        // #6: Unrelated user `.lock` file must NEVER be deleted by probe_session!
        let sample_lock = rt.join("sample.lock");
        fs::write(&sample_lock, b"example user data\n").unwrap();
        assert!(matches!(
            probe_session(&rt, "sample").unwrap(),
            ProbeStatus::NotFound
        ));
        assert!(sample_lock.exists(), "unrelated user .lock file was deleted!");
        assert_eq!(fs::read(&sample_lock).unwrap(), b"example user data\n");

        // acquire_session_lock must also refuse to clobber unrelated `.lock` file
        assert!(matches!(
            acquire_session_lock(&rt, "sample"),
            Err(RuntimeError::ForeignLockFile { .. })
        ));

        // #30: Socket symlink or non-0600 socket must be rejected without deleting/following
        let target_sock_dir = base.join("ext");
        ensure_runtime_dir(&target_sock_dir).unwrap();
        let real_sock = target_sock_dir.join("real.sock");
        let _listener = UnixListener::bind(&real_sock).unwrap();
        fs::set_permissions(&real_sock, fs::Permissions::from_mode(0o600)).unwrap();

        let sym_sock = rt.join("sym.sock");
        std::os::unix::fs::symlink(&real_sock, &sym_sock).unwrap();
        assert!(matches!(
            probe_session(&rt, "sym"),
            Err(RuntimeError::InsecureSocket { .. })
        ));
        assert!(fs::symlink_metadata(&sym_sock).is_ok());

        // Non-0600 socket rejected
        let wide_sock = rt.join("wide.sock");
        let _wide_listener = UnixListener::bind(&wide_sock).unwrap();
        fs::set_permissions(&wide_sock, fs::Permissions::from_mode(0o660)).unwrap();
        assert!(matches!(
            probe_session(&rt, "wide"),
            Err(RuntimeError::InsecureSocket { .. })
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
            session: "alpha".to_string(),
            daemon_pid: 1234,
            child_pgid: 1235,
            created_at: 1700000000,
            sock_dev: None,
            sock_ino: None,
        };
        lock.write_metadata(&meta).unwrap();
        assert_eq!(read_lock_metadata(&rt, "alpha").unwrap(), Some(meta));

        assert!(matches!(
            acquire_session_lock(&rt, "alpha"),
            Err(RuntimeError::AlreadyLocked { .. })
        ));

        assert!(matches!(
            probe_session(&rt, "alpha").unwrap(),
            ProbeStatus::StartingOrBusy
        ));
        assert!(lock.lock_path().exists());

        let listener = bind_session_socket(&mut lock).unwrap();
        let sock_mode = fs::metadata(lock.sock_path()).unwrap().mode() & 0o7777;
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

        let sock_path = lock.sock_path().to_path_buf();
        let lock_path = lock.lock_path().to_path_buf();
        drop(lock);
        assert!(sock_path.exists());
        assert!(lock_path.exists());

        assert!(matches!(
            probe_session(&rt, "alpha").unwrap(),
            ProbeStatus::CleanedStale
        ));
        assert!(!sock_path.exists());
        assert!(!lock_path.exists());

        let _ = fs::remove_dir_all(&dir);
    }

    #[test]
    fn foreign_socket_and_inode_provenance_protection() {
        let dir = make_temp_dir("prov111");
        let rt = dir.join("rt");
        ensure_runtime_dir(&rt).unwrap();

        // 1. Foreign 0600 socket without any .lock -> bind_session_socket MUST refuse & keep socket
        let foreign_sock = rt.join("own.sock");
        let _foreign_l = UnixListener::bind(&foreign_sock).unwrap();
        fs::set_permissions(&foreign_sock, fs::Permissions::from_mode(0o600)).unwrap();
        drop(_foreign_l); // closed, ECONNREFUSED
        let foreign_meta = fs::symlink_metadata(&foreign_sock).unwrap();

        let mut lock = acquire_session_lock(&rt, "own").unwrap();
        assert!(matches!(
            bind_session_socket(&mut lock),
            Err(RuntimeError::InsecureSocket { .. })
        ));
        lock.cleanup_files();

        assert!(!rt.join("own.lock").exists(), "newly created lock must be rolled back");
        let after = fs::symlink_metadata(&foreign_sock).unwrap();
        assert_eq!((after.dev(), after.ino()), (foreign_meta.dev(), foreign_meta.ino()));

        // 2. Real stay lock + bound socket dropped (simulated SIGKILL) -> direct adopt & rebind succeeds
        let mut s1 = acquire_session_lock(&rt, "reclaim").unwrap();
        let l1 = bind_session_socket(&mut s1).unwrap();
        let old_sock_inode = s1.sock_inode().unwrap();
        let lock_txt = fs::read_to_string(s1.lock_path()).unwrap();
        assert_eq!(
            LockMetadata::parse_stay_lock_sock_inode(&lock_txt, "reclaim"),
            Some(old_sock_inode)
        );
        drop(l1);
        drop(s1);

        let mut s2 = acquire_session_lock(&rt, "reclaim").unwrap();
        let l2 = bind_session_socket(&mut s2).unwrap();
        let new_sock_inode = s2.sock_inode().unwrap();
        drop(l2);

        // 3. Replace stay's stale .sock with a foreign 0600 socket -> neither probe nor bind deletes foreign!
        let sock_path = s2.sock_path().to_path_buf();
        let lock_path = s2.lock_path().to_path_buf();
        drop(s2);
        let moved = rt.join("reclaim.old.sock");
        fs::rename(&sock_path, &moved).unwrap();
        let fl = UnixListener::bind(&sock_path).unwrap();
        fs::set_permissions(&sock_path, fs::Permissions::from_mode(0o600)).unwrap();
        drop(fl);
        let repl_meta = fs::symlink_metadata(&sock_path).unwrap();
        assert_ne!((repl_meta.dev(), repl_meta.ino()), new_sock_inode);

        assert!(matches!(
            probe_session(&rt, "reclaim").unwrap(),
            ProbeStatus::CleanedStale
        ));
        assert!(!lock_path.exists(), "stale stay lock should be cleaned");
        let repl_after = fs::symlink_metadata(&sock_path).unwrap();
        assert_eq!((repl_after.dev(), repl_after.ino()), (repl_meta.dev(), repl_meta.ino()));

        let _ = fs::remove_dir_all(&dir);
    }
}
