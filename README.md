# `stay`

A lightweight, transparent Linux/WSL2 terminal session persistence CLI written in Rust.

`stay` decouples the lifecycle of your shell or TUI process from your terminal window or SSH connection—giving you true process reconnection, bounded in-memory scrollback pushed directly into your outer terminal's native scrollback buffer, and accurate terminal state restoration—without turning your terminal into a multiplexer.

## Design Principles

- **Persistence**: Close your terminal window, disconnect SSH, or kill the client—your background process keeps running indefinitely (no idle timeout).
- **Transparency**: Native mouse wheel scrolling, native scrollbar, native text selection/double-click/copy-paste, original `$TERM` and shell environment, full TrueColor/Unicode/CJK/Emoji and TUI mouse support. No status bar, no Copy Mode, no prefix keybinding layer.
- **Correctness**: Backed by a headless `alacritty_terminal` shadow VT engine (`crates/stay-vt`), restoring Primary scrollback + viewport, Alternate Screen, cursor, SGR/OSC 8 attributes, mouse/paste/focus/Kitty modes, and reflowed wrapped lines over an atomic snapshot cutover without dropping, duplicating, or reordering live output within buffer bounds.
- **Minimalism**: One focused job—session persistence—with one isolated OS daemon process per session so a fault in one session never affects another.

## How `stay` Compares

| Aspect | `stay` | `tmux` / GNU `screen` | Raw byte replay (e.g. `atch`) | VS Code Persistent Terminals |
|---|---|---|---|---|
| Native terminal scrollback & mouse selection | Yes (scrollback restored into outer terminal buffer) | No (requires Copy Mode / Shift override) | Partial (raw bytes break on TUI/CR/resize) | Yes (VS Code only) |
| Full terminal state restoration (Alt Screen, `\r` bars, mouse, reflow) | Yes (headless `alacritty_terminal` VT) | Yes (internal VT) | No (corrupts TUI / progress bars) | Yes (`@xterm/headless`) |
| Standalone across Windows Terminal, VS Code, SSH, Alacritty, xterm | Yes | Yes | Yes | No (IDE-coupled) |
| Idle disconnect timeout | Never | Never | Never | Configurable / IDE-bound |
| Fault isolation | One OS daemon per session | Single server process for all sessions | Per-session | Shared pty-host |
| Panes, windows, status bar, keybinding layers | Intentionally excluded | Included | Excluded | IDE UI |

## Build & Install

Requires Rust 1.85+ on Linux / WSL2:

```bash
cargo build --release
sudo install -m 0755 target/release/stay /usr/local/bin/stay
```

## Usage

### Everyday Workflow

```bash
# Create session "work" with your default $SHELL, or attach (Takeover) if it already exists
stay work

# Create a new session running a specific command (errors if "build" already exists)
stay build -- cargo watch -x test

# List active sessions (automatically cleans stale sockets)
stay list    # or: stay ls

# Detach from the active session without stopping it:
#   - Press Ctrl-\ (default detach key), OR
#   - Run from inside the session (reads $STAY_SESSION):
stay detach
#   - Or remotely from another terminal:
stay detach work

# Gracefully terminate a session and its process group (SIGHUP + SIGTERM + SIGCONT -> 4s -> SIGKILL)
stay kill work

# Immediately force-kill a session process group (SIGKILL)
stay kill -f work
```

### Additional Commands

```bash
# Strictly create a new session (fails if already exists; also supports reserved names like "list")
stay new work
stay new list -- /bin/bash

# Strictly attach to an existing session (fails if it does not exist)
stay attach work
```

### Takeover Semantics

Attaching to a session that already has an active client performs an automatic graceful **Takeover**: the previous client is cleanly notified, restores its outer terminal modes, and exits with status `0`, while the new client atomically receives the restored snapshot and live stream without interrupting the running process.

## Options & Environment Variables

| Flag | Environment Variable | Default | Description |
|---|---|---|---|
| `-d, --detach-key <KEY>` | `STAY_DETACH_KEY` | `ctrl-\` | Single detach hotkey (`ctrl-a`..`ctrl-z`, `ctrl-\`, `ctrl-]`, `ctrl-^`, `ctrl-_`, `ctrl-@`, `^X`, or `none`/`off` to disable interception completely). Also matches Kitty keyboard CSI-u encoding when active. |
| `--scrollback-lines <N>` | `STAY_SCROLLBACK_LINES` | `10000` | Maximum in-memory scrollback history in lines (mutually exclusive with `--scrollback-bytes`). |
| `--scrollback-bytes <SIZE>` | `STAY_SCROLLBACK_BYTES` | — | Approximate in-memory scrollback budget (`B`, `K`/`KiB`/`KB`, `M`/`MiB`/`MB`, `G`/`GiB`/`GB`), dynamically converted to lines per terminal width (`cols * 24 + 32` bytes/row). |
| `--runtime-dir <DIR>` | `STAY_RUNTIME_DIR` | see below | Directory storing `<name>.sock` (`0600`) and `<name>.lock` (`0600`). Must be owned by the current user with `0700` permissions. |
| `--allow-nested` | — | `false` | Permit attaching to a *different* session from within an existing `stay` session. Recursive self-attach (`STAY_SESSION == <name>`) is always forbidden. |

Inside a hosted session, `stay` preserves your outer environment (`$TERM`, `$COLORTERM`, `$LANG`, `$LC_*`, `$SHELL`, `$PATH`, original `umask`, etc.) and injects `STAY_SESSION=<name>` along with `STAY_RUNTIME_DIR=<canonical runtime dir>` so `stay detach` works from inside sessions even when started with a custom `--runtime-dir`.

### Socket Directory Resolution Order

To prevent `systemd-logind` from destroying sockets in `/run/user/<uid>` when `Linger=no`, `stay` resolves the runtime directory in this order:

1. `--runtime-dir <DIR>`
2. `$STAY_RUNTIME_DIR`
3. `$XDG_STATE_HOME/stay` (if `$XDG_STATE_HOME` is an absolute path)
4. `$HOME/.local/state/stay`
5. `<passwd home>/.local/state/stay` (via `getpwuid_r`)
6. `/tmp/stay-<uid>`

## Architecture Overview

- **`crates/stay-vt`**: Pure library crate wrapping `alacritty_terminal 0.26.0` (`default-features = false`) with a `vte::ansi::Handler` sidecar (`ShadowHandler`), bounded trailing parser-state tracking (`64 KiB` cap for incomplete UTF-8/control sequences across reconnect, emitting harmless dummy openers when discarding overlong unclosed OSC/DCS/APC/PM/SOS strings), bounded iterative `?2026` synchronized-output buffering (`1 MiB` cap), Primary + Alternate Screen ANSI snapshot serializer (bounded by configured scrollback and dimension/cell caps), and outer-terminal detach cleanup generator.
- **`stay` binary crate**:
  - `src/runtime.rs`: Persistent runtime directory resolution, strict `0700` dir / `0600` non-symlink `S_ISSOCK` validation, `stay-session-lock-v1` magic, `flock(LOCK_EX | LOCK_NB)` arbitration, same-directory hidden hardlink provenance anchors (`.stay-ref-*`) with joint `(st_dev, st_ino)` verification (preventing `unlink`+rebind inode-reuse deletion of foreign sockets), and non-blocking timed Unix socket connect.
  - `src/proto.rs`: Length-prefixed binary IPC framing (`u32 LE len + u8 tag + payload`, 32 MiB single-frame cap, 256 KiB chunked snapshot streaming, deadline-bounded control I/O) with bounded 4 MiB slow-client backpressure isolation.
  - `src/pty.rs`: Linux PTY, `termios`, original `umask` restoration, process-group signaling, and `OwnedFd`-backed RAII `TerminalGuard` on `rustix` + `rustix-openpty`.
  - `src/daemon.rs`: Per-session isolated `stay __daemon` process with single-threaded `polling` event loop, atomic snapshot cutover (`drain PTY -> shadow resize -> chunked Snapshot+ModeState -> LiveStreaming -> TIOCSWINSZ`), end-to-end input backpressure, whole-PGID termination tracking, initial-attach grace hold for short-lived commands, and detached-only `Event::PtyWrite` query replies.
  - `src/cli.rs` & `src/client.rs`: `clap` CLI, transparent input passthrough with optional detach key filter, split termination/`SIGWINCH` self-pipes, interruptible outer stdout writes with explicit hard-error reporting, and `termios`-first bounded outer terminal restoration.

## Non-Goals (Explicitly Excluded)

To keep `stay` transparent, reliable, and minimal, the following multiplexer features are intentionally **not** included:

- Split panes, multiple windows, or layout management
- Status bars, borders, or chrome overlays
- Custom scrollback/copy-mode UI or custom mouse/clipboard systems
- Complex prefix keybinding layers, themes, or plugin systems
- On-disk output logging, multi-user session sharing, GUI, or reboot recovery

## License

This project is licensed under the MIT License. See [LICENSE](LICENSE) for details.
