//! Command-line interface parsing, detach key specification, scrollback budget parsing,
//! and nested session guard.

use std::os::fd::RawFd;
use std::path::PathBuf;

use clap::{Args, Parser, Subcommand};
use stay_vt::ScrollbackLimit;

pub const DEFAULT_SCROLLBACK_LINES: usize = 10_000;
pub const DEFAULT_DETACH_KEY: &str = "ctrl-\\";

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum DetachKey {
    /// No detach key interception; 100% raw passthrough.
    None,
    /// Single control byte plus base Unicode codepoint (for Kitty keyboard protocol matching).
    Ctrl { byte: u8, codepoint: u32 },
}

impl Default for DetachKey {
    fn default() -> Self {
        Self::Ctrl {
            byte: 0x1c,
            codepoint: '\\' as u32,
        }
    }
}

impl DetachKey {
    /// Parse `--detach-key` / `STAY_DETACH_KEY`.
    /// Supports `ctrl-a`..`ctrl-z`, `ctrl-\`, `ctrl-]`, `ctrl-^`, `ctrl-_`, `ctrl-@`,
    /// `^X` shorthand, and `none`/`off`.
    pub fn parse(input: &str) -> Result<Self, String> {
        let s = input.trim();
        let lower = s.to_ascii_lowercase();
        if lower == "none" || lower == "off" {
            return Ok(Self::None);
        }

        let key_part = if let Some(rest) = lower.strip_prefix("ctrl-") {
            rest
        } else if let Some(rest) = lower.strip_prefix("ctrl+") {
            rest
        } else if let Some(rest) = lower.strip_prefix('^') {
            rest
        } else {
            return Err(format!(
                "invalid detach key '{input}'; expected e.g. 'ctrl-\\', 'ctrl-a'..'ctrl-z', 'ctrl-]', '^\\', or 'none'"
            ));
        };

        let mut chars = key_part.chars();
        let Some(ch) = chars.next() else {
            return Err(format!("invalid detach key '{input}': missing key character"));
        };
        if chars.next().is_some() {
            return Err(format!(
                "invalid detach key '{input}': expected single character after ctrl-/^"
            ));
        }

        match ch {
            'a'..='z' => {
                let byte = (ch as u8) - b'a' + 1;
                Ok(Self::Ctrl {
                    byte,
                    codepoint: ch as u32,
                })
            }
            '\\' => Ok(Self::Ctrl {
                byte: 0x1c,
                codepoint: '\\' as u32,
            }),
            ']' => Ok(Self::Ctrl {
                byte: 0x1d,
                codepoint: ']' as u32,
            }),
            '^' => Ok(Self::Ctrl {
                byte: 0x1e,
                codepoint: '^' as u32,
            }),
            '_' => Ok(Self::Ctrl {
                byte: 0x1f,
                codepoint: '_' as u32,
            }),
            '@' => Ok(Self::Ctrl {
                byte: 0x00,
                codepoint: '@' as u32,
            }),
            _ => Err(format!(
                "unsupported detach key '{input}'; supported keys: ctrl-a..ctrl-z, ctrl-\\, ctrl-], ctrl-^, ctrl-_, ctrl-@, none"
            )),
        }
    }
}

/// Parse byte-size strings such as `512K`, `2MiB`, `10M`, `1G`, `65536`.
pub fn parse_byte_size(input: &str) -> Result<usize, String> {
    let s = input.trim();
    if s.is_empty() {
        return Err("scrollback byte size cannot be empty".to_string());
    }
    let split_idx = s
        .find(|c: char| !c.is_ascii_digit())
        .unwrap_or(s.len());
    let num_str = &s[..split_idx];
    let unit_str = s[split_idx..].trim().to_ascii_lowercase();

    if num_str.is_empty() {
        return Err(format!("invalid byte size '{input}': missing number"));
    }
    let value: usize = num_str
        .parse()
        .map_err(|_| format!("invalid byte size '{input}': number out of range"))?;

    let mult: usize = match unit_str.as_str() {
        "" | "b" => 1,
        "k" | "kib" => 1024,
        "kb" => 1000,
        "m" | "mib" => 1024 * 1024,
        "mb" => 1000 * 1000,
        "g" | "gib" => 1024 * 1024 * 1024,
        "gb" => 1000 * 1000 * 1000,
        _ => {
            return Err(format!(
                "invalid byte size suffix '{unit_str}' in '{input}'; supported: B, K/KiB/KB, M/MiB/MB, G/GiB/GB"
            ));
        }
    };

    let bytes = value
        .checked_mul(mult)
        .ok_or_else(|| format!("byte size '{input}' overflows usize"))?;
    if bytes == 0 {
        return Err("scrollback byte size must be greater than 0".to_string());
    }
    Ok(bytes)
}

/// Parse internal `--daemon-scrollback` wire format (`lines:<N>` or `bytes:<N>`).
pub fn parse_daemon_scrollback(spec: &str) -> Result<ScrollbackLimit, String> {
    if let Some(rest) = spec.strip_prefix("lines:") {
        let n = rest
            .parse::<usize>()
            .map_err(|_| format!("invalid daemon scrollback lines '{spec}'"))?;
        Ok(ScrollbackLimit::Lines(n))
    } else if let Some(rest) = spec.strip_prefix("bytes:") {
        let b = rest
            .parse::<usize>()
            .map_err(|_| format!("invalid daemon scrollback bytes '{spec}'"))?;
        Ok(ScrollbackLimit::Bytes(b))
    } else {
        Err(format!("invalid daemon scrollback spec '{spec}'"))
    }
}

/// Resolve effective scrollback limit from mutually exclusive `--scrollback-lines` / `--scrollback-bytes`.
pub fn resolve_scrollback(
    lines: Option<usize>,
    bytes: Option<&str>,
) -> Result<ScrollbackLimit, String> {
    match (lines, bytes) {
        (Some(_), Some(_)) => {
            Err("--scrollback-lines and --scrollback-bytes cannot be used together".to_string())
        }
        (None, Some(b)) => Ok(ScrollbackLimit::Bytes(parse_byte_size(b)?)),
        (Some(n), None) => Ok(ScrollbackLimit::Lines(n)),
        (None, None) => Ok(ScrollbackLimit::Lines(DEFAULT_SCROLLBACK_LINES)),
    }
}

/// Enforce ADR-004 nested session policy:
/// - `STAY_SESSION == target_name` is ALWAYS forbidden (even with `--allow-nested`).
/// - `STAY_SESSION == other_name` requires explicit `--allow-nested`.
pub fn check_nested_session(
    target_name: &str,
    current_session: Option<&str>,
    allow_nested: bool,
) -> Result<(), String> {
    let Some(current) = current_session.filter(|s| !s.is_empty()) else {
        return Ok(());
    };
    if current == target_name {
        return Err(format!(
            "refusing recursive self-attach to active session '{target_name}' (STAY_SESSION={current})"
        ));
    }
    if !allow_nested {
        return Err(format!(
            "already inside stay session '{current}'; pass --allow-nested to attach to '{target_name}'"
        ));
    }
    Ok(())
}

#[derive(Parser, Debug)]
#[command(
    name = "stay",
    version,
    about = "Lightweight transparent terminal session persistence tool",
    subcommand_precedence_over_arg = true
)]
pub struct Cli {
    /// Detach hotkey (e.g. 'ctrl-\\', 'ctrl-a', '^]', 'none')
    #[arg(short = 'd', long = "detach-key", global = true, env = "STAY_DETACH_KEY")]
    pub detach_key: Option<String>,

    /// Maximum scrollback history in lines (default: 10000)
    #[arg(
        long = "scrollback-lines",
        global = true,
        env = "STAY_SCROLLBACK_LINES",
        conflicts_with = "scrollback_bytes"
    )]
    pub scrollback_lines: Option<usize>,

    /// Maximum scrollback history in bytes (e.g. 512K, 4MiB, 16M)
    #[arg(
        long = "scrollback-bytes",
        global = true,
        env = "STAY_SCROLLBACK_BYTES",
        conflicts_with = "scrollback_lines"
    )]
    pub scrollback_bytes: Option<String>,

    /// Directory for session sockets and locks
    #[arg(long = "runtime-dir", global = true, env = "STAY_RUNTIME_DIR")]
    pub runtime_dir: Option<PathBuf>,

    /// Allow attaching to a different stay session from within an existing stay session
    #[arg(long = "allow-nested", global = true)]
    pub allow_nested: bool,

    #[command(subcommand)]
    pub command: Option<StayCommand>,

    /// Session name to create or attach
    #[arg(value_name = "NAME")]
    pub session: Option<String>,

    /// Command and arguments to run in a new session (after `--`)
    #[arg(last = true, value_name = "CMD")]
    pub exec_cmd: Vec<String>,
}

#[derive(Subcommand, Debug)]
pub enum StayCommand {
    /// Strictly create a new session (fails if session already exists)
    New(NewArgs),

    /// Strictly attach to an existing session (fails if session does not exist)
    Attach(AttachArgs),

    /// List active sessions and clean stale sockets
    #[command(visible_alias = "ls")]
    List,

    /// Detach the active client from a session (defaults to $STAY_SESSION)
    Detach(DetachArgs),

    /// Terminate a session and its process group
    Kill(KillArgs),

    /// Internal per-session daemon entrypoint
    #[command(name = "__daemon", hide = true)]
    Daemon(DaemonArgs),
}

#[derive(Args, Debug)]
pub struct NewArgs {
    /// Name of the new session
    pub name: String,

    /// Command and arguments to execute (after `--`)
    #[arg(last = true, value_name = "CMD")]
    pub cmd: Vec<String>,
}

#[derive(Args, Debug)]
pub struct AttachArgs {
    /// Name of the existing session
    pub name: String,
}

#[derive(Args, Debug)]
pub struct DetachArgs {
    /// Name of the session to detach (defaults to $STAY_SESSION)
    pub name: Option<String>,
}

#[derive(Args, Debug)]
pub struct KillArgs {
    /// Immediately send SIGKILL to the session process group without grace period
    #[arg(short = 'f', long = "force")]
    pub force: bool,

    /// Name of the session to terminate
    pub name: String,
}

#[derive(Args, Debug)]
pub struct DaemonArgs {
    #[arg(long = "name")]
    pub name: String,

    #[arg(long = "cols", default_value_t = 80)]
    pub cols: u16,

    #[arg(long = "rows", default_value_t = 24)]
    pub rows: u16,

    #[arg(long = "pixel-w", default_value_t = 0)]
    pub pixel_w: u16,

    #[arg(long = "pixel-h", default_value_t = 0)]
    pub pixel_h: u16,

    #[arg(long = "readiness-fd")]
    pub readiness_fd: Option<RawFd>,

    #[arg(long = "daemon-scrollback", default_value = "lines:10000")]
    pub daemon_scrollback: String,

    #[arg(last = true)]
    pub cmd: Vec<String>,
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn parse_detach_key_variants() {
        assert_eq!(
            DetachKey::parse("ctrl-\\").unwrap(),
            DetachKey::Ctrl {
                byte: 0x1c,
                codepoint: '\\' as u32
            }
        );
        assert_eq!(
            DetachKey::parse("^\\").unwrap(),
            DetachKey::Ctrl {
                byte: 0x1c,
                codepoint: '\\' as u32
            }
        );
        assert_eq!(
            DetachKey::parse("CTRL-A").unwrap(),
            DetachKey::Ctrl {
                byte: 0x01,
                codepoint: 'a' as u32
            }
        );
        assert_eq!(
            DetachKey::parse("^z").unwrap(),
            DetachKey::Ctrl {
                byte: 0x1a,
                codepoint: 'z' as u32
            }
        );
        assert_eq!(
            DetachKey::parse("ctrl-]").unwrap(),
            DetachKey::Ctrl {
                byte: 0x1d,
                codepoint: ']' as u32
            }
        );
        assert_eq!(
            DetachKey::parse("ctrl-^").unwrap(),
            DetachKey::Ctrl {
                byte: 0x1e,
                codepoint: '^' as u32
            }
        );
        assert_eq!(
            DetachKey::parse("ctrl-_").unwrap(),
            DetachKey::Ctrl {
                byte: 0x1f,
                codepoint: '_' as u32
            }
        );
        assert_eq!(DetachKey::parse("none").unwrap(), DetachKey::None);
        assert_eq!(DetachKey::parse("OFF").unwrap(), DetachKey::None);
        assert!(DetachKey::parse("alt-a").is_err());
        assert!(DetachKey::parse("ctrl-ab").is_err());
        assert!(DetachKey::parse("").is_err());
    }

    #[test]
    fn parse_scrollback_byte_sizes() {
        assert_eq!(parse_byte_size("512K").unwrap(), 512 * 1024);
        assert_eq!(parse_byte_size("512KiB").unwrap(), 512 * 1024);
        assert_eq!(parse_byte_size("2M").unwrap(), 2 * 1024 * 1024);
        assert_eq!(parse_byte_size("2MiB").unwrap(), 2 * 1024 * 1024);
        assert_eq!(parse_byte_size("1G").unwrap(), 1024 * 1024 * 1024);
        assert_eq!(parse_byte_size("4096").unwrap(), 4096);
        assert!(parse_byte_size("0").is_err());
        assert!(parse_byte_size("10T").is_err());
        assert!(parse_byte_size("abc").is_err());
    }

    #[test]
    fn nested_session_protection() {
        // Not inside stay -> always allowed
        assert!(check_nested_session("work", None, false).is_ok());
        // Recursive self-attach -> ALWAYS forbidden even with --allow-nested
        assert!(check_nested_session("work", Some("work"), false).is_err());
        assert!(check_nested_session("work", Some("work"), true).is_err());
        // Cross-session nesting -> forbidden by default, allowed with --allow-nested
        assert!(check_nested_session("other", Some("work"), false).is_err());
        assert!(check_nested_session("other", Some("work"), true).is_ok());
    }

    #[test]
    fn clap_parses_all_cli_forms() {
        let cli = Cli::try_parse_from(["stay", "work"]).unwrap();
        assert!(cli.command.is_none());
        assert_eq!(cli.session.as_deref(), Some("work"));
        assert!(cli.exec_cmd.is_empty());

        let cli = Cli::try_parse_from(["stay", "work", "--", "vim", "-u", "NONE"]).unwrap();
        assert_eq!(cli.session.as_deref(), Some("work"));
        assert_eq!(cli.exec_cmd, vec!["vim", "-u", "NONE"]);

        let cli = Cli::try_parse_from(["stay", "new", "list", "--", "bash", "-i"]).unwrap();
        match cli.command {
            Some(StayCommand::New(args)) => {
                assert_eq!(args.name, "list");
                assert_eq!(args.cmd, vec!["bash", "-i"]);
            }
            other => panic!("unexpected command: {other:?}"),
        }

        let cli = Cli::try_parse_from(["stay", "--runtime-dir", "/tmp/x", "ls"]).unwrap();
        assert_eq!(cli.runtime_dir, Some(PathBuf::from("/tmp/x")));
        assert!(matches!(cli.command, Some(StayCommand::List)));

        let cli = Cli::try_parse_from(["stay", "kill", "-f", "work"]).unwrap();
        match cli.command {
            Some(StayCommand::Kill(args)) => {
                assert!(args.force);
                assert_eq!(args.name, "work");
            }
            other => panic!("unexpected command: {other:?}"),
        }

        let cli = Cli::try_parse_from(["stay", "detach"]).unwrap();
        match cli.command {
            Some(StayCommand::Detach(args)) => assert!(args.name.is_none()),
            other => panic!("unexpected command: {other:?}"),
        }

        let cli = Cli::try_parse_from([
            "stay",
            "--scrollback-bytes",
            "2MiB",
            "-d",
            "none",
            "work",
        ])
        .unwrap();
        assert_eq!(cli.scrollback_bytes.as_deref(), Some("2MiB"));
        assert_eq!(cli.detach_key.as_deref(), Some("none"));
        assert_eq!(cli.session.as_deref(), Some("work"));

        // Mutually exclusive scrollback flags must fail
        assert!(Cli::try_parse_from([
            "stay",
            "--scrollback-lines",
            "1000",
            "--scrollback-bytes",
            "1M",
            "work"
        ])
        .is_err());
    }
}
