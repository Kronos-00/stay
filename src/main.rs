use std::process::ExitCode;

use clap::{CommandFactory, Parser};
use stay::cli::{self, Cli, DetachKey, StayCommand, DEFAULT_DETACH_KEY};
use stay::client;
use stay::daemon::{self, DaemonConfig};
use stay::runtime;

fn main() -> ExitCode {
    let cli = Cli::parse();
    let code = match run(cli) {
        Ok(c) => c,
        Err(msg) => {
            eprintln!("stay: {msg}");
            1
        }
    };
    ExitCode::from(u8::try_from(code.clamp(0, 255)).unwrap_or(1))
}

fn run(cli: Cli) -> Result<i32, String> {
    let runtime_dir = runtime::resolve_runtime_dir(cli.runtime_dir.as_deref());

    if cli.command.is_some() && (cli.session.is_some() || !cli.exec_cmd.is_empty()) {
        return Err("cannot combine a subcommand with positional session arguments".to_string());
    }

    if let Some(StayCommand::Daemon(args)) = cli.command {
        let scrollback = cli::parse_daemon_scrollback(&args.daemon_scrollback)?;
        // `#10`/`#72`: Only `__daemon` (a freshly exec'd process) takes exclusive ownership
        // of the inherited `--readiness-fd` after validating FIFO/writable/FD_CLOEXEC.
        let readiness_fd = match args.readiness_fd {
            Some(raw) => Some(
                unsafe { daemon::take_inherited_readiness_fd(raw) }.map_err(|e| e.to_string())?,
            ),
            None => None,
        };
        let cfg = DaemonConfig {
            runtime_dir,
            name: args.name,
            cols: args.cols,
            rows: args.rows,
            pixel_w: args.pixel_w,
            pixel_h: args.pixel_h,
            scrollback,
            command: args.cmd,
            readiness_fd,
        };
        return Ok(daemon::run_daemon(cfg));
    }

    let scrollback = cli::resolve_scrollback(
        cli.scrollback_lines,
        cli.scrollback_bytes.as_deref(),
    )?;
    let detach_key = DetachKey::parse(
        cli.detach_key
            .as_deref()
            .unwrap_or(DEFAULT_DETACH_KEY),
    )?;

    match cli.command {
        Some(StayCommand::Daemon(_)) => unreachable!(),
        Some(StayCommand::List) => client::cmd_list(&runtime_dir).map_err(|e| e.to_string()),
        Some(StayCommand::New(args)) => client::cmd_new(
            &runtime_dir,
            &args.name,
            &args.cmd,
            scrollback,
            detach_key,
            cli.allow_nested,
        )
        .map_err(|e| e.to_string()),
        Some(StayCommand::Attach(args)) => {
            client::cmd_attach(&runtime_dir, &args.name, detach_key, cli.allow_nested)
                .map_err(|e| e.to_string())
        }
        Some(StayCommand::Detach(args)) => {
            client::cmd_detach(&runtime_dir, args.name.as_deref()).map_err(|e| e.to_string())
        }
        Some(StayCommand::Kill(args)) => {
            client::cmd_kill(&runtime_dir, &args.name, args.force).map_err(|e| e.to_string())
        }
        None => match cli.session {
            Some(name) => client::cmd_create_or_attach(
                &runtime_dir,
                &name,
                &cli.exec_cmd,
                scrollback,
                detach_key,
                cli.allow_nested,
            )
            .map_err(|e| e.to_string()),
            None => {
                let mut cmd = Cli::command();
                let _ = cmd.print_help();
                println!();
                Ok(2)
            }
        },
    }
}
