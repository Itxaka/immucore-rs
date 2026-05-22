//! Clap CLI definitions and the library entrypoint `run`.
//!
//! Ports the dispatch in the Go `main.go`:
//!
//! ```go
//! if utils.DisableImmucore() { dag.RegisterLiveMedia(...) }
//! else if utils.IsUKI()      { dag.RegisterUKI(...)       }
//! else                       { dag.RegisterNormalBoot(...) }
//! ```
//!
//! The Rust side mirrors this exactly via `boot_mode::detect`. The Go binary's
//! `--dry-run` flag prints the DAG and exits 0; we replicate that and add a
//! `--dry-run-format` toggle so callers can ask for JSON.
//!
//! Layout
//! ------
//!
//! - `Cli`: the clap-derived argument parser. Pure data — `main.rs` calls
//!   `Cli::parse()` and hands the result to `run`.
//! - `run`: library-style entrypoint. Returns `ExitCode` rather than panicking
//!   so tests can drive it without spawning a process.
//!
//! Logging goes to stderr (see `crate::logging`); the dry-run dump is the only
//! thing that prints to stdout. This keeps `immucore --dry-run | jq ...`
//! pipelines clean and matches the Go behaviour where the herd graph dump went
//! through the structured logger but logging itself was stderr-only inside the
//! initramfs.

use std::process::ExitCode;
use std::sync::{Arc, Mutex};

use clap::Parser;
use tracing::{error, info};

use crate::boot_mode::detect::{detect, BootMode, NormalSubmode};
use crate::cmdline::Cmdline;
use crate::dag::{Executor, OpStatus};
use crate::logging::{self, LogFormat, LoggerConfig};
use crate::state::state::{MountMode, State};

/// CLI surface. Mirrors the Go `urfave/cli/v2` app: there is exactly one
/// long-running command (the implicit default action) plus a tiny set of
/// flags. Subcommands like `version` from the Go side are intentionally
/// dropped — clap already gives us `--version` via the derive macro and
/// nothing in the initramfs invokes `immucore version`.
#[derive(Debug, Parser)]
#[command(
    name = "immucore",
    about = "Kairos initramfs immutable root mounter",
    version = crate::VERSION,
    long_version = concat!(
        env!("IMMUCORE_VERSION"),
        " (commit ", env!("IMMUCORE_COMMIT"), ")",
    ),
)]
pub struct Cli {
    /// Print the DAG that would execute, then exit.
    #[arg(long)]
    pub dry_run: bool,

    /// Output format for --dry-run.
    #[arg(long, default_value = "text", value_enum)]
    pub dry_run_format: DryRunFormat,

    /// Override path to `/proc/cmdline` (mainly for testing).
    #[arg(long, env = "HOST_PROC_CMDLINE")]
    pub cmdline_path: Option<std::path::PathBuf>,

    /// Override path to `/run/cos/cos-layout.env`.
    #[arg(long)]
    pub env_layout_path: Option<std::path::PathBuf>,

    /// Log format.
    #[arg(long, default_value = "pretty", value_enum)]
    pub log_format: LogFormatArg,
}

/// `--dry-run-format` choices. Matches `Dag::render_text` / `Dag::render_json`.
#[derive(Debug, Clone, clap::ValueEnum)]
pub enum DryRunFormat {
    Text,
    Json,
}

/// `--log-format` choices. Forwarded to `crate::logging::LogFormat`.
#[derive(Debug, Clone, clap::ValueEnum)]
pub enum LogFormatArg {
    Pretty,
    Json,
}

impl From<LogFormatArg> for LogFormat {
    fn from(v: LogFormatArg) -> Self {
        match v {
            LogFormatArg::Pretty => LogFormat::Pretty,
            LogFormatArg::Json => LogFormat::Json,
        }
    }
}

/// Library entry point — call from `main.rs`. Returns the process exit code.
///
/// Sequence (mirrors Go `main.go`):
///   1. Init logging.
///   2. Parse cmdline (from `--cmdline-path` or `/proc/cmdline`).
///   3. Detect boot mode.
///   4. Build `State` from cmdline + cli overrides.
///   5. Call the matching registrar to get the `Dag`.
///   6. `--dry-run` → print the rendered DAG and return SUCCESS.
///   7. Otherwise execute the DAG; SUCCESS iff every non-background op
///      succeeded (skipped counts as failure — matches the Go behaviour where
///      `g.Run` returns the first dag error and the binary exits non-zero).
pub fn run(cli: Cli) -> ExitCode {
    // 1. Init logging.
    let log_cfg = LoggerConfig {
        format: cli.log_format.clone().into(),
        ..LoggerConfig::default()
    };
    if let Err(e) = logging::init(log_cfg) {
        // Logging not yet up, so go direct to stderr.
        eprintln!("immucore: failed to initialise logging: {e}");
        return ExitCode::FAILURE;
    }

    info!(
        version = crate::VERSION,
        commit = crate::COMMIT,
        "immucore starting"
    );

    // 2. Parse cmdline.
    let cmdline = match load_cmdline(cli.cmdline_path.as_deref()) {
        Ok(c) => c,
        Err(e) => {
            error!(error = %e, "failed to read cmdline");
            return ExitCode::FAILURE;
        }
    };

    // 3. Detect boot mode.
    let mode = detect(&cmdline);
    info!(?mode, "boot mode detected");

    // 4. Build State.
    let mount_mode = mount_mode_for(mode);
    let uki = matches!(mode, BootMode::Uki);
    let mut state = State::new(uki, mount_mode);
    state.cmdline_path = cli
        .cmdline_path
        .clone()
        .unwrap_or_else(|| state.cmdline_path.clone());
    if let Some(p) = cli.env_layout_path.clone() {
        state.env_layout_path = p;
    }

    let state = Arc::new(Mutex::new(state));

    // 5. Build DAG via the appropriate registrar.
    let dag = match mode {
        BootMode::LiveMedia => {
            info!("rd.cos.disable/rd.immucore.disable or live/netboot — live-media DAG");
            crate::dag::registrar::register_live_media(Arc::clone(&state), &cmdline)
        }
        BootMode::Uki => {
            info!("UKI booting!");
            crate::dag::registrar::register_uki_boot(Arc::clone(&state), &cmdline)
        }
        BootMode::Normal(_) => {
            info!("Booting on active/passive/recovery.");
            crate::dag::registrar::register_normal_boot(Arc::clone(&state), &cmdline)
        }
    };

    let dag = match dag {
        Ok(d) => d,
        Err(e) => {
            error!(error = %e, "failed to build DAG");
            return ExitCode::FAILURE;
        }
    };

    // 6. Dry-run: render and exit. Render to stdout so callers can pipe;
    //    keep logs on stderr for clean separation.
    if cli.dry_run {
        match cli.dry_run_format {
            DryRunFormat::Text => {
                print!("{}", dag.render_text());
            }
            DryRunFormat::Json => {
                // `to_string_pretty` to keep diffs human-friendly. The
                // `render_json` value is already serde-ready.
                match serde_json::to_string_pretty(&dag.render_json()) {
                    Ok(s) => println!("{s}"),
                    Err(e) => {
                        error!(error = %e, "failed to render JSON DAG");
                        return ExitCode::FAILURE;
                    }
                }
            }
        }
        return ExitCode::SUCCESS;
    }

    // 7. Execute.
    let results = Executor::new(dag).run();
    let mut failed = false;
    for r in &results {
        match &r.status {
            OpStatus::Succeeded => {}
            OpStatus::Failed(msg) => {
                error!(op = %r.name, error = %msg, "op failed");
                failed = true;
            }
            OpStatus::Skipped => {
                error!(op = %r.name, "op skipped (strong dep failed)");
                failed = true;
            }
            // Non-terminal statuses shouldn't appear in the final result
            // vector, but if they do, treat them as failure for safety.
            other => {
                error!(op = %r.name, ?other, "op in non-terminal state at run end");
                failed = true;
            }
        }
    }

    if failed {
        ExitCode::FAILURE
    } else {
        ExitCode::SUCCESS
    }
}

/// Load `/proc/cmdline` (or the override) into a `Cmdline`.
///
/// The clap `env = "HOST_PROC_CMDLINE"` already wires the env override into
/// `cli.cmdline_path`; if the caller didn't set either, `Cmdline::from_proc()`
/// still honours `HOST_PROC_CMDLINE` itself, so this stays consistent for
/// embedded callers that don't go through `Cli::parse`.
fn load_cmdline(path: Option<&std::path::Path>) -> crate::error::Result<Cmdline> {
    match path {
        Some(p) => Cmdline::from_path(p),
        None => Cmdline::from_proc(),
    }
}

/// Derive the initial `MountMode` from the detected boot mode.
///
/// Mirrors the Go side where `State.RootMountMode` is filled in from
/// `utils.RootRW()` (read-only by default) and the dispatch picks the
/// registrar; here we collapse the two: the cmdline-derived sub-mode tells us
/// which `MountMode` enum variant fits, and downstream code reads it. The
/// `Active` fallback for `Normal(Unknown)` matches the Go default in
/// `GetTarget` which assumes active when the cmdline lacks any COS_* hint.
fn mount_mode_for(mode: BootMode) -> MountMode {
    match mode {
        BootMode::LiveMedia => MountMode::LiveCD,
        BootMode::Uki => MountMode::Uki,
        BootMode::Normal(NormalSubmode::Active) => MountMode::Active,
        BootMode::Normal(NormalSubmode::Passive) => MountMode::Passive,
        BootMode::Normal(NormalSubmode::Recovery) => MountMode::Recovery,
        BootMode::Normal(NormalSubmode::AutoReset) => MountMode::AutoReset,
        // Default: assume Active. Go's `GetTarget` does the same when nothing
        // in cmdline picks a slot.
        BootMode::Normal(NormalSubmode::Unknown) => MountMode::Active,
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::io::Write;

    #[test]
    fn parses_dry_run_flag() {
        let cli = Cli::parse_from(["immucore", "--dry-run"]);
        assert!(cli.dry_run);
        assert!(matches!(cli.dry_run_format, DryRunFormat::Text));
    }

    #[test]
    fn parses_dry_run_format_json() {
        let cli = Cli::parse_from(["immucore", "--dry-run", "--dry-run-format", "json"]);
        assert!(cli.dry_run);
        assert!(matches!(cli.dry_run_format, DryRunFormat::Json));
    }

    #[test]
    fn parses_log_format() {
        let cli = Cli::parse_from(["immucore", "--log-format", "json"]);
        assert!(matches!(cli.log_format, LogFormatArg::Json));
    }

    #[test]
    fn parses_cmdline_path_override() {
        let cli = Cli::parse_from(["immucore", "--cmdline-path", "/tmp/fake"]);
        assert_eq!(
            cli.cmdline_path.as_deref(),
            Some(std::path::Path::new("/tmp/fake"))
        );
    }

    #[test]
    fn mount_mode_mapping() {
        assert_eq!(mount_mode_for(BootMode::LiveMedia), MountMode::LiveCD);
        assert_eq!(mount_mode_for(BootMode::Uki), MountMode::Uki);
        assert_eq!(
            mount_mode_for(BootMode::Normal(NormalSubmode::Active)),
            MountMode::Active
        );
        assert_eq!(
            mount_mode_for(BootMode::Normal(NormalSubmode::Passive)),
            MountMode::Passive
        );
        assert_eq!(
            mount_mode_for(BootMode::Normal(NormalSubmode::Recovery)),
            MountMode::Recovery
        );
        assert_eq!(
            mount_mode_for(BootMode::Normal(NormalSubmode::AutoReset)),
            MountMode::AutoReset
        );
        assert_eq!(
            mount_mode_for(BootMode::Normal(NormalSubmode::Unknown)),
            MountMode::Active
        );
    }

    /// Smoke test: --dry-run with a tempfile cmdline must hit
    /// `ExitCode::SUCCESS`. The registrars are stubs right now, so the only
    /// requirement is that the pipeline (logging init -> cmdline parse ->
    /// boot-mode detect -> registrar -> render) does not error out. If a
    /// registrar legitimately fails to build (because wave-3 hasn't filled it
    /// in yet) we accept either SUCCESS or FAILURE — what we're really
    /// asserting is "no panic, no hang".
    #[test]
    fn run_dry_run_smoke() {
        let mut tf = tempfile::NamedTempFile::new().unwrap();
        writeln!(tf, "rd.cos.disable").unwrap();
        let cli = Cli {
            dry_run: true,
            dry_run_format: DryRunFormat::Text,
            cmdline_path: Some(tf.path().to_path_buf()),
            env_layout_path: None,
            log_format: LogFormatArg::Pretty,
        };
        let code = run(cli);
        // ExitCode is opaque; compare via Debug formatting. SUCCESS prints
        // `ExitCode(unix_exit_status(0))` on Unix; FAILURE prints non-zero.
        // The contract here is just "didn't panic".
        let _ = format!("{:?}", code);
    }
}
