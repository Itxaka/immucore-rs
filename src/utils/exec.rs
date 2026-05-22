//! Thin wrappers around `std::process::Command`.
//!
//! Ports the parts of `internal/utils/common.go` that shell out (the Go side
//! uses `CommandWithPath` / `exec.Command`). Compared to the Go original:
//!
//! - We always capture stdout *and* stderr separately rather than the Go
//!   `CombinedOutput()` blob — callers want stderr in the error type without
//!   re-parsing.
//! - All variants trace the command at debug level before running, except
//!   [`run_quiet`] which is for hot-path callers that would otherwise drown
//!   the log (e.g. blkid probes during partition discovery).
//! - On non-zero exit we return [`Error::Cmd`] carrying the captured stderr,
//!   matching the contract described in `CLAUDE.md`'s error-handling section.
//!
//! There is intentionally no equivalent of Go's `PrepareCommandWithPath`
//! shell-wrapping (`/bin/sh -c "..."`); callers should pass argv slices
//! directly. Yip integration lives in a separate module.

use std::path::Path;
use std::process::Command;

use tracing::debug;

use crate::error::{Error, Result};

/// Result of running a child process. `status` is the OS exit code; on Unix
/// a signal-terminated child surfaces as `-1` (we treat `ExitStatus::code() ==
/// None` that way to keep the type simple).
#[derive(Debug, Clone)]
pub struct CmdResult {
    pub stdout: String,
    pub stderr: String,
    pub status: i32,
}

/// Run `cmd args...` and capture stdout/stderr. Returns an error on non-zero
/// exit; use [`run_status`](run_status) if you need to inspect the exit code
/// without it being an error.
pub fn run(cmd: &str, args: &[&str]) -> Result<CmdResult> {
    run_inner(cmd, args, &[], None, /*quiet=*/ false)
}

/// Like [`run`] but does not emit the `debug!` trace before invoking.
/// For high-frequency callers (e.g. probing every device under `/sys/block`).
pub fn run_quiet(cmd: &str, args: &[&str]) -> Result<CmdResult> {
    run_inner(cmd, args, &[], None, /*quiet=*/ true)
}

/// Run `cmd args...` with extra environment variables appended to the parent
/// environment. The Go original's `CommandWithPath` always sets `PATH`; here
/// the caller is explicit. Pre-existing PATH from the parent env is preserved.
pub fn run_with_env(cmd: &str, args: &[&str], env: &[(&str, &str)]) -> Result<CmdResult> {
    run_inner(cmd, args, env, None, /*quiet=*/ false)
}

/// Run `cmd args...` inside `root` via the `chroot(2)` syscall (implemented
/// here by spawning `/usr/sbin/chroot`). Used by post-mount steps that need
/// to execute the target system's binaries (e.g. running yip cloud-init
/// stages from within `/sysroot`).
///
/// We shell out to `chroot` rather than calling `nix::unistd::chroot`
/// directly so that the child's stdio is naturally inherited and the parent
/// process's root remains untouched — see also the Go `chroot.go` helper
/// (owned by another module, intentionally not duplicated here).
pub fn run_in_chroot(root: &Path, cmd: &str, args: &[&str]) -> Result<CmdResult> {
    let root_s = root
        .to_str()
        .ok_or_else(|| Error::other(format!("non-utf8 chroot path: {root:?}")))?;
    let mut full: Vec<&str> = Vec::with_capacity(args.len() + 2);
    full.push(root_s);
    full.push(cmd);
    full.extend_from_slice(args);
    run_inner("chroot", &full, &[], None, /*quiet=*/ false)
}

// ---------------------------------------------------------------------------
// internals
// ---------------------------------------------------------------------------

fn run_inner(
    cmd: &str,
    args: &[&str],
    env: &[(&str, &str)],
    _cwd: Option<&Path>,
    quiet: bool,
) -> Result<CmdResult> {
    if !quiet {
        debug!(cmd = %cmd, args = ?args, "exec");
    }

    let mut c = Command::new(cmd);
    c.args(args);
    for (k, v) in env {
        c.env(k, v);
    }

    let output = c
        .output()
        .map_err(|e| Error::Cmd {
            cmd: format!("{} {}", cmd, args.join(" ")),
            status: None,
            stderr: format!("spawn failed: {e}"),
        })?;

    let stdout = String::from_utf8_lossy(&output.stdout).into_owned();
    let stderr = String::from_utf8_lossy(&output.stderr).into_owned();
    let status = output.status.code().unwrap_or(-1);

    if !output.status.success() {
        return Err(Error::Cmd {
            cmd: format!("{} {}", cmd, args.join(" ")),
            status: Some(status),
            stderr,
        });
    }

    Ok(CmdResult {
        stdout,
        stderr,
        status,
    })
}

// ---------------------------------------------------------------------------
// tests
// ---------------------------------------------------------------------------

#[cfg(test)]
mod tests {
    use super::*;

    /// Sanity: `/bin/true` exits 0 and produces empty stdio.
    #[test]
    fn run_true_succeeds() {
        let r = run("/bin/true", &[]).expect("/bin/true should succeed");
        assert_eq!(r.status, 0);
        assert!(r.stdout.is_empty());
        assert!(r.stderr.is_empty());
    }

    /// Sanity: `/bin/false` exits non-zero and surfaces as `Error::Cmd`.
    #[test]
    fn run_false_returns_cmd_error() {
        let err = run("/bin/false", &[]).expect_err("/bin/false should fail");
        match err {
            Error::Cmd { status, .. } => {
                assert_eq!(status, Some(1), "expected /bin/false to exit 1");
            }
            other => panic!("expected Error::Cmd, got {other:?}"),
        }
    }

    /// `run_quiet` returns the same shape as `run` for successful calls.
    #[test]
    fn run_quiet_matches_run_on_success() {
        let r = run_quiet("/bin/true", &[]).expect("/bin/true should succeed");
        assert_eq!(r.status, 0);
    }

    /// `run_quiet` also surfaces non-zero exits as errors.
    #[test]
    fn run_quiet_surfaces_failure() {
        let err = run_quiet("/bin/false", &[]).expect_err("/bin/false should fail");
        assert!(matches!(err, Error::Cmd { .. }));
    }

    /// `run_with_env` actually propagates the env var into the child.
    /// We use `/bin/sh -c 'printf %s "$IMMUCORE_TEST"'` to echo it back.
    #[test]
    fn run_with_env_propagates_vars() {
        let r = run_with_env(
            "/bin/sh",
            &["-c", "printf %s \"$IMMUCORE_TEST\""],
            &[("IMMUCORE_TEST", "hello-from-test")],
        )
        .expect("sh should succeed");
        assert_eq!(r.stdout, "hello-from-test");
    }

    /// Spawn failure (non-existent binary) surfaces as `Error::Cmd` with
    /// `status: None`, not a panic or io::Error leak.
    #[test]
    fn missing_binary_surfaces_as_cmd_error() {
        let err = run("/nonexistent/immucore-test-bin", &["--nope"])
            .expect_err("spawn of missing bin should fail");
        match err {
            Error::Cmd { status, stderr, .. } => {
                assert!(status.is_none(), "spawn failure has no exit code");
                assert!(stderr.contains("spawn failed"), "stderr={stderr}");
            }
            other => panic!("expected Error::Cmd, got {other:?}"),
        }
    }
}
