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

use tracing::{debug, warn};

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

/// Set of mounts the chroot helper bind-mounts from the host into the
/// target before running anything inside. Mirrors Go
/// `internal/utils/chroot.go::NewChroot.defaultMounts`. Without these,
/// programs running inside the chroot (yip / kairos-agent / cryptsetup)
/// fail on missing `/dev/null`, `/proc/self`, etc.
const CHROOT_BIND_MOUNTS: &[&str] = &[
    "/sys",
    "/dev",
    "/dev/pts",
    "/dev/shm",
    "/proc",
    "/tmp",
    "/run/rootfsbase",
    "/run/initramfs/live",
    "/run",
];

/// True for mounts that must NOT be MS_REC bound — `/sys`, `/dev`, `/run`.
/// Go-side comment: cgroup submounts and random device mounts (e.g.
/// `/dev/sr0`) make recursive binds impossible to clean up; we bind-mount
/// the top-level only.
fn chroot_no_rec(mnt: &str) -> bool {
    matches!(mnt, "/sys" | "/dev" | "/run")
}

/// Run `cmd args...` with `root` as the process's `/`, leaving the parent
/// untouched. Used by post-mount steps that execute target-system binaries
/// (e.g. running yip cloud-init stages from within `/sysroot`).
///
/// Mirrors Go `internal/utils/chroot.go::Chroot.RunCallback`:
/// 1. Bind-mount `/sys`, `/dev`, `/dev/pts`, `/dev/shm`, `/proc`, `/tmp`,
///    `/run/rootfsbase`, `/run/initramfs/live`, `/run` from the host into
///    the chroot. Skipped silently if the source doesn't exist (e.g. no
///    livecd ISO mount → no `/run/initramfs/live`). `/sys`, `/dev`, `/run`
///    are bind-mounted non-recursively (see [`chroot_no_rec`]); the rest
///    are MS_BIND|MS_REC. Every mount is then remounted MS_PRIVATE so
///    unmount events don't propagate back to the host.
/// 2. Spawn `cmd` with `pre_exec` calling `chroot(2)` + `chdir("/")`.
/// 3. After the child exits, unmount the bind mounts in reverse order
///    (LIFO, like Go's `Chroot.Close`).
///
/// We do **not** shell out to a `chroot(1)` binary because Hadron / Kairos
/// initramfs images ship `coreutils` as a multi-call binary without the
/// per-applet symlinks: `Command::new("chroot")` errors with ENOENT.
pub fn run_in_chroot(root: &Path, cmd: &str, args: &[&str]) -> Result<CmdResult> {
    use std::os::unix::process::CommandExt;
    use std::process::{Command, Stdio};

    let root = root.to_path_buf();
    debug!(target: "immucore::utils::exec", chroot = %root.display(), cmd, ?args, "run_in_chroot");

    // -- Phase 1: bind-mount the standard dirs into the chroot ---------------
    let active = prepare_chroot_mounts(&root);
    // RAII guard: unmount in reverse on any exit path (panic, ?, early return).
    let _guard = scopeguard::guard(active, |mounts| {
        cleanup_chroot_mounts(&mounts);
    });

    // -- Phase 2: fork + chroot + exec ----------------------------------------
    let mut command = Command::new(cmd);
    command.args(args);
    command.stdin(Stdio::null());
    command.stdout(Stdio::piped());
    command.stderr(Stdio::piped());

    // SAFETY: `pre_exec` runs documented async-signal-safe syscalls
    // (chroot, chdir). It does not allocate, take locks, or call back into
    // the Rust runtime. The captured `chroot_path` is a `PathBuf` we own.
    let chroot_path = root.clone();
    unsafe {
        command.pre_exec(move || {
            nix::unistd::chroot(&chroot_path).map_err(std::io::Error::from)?;
            std::env::set_current_dir("/")?;
            Ok(())
        });
    }

    let output = command
        .output()
        .map_err(|e| Error::Cmd {
            cmd: format!("chroot {} {} {}", root.display(), cmd, args.join(" ")),
            status: None,
            stderr: format!("spawn failed: {e}"),
            stdout: String::new(),
        })?;

    let stdout = String::from_utf8_lossy(&output.stdout).to_string();
    let stderr = String::from_utf8_lossy(&output.stderr).to_string();
    if !output.status.success() {
        return Err(Error::Cmd {
            cmd: format!("chroot {} {} {}", root.display(), cmd, args.join(" ")),
            status: output.status.code(),
            stderr,
            stdout,
        });
    }
    Ok(CmdResult {
        stdout,
        stderr,
        status: output.status.code().unwrap_or(0),
    })
}

/// Bind-mount the standard set of dirs from the host into `root`. Returns
/// the list of mount points that were successfully created, in mount
/// order — caller is responsible for unmounting them in reverse.
fn prepare_chroot_mounts(root: &Path) -> Vec<std::path::PathBuf> {
    use nix::mount::{mount, MsFlags};

    let mut active = Vec::new();
    for mnt in CHROOT_BIND_MOUNTS {
        let src = Path::new(mnt);
        if !src.exists() {
            debug!(what = mnt, "chroot bind: source missing, skipping");
            continue;
        }
        // Strip the leading slash so `root.join(...)` rebases under root.
        let stripped = mnt.trim_start_matches('/');
        let mp = root.join(stripped);
        if let Err(e) = std::fs::create_dir_all(&mp) {
            warn!(mp = %mp.display(), error = %e, "chroot bind: mkdir failed, skipping");
            continue;
        }

        let mut flags = MsFlags::MS_BIND;
        if !chroot_no_rec(mnt) {
            flags |= MsFlags::MS_REC;
        }
        if let Err(e) = mount::<str, _, str, str>(Some(*mnt), &mp, None, flags, None) {
            warn!(src = mnt, dst = %mp.display(), error = %e, "chroot bind: mount failed");
            continue;
        }
        // Mark MS_PRIVATE so unmount events don't propagate back to the host.
        let _ = mount::<str, _, str, str>(None, &mp, None, MsFlags::MS_PRIVATE, None);
        debug!(src = mnt, dst = %mp.display(), recursive = !chroot_no_rec(mnt), "chroot bind ok");
        active.push(mp);
    }
    active
}

/// Unmount everything `prepare_chroot_mounts` set up, in reverse order.
fn cleanup_chroot_mounts(active: &[std::path::PathBuf]) {
    use nix::mount::{umount2, MntFlags};
    for mp in active.iter().rev() {
        if let Err(e) = umount2(mp.as_path(), MntFlags::MNT_DETACH) {
            warn!(mp = %mp.display(), error = %e, "chroot bind: umount failed");
        } else {
            debug!(mp = %mp.display(), "chroot bind: umount ok");
        }
    }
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
            stdout: String::new(),
        })?;

    let stdout = String::from_utf8_lossy(&output.stdout).into_owned();
    let stderr = String::from_utf8_lossy(&output.stderr).into_owned();
    let status = output.status.code().unwrap_or(-1);

    if !output.status.success() {
        return Err(Error::Cmd {
            cmd: format!("{} {}", cmd, args.join(" ")),
            status: Some(status),
            stderr,
            stdout,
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
