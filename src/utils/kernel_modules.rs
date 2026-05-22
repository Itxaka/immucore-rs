//! Kernel module loading wrappers (`modprobe` / `insmod`).
//!
//! Used primarily by the UKI boot path (`dag_uki_boot.go`), which loads the
//! generic driver list from `constants::generic_kernel_drivers()` *before*
//! udev exists. That means individual `modprobe` failures are expected and
//! must not abort the loop — see [`modprobe_all`].
//!
//! Normal (non-UKI) boot rarely calls these because dracut+udev have already
//! handled module loading by the time immucore runs.

use std::path::Path;

use tracing::{debug, warn};

use crate::error::Result;
use crate::utils::exec;

/// `modprobe <module>` — load a single kernel module by name (kernel resolves
/// dependencies via /lib/modules/$(uname -r)/modules.dep). Returns an error
/// if `modprobe` exits non-zero.
pub fn modprobe(module: &str) -> Result<()> {
    debug!(module, "modprobe");
    exec::run("modprobe", &[module]).map(|_| ())
}

/// Best-effort bulk loader: try each module, log failures, never abort.
///
/// Mirrors the UKI-mode loop in `pkg/state/steps_uki.go` which iterates
/// `constants.GenericKernelDrivers()` and calls `modprobe -a` ignoring per-
/// module errors. We intentionally do *not* use `modprobe -a` in a single
/// shell-out because that aborts on the first failing module; instead we
/// call once per module so a missing driver doesn't skip the rest.
pub fn modprobe_all(modules: &[&str]) -> Result<()> {
    for m in modules {
        if let Err(e) = exec::run_quiet("modprobe", &[m]) {
            warn!(module = %m, err = %e, "modprobe failed (continuing)");
        }
    }
    Ok(())
}

/// `insmod <path>` — load a module from a specific .ko file. Used when the
/// caller has a path on disk rather than a name resolvable via `modprobe`.
/// Unlike `modprobe`, this does NOT resolve dependencies.
pub fn insmod(path: &Path) -> Result<()> {
    let p = path
        .to_str()
        .ok_or_else(|| crate::error::Error::other(format!("non-utf8 module path: {path:?}")))?;
    debug!(path = %p, "insmod");
    exec::run("insmod", &[p]).map(|_| ())
}

// ---------------------------------------------------------------------------
// tests
// ---------------------------------------------------------------------------
//
// We can't actually load kernel modules in unit tests (requires root, real
// kernel, and host-specific .ko files), so we only test:
//   - `modprobe_all` swallows individual failures and returns Ok.
//   - path conversion error for non-utf8 paths in `insmod`.
//
// Anything beyond that needs an integration test under a privileged runner.

#[cfg(test)]
mod tests {
    use super::*;

    /// `modprobe_all` must NOT propagate per-module failures. We pass a list
    /// of obviously-nonexistent module names and expect Ok(()) anyway; the
    /// warnings will go through the tracing subscriber.
    #[test]
    fn modprobe_all_continues_on_failure() {
        // These can't possibly resolve; if `modprobe` isn't even on PATH the
        // spawn itself fails (still Ok per contract).
        let bogus = ["__immucore_test_nope_1", "__immucore_test_nope_2"];
        let res = modprobe_all(&bogus);
        assert!(res.is_ok(), "modprobe_all should swallow failures");
    }

    /// Empty input is trivially OK.
    #[test]
    fn modprobe_all_empty_is_ok() {
        assert!(modprobe_all(&[]).is_ok());
    }

    /// Non-utf8 paths to `insmod` surface as `Error::Other`, not a panic.
    /// Building such a path requires the OsStr-from-bytes trick (unix-only).
    #[cfg(unix)]
    #[test]
    fn insmod_rejects_non_utf8_path() {
        use std::ffi::OsStr;
        use std::os::unix::ffi::OsStrExt;
        use std::path::PathBuf;

        // 0xff is not valid UTF-8.
        let bad = PathBuf::from(OsStr::from_bytes(&[0xff, 0x2e, 0x6b, 0x6f]));
        let err = insmod(&bad).expect_err("non-utf8 path should fail");
        assert!(matches!(err, crate::error::Error::Other(_)));
    }
}
