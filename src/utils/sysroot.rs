//! Sysroot / boot-mode tiny helpers.
//!
//! Ports `IsUKI()` and `GetRootDir()` from `internal/utils/common.go`. We
//! keep these here (rather than in [`crate::boot_mode`]) because they are
//! pure path-and-cmdline lookups with no DAG involvement; the boot_mode
//! module owns the higher-level live/UKI/normal dispatch logic.
//!
//! UKI detection is intentionally simple: a substring match on
//! `rd.immucore.uki` in `/proc/cmdline`. The Go original delegates to
//! `kairos-sdk/state.DetectUKIboot`, which under the hood does the same
//! substring check.

use std::path::PathBuf;

/// Path to /proc/cmdline (honours `HOST_PROC_CMDLINE` for tests, matching
/// the Go original's `GetHostProcCmdline()`).
fn host_proc_cmdline() -> String {
    std::env::var("HOST_PROC_CMDLINE").unwrap_or_else(|_| "/proc/cmdline".to_string())
}

/// True if the kernel cmdline contains `rd.immucore.uki`.
///
/// Reads `/proc/cmdline` (or `$HOST_PROC_CMDLINE` if set). On read failure
/// returns `false` — matches Go's `IsUKI()` which logs a warning and falls
/// back to non-UKI mode rather than panicking, on the theory that "normal
/// boot" is the safer default if we can't tell.
pub fn is_uki() -> bool {
    match std::fs::read_to_string(host_proc_cmdline()) {
        Ok(s) => cmdline_indicates_uki(&s),
        Err(_) => false,
    }
}

/// The root directory we mount everything under:
/// - `/` in UKI mode (the UKI binary already holds the system; there is no
///   real switch_root, just a chroot at the end).
/// - `/sysroot` otherwise (classic dracut pivot target).
///
/// Returns `&'static str` because both possibilities are static strings.
pub fn sysroot_for(uki: bool) -> &'static str {
    if uki {
        "/"
    } else {
        "/sysroot"
    }
}

/// Path of the boot-state sentinel file. The Go original writes these into
/// `/run/cos/$STATE_mode` as a marker for downstream tooling (e.g. so the
/// rootfs cloud-init stage can pick the right branch). State is one of
/// `active`, `passive`, `recovery`, `live`, `uki`, etc.
pub fn boot_state_sentinel_path(state: &str) -> PathBuf {
    PathBuf::from("/run/cos").join(format!("{state}_mode"))
}

/// Internal helper: substring check on a cmdline string. Pulled out for
/// unit-testing without touching `/proc/cmdline`.
fn cmdline_indicates_uki(cmdline: &str) -> bool {
    cmdline.split_whitespace().any(|tok| {
        tok == "rd.immucore.uki" || tok.starts_with("rd.immucore.uki=")
    })
}

// ---------------------------------------------------------------------------
// tests
// ---------------------------------------------------------------------------

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn sysroot_for_branches() {
        assert_eq!(sysroot_for(true), "/");
        assert_eq!(sysroot_for(false), "/sysroot");
    }

    #[test]
    fn boot_state_sentinel_paths() {
        assert_eq!(
            boot_state_sentinel_path("active"),
            PathBuf::from("/run/cos/active_mode")
        );
        assert_eq!(
            boot_state_sentinel_path("recovery"),
            PathBuf::from("/run/cos/recovery_mode")
        );
        assert_eq!(
            boot_state_sentinel_path("live"),
            PathBuf::from("/run/cos/live_mode")
        );
    }

    #[test]
    fn cmdline_uki_detection_positive() {
        assert!(cmdline_indicates_uki("foo bar rd.immucore.uki baz"));
        assert!(cmdline_indicates_uki("rd.immucore.uki"));
        assert!(cmdline_indicates_uki("rd.immucore.uki\n"));
        // With value form (rare but observed in some test fixtures).
        assert!(cmdline_indicates_uki("foo rd.immucore.uki=1 bar"));
    }

    #[test]
    fn cmdline_uki_detection_negative() {
        assert!(!cmdline_indicates_uki(""));
        assert!(!cmdline_indicates_uki("foo bar baz"));
        // Must not match the legacy rd.cos stanza — there is no `rd.cos.uki`
        // alias for UKI mode; UKI is the new immucore-only concept.
        assert!(!cmdline_indicates_uki("rd.cos.disable"));
        // Must not match as a substring of an unrelated token.
        assert!(!cmdline_indicates_uki("rd.immucore.ukinotreally"));
        assert!(!cmdline_indicates_uki("notrd.immucore.uki"));
    }

    /// End-to-end on `is_uki` using the `HOST_PROC_CMDLINE` override knob
    /// that the Go original also honours. We write a tempfile and point the
    /// env var at it.
    ///
    /// NOTE: env vars are process-global. We use a single test that flips
    /// the var between states to avoid races with parallel tests that also
    /// touch `HOST_PROC_CMDLINE` — there are none today, but the safer form
    /// is one test, two assertions.
    #[test]
    fn is_uki_reads_host_proc_cmdline_override() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("cmdline");

        // UKI present.
        std::fs::write(&path, "foo rd.immucore.uki bar\n").unwrap();
        std::env::set_var("HOST_PROC_CMDLINE", &path);
        assert!(is_uki(), "should detect rd.immucore.uki");

        // UKI absent.
        std::fs::write(&path, "foo bar baz\n").unwrap();
        assert!(!is_uki(), "should not detect uki when absent");

        std::env::remove_var("HOST_PROC_CMDLINE");
    }

    /// Missing cmdline file: must return `false`, not panic.
    #[test]
    fn is_uki_missing_file_returns_false() {
        std::env::set_var(
            "HOST_PROC_CMDLINE",
            "/definitely/not/a/real/path/for/immucore/test",
        );
        assert!(!is_uki());
        std::env::remove_var("HOST_PROC_CMDLINE");
    }
}
