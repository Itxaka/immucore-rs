//! Bind-mount builder. Ports `pkg/op/fs.go::MountBind`.
//!
//! The Go variant takes `(mountpoint, root, stateTarget)`, computes
//! `<root>/<state>/<sanitized>.bind` as the backing dir, and registers a
//! `PrepareCallback` that rsyncs the existing content into the backing before
//! the bind mount happens (so the persistent dir is pre-populated on first
//! boot).
//!
//! In this Rust port we surface the same shape but make the rsync explicit:
//! callers are expected to add their own sync step via `crate::utils` rather
//! than smuggling a closure into [`MountOperation`]. Reasons:
//! - It keeps [`MountOperation`] a plain data struct (no boxed callbacks) so it
//!   stays `Clone + Debug` which is nice for the DAG and `--dry-run`.
//! - The rsync invocation needs the exec helper from `crate::utils::exec` which
//!   has its own structured error handling.
//!
//! See [`mount_bind_op`] for the entry point.

use std::path::{Path, PathBuf};

use nix::mount::MsFlags;
use tracing::debug;

use super::mount::MountOperation;

/// Build the [`MountOperation`] for a bind mount.
///
/// `source` is the backing directory on persistent state (e.g.
/// `/sysroot/usr/local/.state/etc.bind`); `target` is the mountpoint in the
/// rootfs (e.g. `/sysroot/etc`). Both directories are added as prereqs so they
/// will be created with mkdir-p semantics before the mount.
///
/// The mount uses `MS_BIND` (not the Go-original "overlay with bind option"
/// trick — that was a quirk of `containerd/mount.All`'s API). Bind is the
/// real semantics; the Go fstab entry would even render as `vfstype=none` if
/// `containerd` weren't shoving its own "overlay" string into the slot.
pub fn mount_bind_op(source: &Path, target: &Path) -> MountOperation {
    debug!(
        what = %source.display(),
        where_ = %target.display(),
        "bind: building bind-mount op",
    );

    MountOperation::new(
        source.display().to_string(),
        target.to_path_buf(),
        "none",
    )
    .with_flags(MsFlags::MS_BIND)
    .with_prereq(target.to_path_buf())
    .with_prereq(source.to_path_buf())
}

/// Compute the canonical "state target" path for a bind mount, mirroring the
/// Go `pkg/op/fs.go::MountBind` filename scheme.
///
/// Given `mountpoint = "/etc/kubernetes"`, `root = "/sysroot"`,
/// `state_target = "/usr/local/.state"`, returns
/// `/sysroot/usr/local/.state/etc-kubernetes.bind`.
///
/// Exposed as a helper so callers (the DAG step) don't need to reimplement the
/// sanitisation rules.
pub fn bind_backing_path(mountpoint: &str, root: &Path, state_target: &str) -> PathBuf {
    let stripped = mountpoint.trim_start_matches('/');
    let sanitized = stripped.replace('/', "-");
    let st = state_target.trim_start_matches('/');
    root.join(st).join(format!("{sanitized}.bind"))
}

/// Compute the bind target (where the mount will be visible in the rootfs):
/// `<root>/<mountpoint>` with `mountpoint` normalised.
pub fn bind_mount_target(mountpoint: &str, root: &Path) -> PathBuf {
    let stripped = mountpoint.trim_start_matches('/');
    root.join(stripped)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn mount_bind_op_uses_ms_bind_and_correct_prereqs() {
        let op = mount_bind_op(
            Path::new("/sysroot/usr/local/.state/etc.bind"),
            Path::new("/sysroot/etc"),
        );
        assert_eq!(op.source, "/sysroot/usr/local/.state/etc.bind");
        assert_eq!(op.target, PathBuf::from("/sysroot/etc"));
        // Type for bind mounts is conventionally "none" — kernel ignores it.
        assert_eq!(op.fstype, "none");
        assert!(op.flags.contains(MsFlags::MS_BIND));
        assert!(op.data.is_none());
        // Both source and target must be created prior.
        assert!(op
            .prereqs
            .contains(&PathBuf::from("/sysroot/etc")));
        assert!(op
            .prereqs
            .contains(&PathBuf::from("/sysroot/usr/local/.state/etc.bind")));
    }

    #[test]
    fn bind_backing_path_flat_sanitization() {
        let p = bind_backing_path(
            "/etc/kubernetes",
            Path::new("/sysroot"),
            "/usr/local/.state",
        );
        assert_eq!(
            p,
            PathBuf::from("/sysroot/usr/local/.state/etc-kubernetes.bind")
        );
    }

    #[test]
    fn bind_backing_path_simple_mountpoint() {
        let p = bind_backing_path("/etc", Path::new("/sysroot"), "/usr/local/.state");
        assert_eq!(p, PathBuf::from("/sysroot/usr/local/.state/etc.bind"));
    }

    #[test]
    fn bind_backing_path_handles_unrooted_state_target() {
        let p = bind_backing_path("/etc", Path::new("/sysroot"), "usr/local/.state");
        assert_eq!(p, PathBuf::from("/sysroot/usr/local/.state/etc.bind"));
    }

    #[test]
    fn bind_mount_target_joins_under_root() {
        assert_eq!(
            bind_mount_target("/etc", Path::new("/sysroot")),
            PathBuf::from("/sysroot/etc")
        );
        assert_eq!(
            bind_mount_target("etc", Path::new("/sysroot")),
            PathBuf::from("/sysroot/etc")
        );
        assert_eq!(
            bind_mount_target("/etc/kubernetes", Path::new("/")),
            PathBuf::from("/etc/kubernetes")
        );
    }
}
