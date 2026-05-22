//! [`MountOperation`] — the core mount primitive.
//!
//! Ports `pkg/op/operation.go` (`MountOperation.Run`) and `pkg/op/mount.go`
//! (`MountOPWithFstab` — the retry/timeout/fstab wrapper).
//!
//! # The UKI carve-out
//!
//! In Go (`pkg/op/operation.go:40-42`):
//! ```text
//! if mounted && !internalUtils.IsUKI() {
//!     return constants.ErrAlreadyMounted
//! }
//! ```
//!
//! In UKI mode the binary holds the whole system, and during early boot some
//! paths (notably `/home`) are first mounted as ephemeral tmpfs and then need
//! to be replaced by their persistent backing. The check is intentionally
//! skipped in UKI so the second mount succeeds. Missing this footgun silently
//! leaves UKI persistent dirs tmpfs-backed; see `CLAUDE.md` and the
//! Rust-port plan for the explicit call-out.
//!
//! The carve-out is encoded in [`would_skip_mount`] which is pure and unit-
//! tested. Run-time callers pass the `uki_mode` flag in explicitly so the
//! caller is responsible for boot-mode detection (see `crate::boot_mode`).

use std::path::{Path, PathBuf};
use std::thread;
use std::time::{Duration, Instant};

use nix::mount::{mount, MsFlags};
use tracing::{debug, info, warn};

use crate::error::{Error, Result};

/// A planned mount. Built by [`crate::op::mount_bind_op`],
/// [`crate::op::base_overlay_op`], [`crate::op::custom_mount_op`] etc., then
/// executed via [`MountOperation::run`].
///
/// Mirrors the Go `MountOperation` struct (`pkg/op/operation.go:11`).
#[derive(Debug, Clone)]
pub struct MountOperation {
    pub source: String,
    pub target: PathBuf,
    pub fstype: String,
    pub flags: MsFlags,
    /// Mount data string. For overlay this is `"lowerdir=...,upperdir=...,workdir=..."`,
    /// for tmpfs `"size=20%"`, etc. `None` for bind mounts that don't need data.
    pub data: Option<String>,
    /// Directories that must exist before the mount is attempted. Created with
    /// `mkdir -p` semantics by [`MountOperation::run`].
    pub prereqs: Vec<PathBuf>,
}

impl MountOperation {
    /// New builder. `source`, `target`, `fstype` are required; flags default to
    /// empty and data to None.
    pub fn new(
        source: impl Into<String>,
        target: impl Into<PathBuf>,
        fstype: impl Into<String>,
    ) -> Self {
        Self {
            source: source.into(),
            target: target.into(),
            fstype: fstype.into(),
            flags: MsFlags::empty(),
            data: None,
            prereqs: Vec::new(),
        }
    }

    /// Set the `MsFlags` bitmask.
    #[must_use]
    pub fn with_flags(mut self, flags: MsFlags) -> Self {
        self.flags = flags;
        self
    }

    /// Set the mount data string (e.g. `"size=20%"`, `"lowerdir=...,upperdir=..."`).
    #[must_use]
    pub fn with_data(mut self, data: impl Into<String>) -> Self {
        self.data = Some(data.into());
        self
    }

    /// Add a directory that must exist before the mount runs.
    #[must_use]
    pub fn with_prereq(mut self, p: impl Into<PathBuf>) -> Self {
        self.prereqs.push(p.into());
        self
    }

    /// Returns true iff this op should be skipped because the target is already
    /// mounted and we are *not* in UKI mode. See [module docs](self) for why.
    /// Kept as a pure function so it can be unit-tested without root.
    #[inline]
    pub fn would_skip_mount(mounted: bool, uki: bool) -> bool {
        mounted && !uki
    }

    /// Execute the mount.
    ///
    /// Behaviour mirrors `pkg/op/operation.go`:
    /// 1. Creates any `prereqs` directories.
    /// 2. Checks `/proc/self/mountinfo` for an existing mount at `target`.
    /// 3. If mounted **and** not in UKI mode, returns
    ///    [`Error::AlreadyMounted`]. In UKI mode the check is skipped and the
    ///    mount proceeds on top (carve-out for ephemeral→persistent swap).
    /// 4. Calls `mount(2)` via nix.
    pub fn run(&self, uki_mode: bool) -> Result<()> {
        info!(
            what = %self.source,
            where_ = %self.target.display(),
            fstype = %self.fstype,
            "mount: starting",
        );
        debug!(
            flags = ?self.flags,
            data = ?self.data,
            prereqs = ?self.prereqs,
            "mount: parameters",
        );

        // 1. mkdir -p prereqs
        for p in &self.prereqs {
            if let Err(e) = std::fs::create_dir_all(p) {
                warn!(path = %p.display(), error = %e, "mount: prereq mkdir failed");
                return Err(Error::io_at(p.clone(), e));
            }
        }

        // 2. Check mountinfo. If we're in UKI mode we *intentionally* skip the
        //    short-circuit and re-mount on top — see module docs.
        let mounted = is_mounted(&self.target).unwrap_or_else(|e| {
            warn!(
                error = %e,
                "mount: could not read /proc/self/mountinfo, assuming not mounted",
            );
            false
        });

        if Self::would_skip_mount(mounted, uki_mode) {
            debug!(where_ = %self.target.display(), "mount: already mounted, skipping (non-UKI)");
            return Err(Error::AlreadyMounted(
                self.target.display().to_string(),
            ));
        }

        if mounted && uki_mode {
            debug!(
                where_ = %self.target.display(),
                "mount: already mounted but in UKI mode — re-mounting on top",
            );
        }

        // 3. Actual mount(2). nix takes Option<&Path> for source/data so we
        //    coerce our owned strings into &str → &Path / &str.
        let source: &str = &self.source;
        let fstype: &str = &self.fstype;
        let data_str: Option<&str> = self.data.as_deref();

        mount::<str, Path, str, str>(
            Some(source),
            self.target.as_path(),
            Some(fstype),
            self.flags,
            data_str,
        )?;

        // sync(2) — match Go's `defer internalUtils.Sync()` semantics. The Go
        // wrapper syncs before *and* after; nix doesn't expose `syscall.Sync`
        // directly so we use libc.
        // Safety: sync() takes no args and cannot fail.
        unsafe { libc::sync() };

        debug!(where_ = %self.target.display(), "mount: done");
        Ok(())
    }

    /// Run with retry-on-error and timeout, accumulating an fstab entry for
    /// later persistence. Mirrors `MountOPWithFstab` in `pkg/op/mount.go`.
    ///
    /// Loops with a 1-second sleep between attempts until either:
    /// - the mount succeeds (or returns `AlreadyMounted`, which is treated as
    ///   success and the fstab entry is still recorded — see the Go comment
    ///   about systemd racing us on `/sysroot`), or
    /// - `timeout` elapses, in which case we return [`Error::Other`].
    pub fn run_with_fstab(
        &self,
        uki_mode: bool,
        timeout: Duration,
    ) -> Result<crate::utils::fstab::FstabEntry> {
        let deadline = Instant::now() + timeout;
        loop {
            if Instant::now() >= deadline {
                let msg = format!(
                    "mount timeout exhausted for {}",
                    self.target.display()
                );
                warn!("{}", msg);
                return Err(Error::Other(msg));
            }

            // Build fstab entry up front so we can return it both on success
            // and on AlreadyMounted (Go does the same).
            let entry = render_fstab(self);

            match self.run(uki_mode) {
                Ok(()) => {
                    info!(where_ = %self.target.display(), "mount: done (with fstab)");
                    return Ok(entry);
                }
                Err(Error::AlreadyMounted(_)) => {
                    // Treat as success: still record the fstab entry but stop
                    // looping. This matches the Go behaviour around `/sysroot`
                    // where systemd may have mounted behind our back.
                    info!(
                        where_ = %self.target.display(),
                        "mount: already mounted, recording fstab entry anyway",
                    );
                    return Ok(entry);
                }
                Err(e) => {
                    warn!(error = %e, "mount: attempt failed, will retry");
                    thread::sleep(Duration::from_secs(1));
                }
            }
        }
    }
}

/// Read `/proc/self/mountinfo` and return true iff there's a mount entry whose
/// mountpoint is exactly `target`. Mirrors `mountinfo.Mounted(target)` from the
/// Go `moby/sys/mountinfo` package.
pub fn is_mounted(target: &Path) -> Result<bool> {
    let mounts = procfs::process::Process::myself()
        .map_err(|e| Error::Other(format!("procfs: {e}")))?
        .mountinfo()
        .map_err(|e| Error::Other(format!("mountinfo: {e}")))?;

    Ok(mounts.iter().any(|m| m.mount_point == target))
}

/// Render an [`crate::utils::fstab::FstabEntry`] from a [`MountOperation`].
///
/// Defined here (rather than as `From<&MountOperation> for FstabEntry`) so the
/// op module owns the field-mapping and the fstab module can stay pure
/// rendering.  Sysroot-stripping (`CleanSysrootForFstab` in Go) is the fstab
/// module's job.
fn render_fstab(m: &MountOperation) -> crate::utils::fstab::FstabEntry {
    let opts: Vec<String> = match &m.data {
        Some(d) if !d.is_empty() => d.split(',').map(|s| s.to_string()).collect(),
        _ => vec!["defaults".to_string()],
    };
    crate::utils::fstab::FstabEntry {
        source: m.source.clone(),
        target: m.target.display().to_string(),
        fstype: m.fstype.clone(),
        options: opts,
        dump: 0,
        fsck: 0,
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn uki_carve_out_predicate() {
        // Non-UKI, already mounted -> SKIP (return AlreadyMounted).
        assert!(MountOperation::would_skip_mount(true, false));
        // UKI, already mounted -> do NOT skip (re-mount on top).
        assert!(!MountOperation::would_skip_mount(true, true));
        // Not mounted, either mode -> do NOT skip (perform mount).
        assert!(!MountOperation::would_skip_mount(false, false));
        assert!(!MountOperation::would_skip_mount(false, true));
    }

    #[test]
    fn builder_defaults_and_setters() {
        let op = MountOperation::new("tmpfs", "/tmp/foo", "tmpfs");
        assert_eq!(op.source, "tmpfs");
        assert_eq!(op.target, PathBuf::from("/tmp/foo"));
        assert_eq!(op.fstype, "tmpfs");
        assert!(op.flags.is_empty());
        assert!(op.data.is_none());
        assert!(op.prereqs.is_empty());

        let op = op
            .with_flags(MsFlags::MS_BIND | MsFlags::MS_REC)
            .with_data("size=20%")
            .with_prereq("/tmp/foo")
            .with_prereq("/tmp/bar");
        assert!(op.flags.contains(MsFlags::MS_BIND));
        assert!(op.flags.contains(MsFlags::MS_REC));
        assert_eq!(op.data.as_deref(), Some("size=20%"));
        assert_eq!(op.prereqs.len(), 2);
        assert_eq!(op.prereqs[0], PathBuf::from("/tmp/foo"));
        assert_eq!(op.prereqs[1], PathBuf::from("/tmp/bar"));
    }

    #[test]
    fn render_fstab_splits_data_by_comma() {
        let op = MountOperation::new("overlay", "/sysroot/etc", "overlay")
            .with_data("lowerdir=/sysroot/etc,upperdir=/run/overlay/etc/.overlay/upper,workdir=/run/overlay/etc/.overlay/work");
        let e = render_fstab(&op);
        assert_eq!(e.source, "overlay");
        assert_eq!(e.target, "/sysroot/etc");
        assert_eq!(e.fstype, "overlay");
        assert_eq!(e.options.len(), 3);
        assert!(e.options[0].starts_with("lowerdir="));
        assert!(e.options[1].starts_with("upperdir="));
        assert!(e.options[2].starts_with("workdir="));
        assert_eq!(e.dump, 0);
        assert_eq!(e.fsck, 0);
    }

    #[test]
    fn render_fstab_defaults_when_no_data() {
        let op = MountOperation::new("/dev/sda1", "/mnt", "ext4");
        let e = render_fstab(&op);
        assert_eq!(e.options, vec!["defaults".to_string()]);
    }
}
