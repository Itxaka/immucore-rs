//! Overlay-related mount builders.
//!
//! Ports the relevant parts of `pkg/op/fs.go`:
//! - `BaseOverlay` → [`base_overlay_op`] — builds the base mount for the
//!   overlay root (tmpfs with a size= option, OR a block-device backed mount
//!   identified by `LABEL=` / `UUID=`).
//! - `MountWithBaseOverlay` → [`custom_overlay_op`] — builds a per-path
//!   overlayfs (`lowerdir`/`upperdir`/`workdir`) on top of an existing base.
//!
//! The Go original returns `MountOperation` *plus* an `error`; here we split:
//! parsing of [`OverlaySpec`] is done up-front (via [`OverlaySpec::parse`])
//! so the op builders themselves are infallible. Validation errors surface at
//! the parsing layer where they belong.

use std::path::{Path, PathBuf};

use nix::mount::MsFlags;
use tracing::debug;

use super::mount::MountOperation;
use crate::error::{Error, Result};

/// Parsed description of the overlay's backing store.
///
/// Two variants in the Go original (`pkg/op/fs.go:25-40`):
/// - `tmpfs:<size>` (e.g. `tmpfs:20%`)
/// - `LABEL=<lbl>` or `UUID=<uuid>` → resolved to `/dev/disk/by-{label,uuid}/<...>`
///
/// The `base` directory (e.g. `/run/overlay`) is where the chosen backing gets
/// mounted; per-path overlays then hang off that.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct OverlaySpec {
    /// Mountpoint of the backing (e.g. `/run/overlay`).
    pub base: PathBuf,
    /// Backing variant.
    pub backing: OverlayBacking,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum OverlayBacking {
    /// `tmpfs:<size>` — `size` is the option value passed directly to tmpfs
    /// (e.g. `"20%"` or `"512M"`). Mirrors the Go `case "tmpfs":` branch.
    Tmpfs { size: String },
    /// `LABEL=<lbl>` or `UUID=<id>` — `device` is the resolved
    /// `/dev/disk/by-{label,uuid}/<...>` path, `fstype` is the detected on-disk
    /// filesystem (e.g. `"ext4"`). Mirrors the Go `case "LABEL", "UUID":` branch.
    Block { device: PathBuf, fstype: String },
}

impl OverlaySpec {
    /// Parse a `BackingBase` string in either form. Mirrors the validation in
    /// `BaseOverlay` (`pkg/op/fs.go:25-40`).
    ///
    /// For block-device specs the caller must pass a `resolve_device` closure
    /// that maps `LABEL=foo` → `/dev/disk/by-label/foo` (etc.) and a
    /// `detect_fstype` closure that returns the on-disk fs type, because both
    /// of these depend on udev / blkid which are in `crate::utils` and we don't
    /// want a circular dependency. The Go uses `internalUtils.ParseMount` and
    /// `internalUtils.DiskFSType` from `internal/utils/mounts.go`.
    pub fn parse<F, G>(
        base: impl Into<PathBuf>,
        backing_base: &str,
        resolve_device: F,
        detect_fstype: G,
    ) -> Result<Self>
    where
        F: FnOnce(&str) -> PathBuf,
        G: FnOnce(&Path) -> String,
    {
        let base = base.into();

        // The Go code splits on both ":" and "=" and uses whichever produced
        // 2 elements. Replicate exactly.
        let tmpfs_parts: Vec<&str> = backing_base.splitn(2, ':').collect();
        let device_parts: Vec<&str> = backing_base.splitn(2, '=').collect();

        if tmpfs_parts.len() == 2 && tmpfs_parts[0] == "tmpfs" {
            return Ok(Self {
                base,
                backing: OverlayBacking::Tmpfs {
                    size: tmpfs_parts[1].to_string(),
                },
            });
        }

        if device_parts.len() == 2
            && (device_parts[0] == "LABEL" || device_parts[0] == "UUID")
        {
            let device = resolve_device(backing_base);
            let fstype = detect_fstype(&device);
            return Ok(Self {
                base,
                backing: OverlayBacking::Block { device, fstype },
            });
        }

        Err(Error::Parse(format!(
            "invalid backing base. must be a tmpfs with a size or a LABEL/UUID device. e.g. tmpfs:30%%, LABEL=COS_PERSISTENT. Input: {backing_base}"
        )))
    }
}

/// Build the base-overlay [`MountOperation`].
///
/// `target` is where the backing gets mounted (typically `spec.base`); callers
/// pass it explicitly so an alternate location (e.g. inside a sysroot prefix)
/// can be used without rebuilding the spec.
///
/// - For [`OverlayBacking::Tmpfs`] this is a tmpfs mount with
///   `data = "size=<size>"`.
/// - For [`OverlayBacking::Block`] it's a plain device mount with whatever
///   filesystem `detect_fstype` returned.
///
/// Mirrors the two arms of `pkg/op/fs.go::BaseOverlay`.
pub fn base_overlay_op(spec: &OverlaySpec, target: &Path) -> MountOperation {
    debug!(
        base = %spec.base.display(),
        target = %target.display(),
        backing = ?spec.backing,
        "overlay: building base-overlay op",
    );
    match &spec.backing {
        OverlayBacking::Tmpfs { size } => {
            MountOperation::new("tmpfs", target.to_path_buf(), "tmpfs")
                .with_data(format!("size={size}"))
                .with_prereq(spec.base.clone())
        }
        OverlayBacking::Block { device, fstype } => {
            MountOperation::new(
                device.display().to_string(),
                target.to_path_buf(),
                fstype.clone(),
            )
            .with_prereq(spec.base.clone())
        }
    }
}

/// Build a per-path overlay [`MountOperation`].
///
/// Given a logical RW path like `/etc` and a base-overlay directory like
/// `/run/overlay`, produces the overlayfs mount whose:
/// - `lowerdir` is the path inside the rootfs (read-only base)
/// - `upperdir` is `<base>/<sanitized>/.overlay/upper`
/// - `workdir` is `<base>/<sanitized>/.overlay/work`
///
/// `sanitized` replaces `/` with `-` so nested paths get a flat dir under base.
/// Mirrors `pkg/op/fs.go::MountWithBaseOverlay` line-for-line, but the source
/// `rootMount` is the same as the target (we overlay on top of the existing
/// rootfs entry — Go does likewise via `lowerdir=<rootMount>`).
///
/// The `rootdir` parameter is `s.Rootdir` from the State struct: `/sysroot`
/// in normal boot, `/` in UKI. Callers that have a `State` should pass
/// `state.path(rw_path)` directly; this helper exists so the op layer doesn't
/// need to know about State.
pub fn custom_overlay_op(rw_path: &str, base_overlay: &Path) -> MountOperation {
    // strip leading "/" so we can reuse the path in subdirs.
    let stripped = rw_path.trim_start_matches('/');
    let sanitized = stripped.replace('/', "-");

    // The Go code joins rootdir + mountpoint to form rootMount. Here we treat
    // the caller's `rw_path` as already-rooted (i.e. `/sysroot/etc` or
    // `/etc`), because the op layer should be path-agnostic. If callers want
    // the rootdir prefix they apply it themselves.
    let target = PathBuf::from(format!("/{stripped}"));

    let upperdir = base_overlay.join(&sanitized).join(".overlay").join("upper");
    let workdir = base_overlay.join(&sanitized).join(".overlay").join("work");

    let data = format!(
        "lowerdir={lower},upperdir={upper},workdir={work}",
        lower = target.display(),
        upper = upperdir.display(),
        work = workdir.display(),
    );

    debug!(
        rw_path,
        target = %target.display(),
        upperdir = %upperdir.display(),
        workdir = %workdir.display(),
        "overlay: building custom-overlay op",
    );

    MountOperation::new("overlay", target, "overlay")
        .with_flags(MsFlags::empty())
        .with_data(data)
        .with_prereq(upperdir)
        .with_prereq(workdir)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn parse_tmpfs_backing() {
        let spec = OverlaySpec::parse(
            "/run/overlay",
            "tmpfs:20%",
            |_| PathBuf::new(),
            |_| String::new(),
        )
        .expect("tmpfs:20% must parse");
        assert_eq!(spec.base, PathBuf::from("/run/overlay"));
        match spec.backing {
            OverlayBacking::Tmpfs { size } => assert_eq!(size, "20%"),
            _ => panic!("expected Tmpfs"),
        }
    }

    #[test]
    fn parse_label_backing_invokes_resolvers() {
        let spec = OverlaySpec::parse(
            "/run/overlay",
            "LABEL=COS_PERSISTENT",
            |s| {
                assert_eq!(s, "LABEL=COS_PERSISTENT");
                PathBuf::from("/dev/disk/by-label/COS_PERSISTENT")
            },
            |p| {
                assert_eq!(p, Path::new("/dev/disk/by-label/COS_PERSISTENT"));
                "ext4".to_string()
            },
        )
        .expect("LABEL= must parse");
        match spec.backing {
            OverlayBacking::Block { device, fstype } => {
                assert_eq!(device, PathBuf::from("/dev/disk/by-label/COS_PERSISTENT"));
                assert_eq!(fstype, "ext4");
            }
            _ => panic!("expected Block"),
        }
    }

    #[test]
    fn parse_uuid_backing_resolves_to_by_uuid() {
        let spec = OverlaySpec::parse(
            "/run/overlay",
            "UUID=deadbeef",
            |s| {
                assert_eq!(s, "UUID=deadbeef");
                PathBuf::from("/dev/disk/by-uuid/deadbeef")
            },
            |_| "xfs".to_string(),
        )
        .unwrap();
        if let OverlayBacking::Block { device, fstype } = spec.backing {
            assert_eq!(device, PathBuf::from("/dev/disk/by-uuid/deadbeef"));
            assert_eq!(fstype, "xfs");
        } else {
            panic!("expected Block");
        }
    }

    #[test]
    fn parse_garbage_errors() {
        let r = OverlaySpec::parse(
            "/run/overlay",
            "garbage",
            |_| PathBuf::new(),
            |_| String::new(),
        );
        assert!(matches!(r, Err(Error::Parse(_))));
    }

    #[test]
    fn base_overlay_op_tmpfs_shape() {
        let spec = OverlaySpec {
            base: PathBuf::from("/run/overlay"),
            backing: OverlayBacking::Tmpfs {
                size: "25%".to_string(),
            },
        };
        let op = base_overlay_op(&spec, Path::new("/run/overlay"));
        assert_eq!(op.source, "tmpfs");
        assert_eq!(op.fstype, "tmpfs");
        assert_eq!(op.target, PathBuf::from("/run/overlay"));
        assert_eq!(op.data.as_deref(), Some("size=25%"));
        assert!(op.prereqs.contains(&PathBuf::from("/run/overlay")));
    }

    #[test]
    fn base_overlay_op_block_shape() {
        let spec = OverlaySpec {
            base: PathBuf::from("/run/overlay"),
            backing: OverlayBacking::Block {
                device: PathBuf::from("/dev/disk/by-label/COS_PERSISTENT"),
                fstype: "ext4".to_string(),
            },
        };
        let op = base_overlay_op(&spec, Path::new("/run/overlay"));
        assert_eq!(op.source, "/dev/disk/by-label/COS_PERSISTENT");
        assert_eq!(op.fstype, "ext4");
        assert!(op.data.is_none());
    }

    #[test]
    fn custom_overlay_op_paths() {
        let op = custom_overlay_op("/etc", Path::new("/run/overlay"));
        assert_eq!(op.source, "overlay");
        assert_eq!(op.fstype, "overlay");
        assert_eq!(op.target, PathBuf::from("/etc"));
        let data = op.data.expect("must have data");
        assert!(data.contains("lowerdir=/etc"));
        assert!(data.contains("upperdir=/run/overlay/etc/.overlay/upper"));
        assert!(data.contains("workdir=/run/overlay/etc/.overlay/work"));
        // prereqs include both dirs (mkdir -p semantics).
        assert!(op
            .prereqs
            .contains(&PathBuf::from("/run/overlay/etc/.overlay/upper")));
        assert!(op
            .prereqs
            .contains(&PathBuf::from("/run/overlay/etc/.overlay/work")));
    }

    #[test]
    fn custom_overlay_op_sanitizes_nested_paths() {
        let op = custom_overlay_op("/usr/local", Path::new("/run/overlay"));
        let data = op.data.unwrap();
        // Nested paths get / → - so the parent dir is flat under base.
        assert!(data.contains("upperdir=/run/overlay/usr-local/.overlay/upper"));
        assert!(data.contains("workdir=/run/overlay/usr-local/.overlay/work"));
        // But lowerdir keeps the real path (it's the rootfs entry being overlaid).
        assert!(data.contains("lowerdir=/usr/local"));
    }

    #[test]
    fn custom_overlay_op_strips_leading_slash_uniformly() {
        let a = custom_overlay_op("/etc", Path::new("/run/overlay"));
        let b = custom_overlay_op("etc", Path::new("/run/overlay"));
        assert_eq!(a.data, b.data);
        assert_eq!(a.target, b.target);
    }
}
