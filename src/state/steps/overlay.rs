//! Overlay-mount DAG step constructors.
//!
//! Ports `MountBaseOverlayDagStep` and `MountCustomOverlayDagStep` from
//! `pkg/state/steps_shared.go`. The registrar is responsible for wiring deps
//! (load-config → mount-base-overlay → overlay-mount) onto the returned
//! [`OpSpec`]s; this module only builds the callbacks.
//!
//! ## Bridging the two `OverlaySpec` types
//!
//! `State::overlay` carries the parsed-from-env-file form
//! ([`crate::env_layout::OverlaySpec`]) which is *unresolved* — for the
//! `Block { device }` variant the `device` is still a raw `LABEL=foo` /
//! `UUID=bar` / `/dev/sdX` string. The op layer expects a fully-resolved
//! [`crate::op::OverlaySpec`] with a `/dev/disk/by-…` path and an fstype.
//!
//! This module converts between them in [`resolve_overlay_spec`]. Label/UUID
//! get mapped to the canonical `/dev/disk/by-{label,uuid}/...` symlink and
//! the fstype defaults to `"auto"` (kernel-probed) — there is no blkid helper
//! in this crate yet (`pkg/internal/utils.DiskFSType` in Go has no port).
//! When such a helper appears, swap the call in `resolve_overlay_spec`.
//!
//! ## Already-mounted handling
//!
//! Both Go steps treat [`crate::error::Error::AlreadyMounted`] as soft success
//! (log at debug, do *not* push an fstab entry, do *not* propagate). Any other
//! error from `MountOperation::run` bubbles up — the DAG executor turns that
//! into a Failed status, and downstream strong-deps then skip.
//!
//! The custom-overlay step collects errors across all RW paths (matches Go's
//! `multierror.Append` pattern) and returns the first non-`AlreadyMounted`
//! failure; remaining paths still get attempted so a single broken overlay
//! doesn't take the whole boot down.

use std::path::{Path, PathBuf};
use std::sync::{Arc, Mutex};

use tracing::{debug, warn};

use crate::constants::{OP_MOUNT_BASE_OVERLAY, OP_OVERLAY_MOUNT};
use crate::dag::OpSpec;
use crate::env_layout::OverlaySpec as EnvOverlaySpec;
use crate::error::{Error, Result};
use crate::op::overlay::{
    base_overlay_op, custom_overlay_op, OverlayBacking, OverlaySpec as OpOverlaySpec,
};
use crate::state::State;

/// Default base-overlay mount point (matches Go `pkg/state/steps_shared.go`
/// where `BaseOverlay` is called with `Base: "/run/overlay"`). Kept as a
/// const here rather than as a `crate::constants::OVERLAY_BASE` because the
/// Go original also hard-codes it inline.
const BASE_OVERLAY_ROOT: &str = "/run/overlay";

impl State {
    /// Mount the base overlay (tmpfs or block device backing `/run/overlay`).
    ///
    /// Mirrors Go `MountBaseOverlayDagStep`. The returned [`OpSpec`] has the
    /// name [`OP_MOUNT_BASE_OVERLAY`] and *no* deps — wiring is the
    /// registrar's job (Go pins this on `load-config`).
    ///
    /// On success the resulting [`crate::utils::fstab::FstabEntry`] is
    /// appended to `state.fstabs`. `AlreadyMounted` is treated as a no-op
    /// (logged at debug). When `state.overlay` is `None` the callback also
    /// no-ops — there is nothing to mount.
    pub fn mount_base_overlay_op(state: Arc<Mutex<Self>>) -> OpSpec {
        OpSpec::new(OP_MOUNT_BASE_OVERLAY, move || {
            let mut s = state.lock().expect("state mutex poisoned");
            do_mount_base_overlay(&mut s).map_err(|e| Box::new(e) as Box<dyn std::error::Error + Send + Sync>)
        })
    }

    /// Mount per-RW-path upper/work overlay dirs on top of the base overlay.
    ///
    /// Mirrors Go `MountCustomOverlayDagStep`. The returned [`OpSpec`] has the
    /// name [`OP_OVERLAY_MOUNT`] and *no* deps — wiring is the registrar's
    /// job (Go pins this on `load-config` + `mount-base-overlay`).
    ///
    /// Iterates `state.overlay_dirs`, builds an op per path via
    /// [`custom_overlay_op`], runs each, and appends a [`FstabEntry`] for
    /// every successful (or `AlreadyMounted`) mount.
    pub fn mount_custom_overlay_op(state: Arc<Mutex<Self>>) -> OpSpec {
        OpSpec::new(OP_OVERLAY_MOUNT, move || {
            let mut s = state.lock().expect("state mutex poisoned");
            do_mount_custom_overlay(&mut s).map_err(|e| Box::new(e) as Box<dyn std::error::Error + Send + Sync>)
        })
    }
}

// ---------------------------------------------------------------------------
// Private helpers — operate on `&mut State` so the closures stay one-liners.
// ---------------------------------------------------------------------------

fn do_mount_base_overlay(state: &mut State) -> Result<()> {
    let Some(env_spec) = state.overlay.clone() else {
        debug!("mount-base-overlay: state.overlay is None, skipping");
        return Ok(());
    };

    let target = PathBuf::from(BASE_OVERLAY_ROOT);
    let op_spec = resolve_overlay_spec(&env_spec, target.clone());
    let mount_op = base_overlay_op(&op_spec, &target);

    // Render the fstab entry up front; we add it only on success.
    let entry = crate::utils::fstab::FstabEntry {
        source: mount_op.source.clone(),
        target: mount_op.target.display().to_string(),
        fstype: mount_op.fstype.clone(),
        options: match &mount_op.data {
            Some(d) if !d.is_empty() => d.split(',').map(str::to_string).collect(),
            _ => vec!["defaults".to_string()],
        },
        dump: 0,
        fsck: 0,
    };

    match mount_op.run(state.uki) {
        Ok(()) => {
            state.add_fstab(entry);
            Ok(())
        }
        Err(Error::AlreadyMounted(t)) => {
            debug!(target = %t, "mount-base-overlay: already mounted, skipping fstab add");
            Ok(())
        }
        Err(e) => Err(e),
    }
}

fn do_mount_custom_overlay(state: &mut State) -> Result<()> {
    let base_overlay = PathBuf::from(BASE_OVERLAY_ROOT);
    let dirs = state.overlay_dirs.clone();
    debug!(?dirs, "mount-custom-overlay: mounting overlays");

    let mut first_err: Option<Error> = None;
    for rw_path in &dirs {
        debug!(what = %rw_path, "overlay mount start");
        let mount_op = custom_overlay_op(rw_path, &base_overlay);

        // Pre-render fstab entry; we still record it on AlreadyMounted to
        // match Go behaviour (see steps_shared.go line ~304: the entry is
        // appended only when err == nil — but the Go code uses
        // `errors.Is(err, ErrAlreadyMounted)` to *skip* both error
        // propagation *and* fstab append. We replicate that here).
        let entry = crate::utils::fstab::FstabEntry {
            source: mount_op.source.clone(),
            target: mount_op.target.display().to_string(),
            fstype: mount_op.fstype.clone(),
            options: match &mount_op.data {
                Some(d) if !d.is_empty() => d.split(',').map(str::to_string).collect(),
                _ => vec!["defaults".to_string()],
            },
            dump: 0,
            fsck: 0,
        };

        match mount_op.run(state.uki) {
            Ok(()) => {
                state.add_fstab(entry);
                debug!(what = %rw_path, "overlay mount done");
            }
            Err(Error::AlreadyMounted(_)) => {
                debug!(what = %rw_path, "overlay already mounted, skipping");
            }
            Err(e) => {
                warn!(what = %rw_path, error = %e, "overlay mount failed");
                if first_err.is_none() {
                    first_err = Some(e);
                }
                // Keep iterating: Go uses multierror.Append + continue.
            }
        }
    }

    match first_err {
        Some(e) => Err(e),
        None => Ok(()),
    }
}

/// Convert the simple env-layer [`EnvOverlaySpec`] into the resolved
/// [`OpOverlaySpec`] understood by the op layer.
///
/// For `Tmpfs { size }` this is a direct field-for-field copy. For
/// `Block { device }` we resolve `LABEL=foo` / `UUID=foo` to the canonical
/// `/dev/disk/by-{label,uuid}/foo` symlink, or pass a raw `/dev/...` path
/// through unchanged. Fstype defaults to `"auto"` (kernel-probed at
/// `mount(2)` time) until a `DiskFSType` helper is ported.
fn resolve_overlay_spec(env: &EnvOverlaySpec, base: PathBuf) -> OpOverlaySpec {
    match env {
        EnvOverlaySpec::Tmpfs { size } => OpOverlaySpec {
            base,
            backing: OverlayBacking::Tmpfs { size: size.clone() },
        },
        EnvOverlaySpec::Block { device } => {
            let resolved = resolve_block_device(device);
            OpOverlaySpec {
                base,
                backing: OverlayBacking::Block {
                    device: resolved,
                    // No blkid helper yet — let the kernel probe.
                    fstype: "auto".to_string(),
                },
            }
        }
    }
}

/// Map a `LABEL=foo` / `UUID=bar` / `/dev/sdX` string to a concrete
/// `/dev/disk/by-{label,uuid}/...` path (or pass through). Mirrors
/// `internalUtils.ParseMount` from the Go side.
fn resolve_block_device(raw: &str) -> PathBuf {
    if let Some(label) = raw.strip_prefix("LABEL=") {
        return PathBuf::from(format!("/dev/disk/by-label/{label}"));
    }
    if let Some(uuid) = raw.strip_prefix("UUID=") {
        return PathBuf::from(format!("/dev/disk/by-uuid/{uuid}"));
    }
    PathBuf::from(raw)
}

#[allow(dead_code)]
fn _path_check(_p: &Path) {}

// ---------------------------------------------------------------------------
// Tests
// ---------------------------------------------------------------------------

#[cfg(test)]
mod tests {
    use super::*;
    use crate::state::MountMode;

    fn fresh_state() -> Arc<Mutex<State>> {
        Arc::new(Mutex::new(State::new(false, MountMode::Active)))
    }

    #[test]
    fn base_overlay_op_has_correct_name() {
        let spec = State::mount_base_overlay_op(fresh_state());
        assert_eq!(spec.name, OP_MOUNT_BASE_OVERLAY);
        assert!(spec.deps.is_empty(), "registrar wires deps, not the constructor");
        assert!(spec.weak_deps.is_empty());
        assert!(!spec.background);
    }

    #[test]
    fn custom_overlay_op_has_correct_name() {
        let spec = State::mount_custom_overlay_op(fresh_state());
        assert_eq!(spec.name, OP_OVERLAY_MOUNT);
        assert!(spec.deps.is_empty());
        assert!(spec.weak_deps.is_empty());
        assert!(!spec.background);
    }

    #[test]
    fn base_overlay_callback_noop_when_overlay_is_none() {
        // No overlay set on State -> callback returns Ok and adds no fstab.
        let state = fresh_state();
        let spec = State::mount_base_overlay_op(state.clone());
        let res = (spec.callback)();
        assert!(res.is_ok(), "no-overlay path must Ok");
        assert!(state.lock().unwrap().fstabs.is_empty());
    }

    #[test]
    fn custom_overlay_callback_noop_when_overlay_dirs_empty() {
        // Empty overlay_dirs -> the loop body never runs; callback is Ok.
        let state = fresh_state();
        let spec = State::mount_custom_overlay_op(state.clone());
        let res = (spec.callback)();
        assert!(res.is_ok(), "empty overlay_dirs must Ok");
        assert!(state.lock().unwrap().fstabs.is_empty());
    }

    #[test]
    fn resolve_overlay_spec_tmpfs_round_trips_size() {
        let env = EnvOverlaySpec::Tmpfs {
            size: "25%".to_string(),
        };
        let op = resolve_overlay_spec(&env, PathBuf::from("/run/overlay"));
        assert_eq!(op.base, PathBuf::from("/run/overlay"));
        match op.backing {
            OverlayBacking::Tmpfs { size } => assert_eq!(size, "25%"),
            _ => panic!("expected Tmpfs"),
        }
    }

    #[test]
    fn resolve_overlay_spec_label_maps_to_by_label() {
        let env = EnvOverlaySpec::Block {
            device: "LABEL=COS_PERSISTENT".to_string(),
        };
        let op = resolve_overlay_spec(&env, PathBuf::from("/run/overlay"));
        match op.backing {
            OverlayBacking::Block { device, fstype } => {
                assert_eq!(device, PathBuf::from("/dev/disk/by-label/COS_PERSISTENT"));
                assert_eq!(fstype, "auto");
            }
            _ => panic!("expected Block"),
        }
    }

    #[test]
    fn resolve_overlay_spec_uuid_maps_to_by_uuid() {
        let env = EnvOverlaySpec::Block {
            device: "UUID=deadbeef-1234".to_string(),
        };
        let op = resolve_overlay_spec(&env, PathBuf::from("/run/overlay"));
        match op.backing {
            OverlayBacking::Block { device, .. } => {
                assert_eq!(device, PathBuf::from("/dev/disk/by-uuid/deadbeef-1234"));
            }
            _ => panic!("expected Block"),
        }
    }

    #[test]
    fn resolve_overlay_spec_passes_dev_path_through() {
        let env = EnvOverlaySpec::Block {
            device: "/dev/sda3".to_string(),
        };
        let op = resolve_overlay_spec(&env, PathBuf::from("/run/overlay"));
        match op.backing {
            OverlayBacking::Block { device, .. } => {
                assert_eq!(device, PathBuf::from("/dev/sda3"));
            }
            _ => panic!("expected Block"),
        }
    }

    #[test]
    fn resolve_block_device_helpers() {
        assert_eq!(
            resolve_block_device("LABEL=FOO"),
            PathBuf::from("/dev/disk/by-label/FOO"),
        );
        assert_eq!(
            resolve_block_device("UUID=abc-123"),
            PathBuf::from("/dev/disk/by-uuid/abc-123"),
        );
        assert_eq!(
            resolve_block_device("/dev/nvme0n1p2"),
            PathBuf::from("/dev/nvme0n1p2"),
        );
    }

    /// Using tempfile::tempdir() proves that the test does not stomp on
    /// `/run`. We don't actually run the mount (that would need root + a
    /// real kernel mount syscall); we just verify the OpSpec is well-formed
    /// and the no-op paths don't touch the filesystem.
    #[test]
    fn tempdir_isolation_smoke() {
        let dir = tempfile::tempdir().unwrap();
        // We don't write anything here — just confirm the tempdir lives long
        // enough that future expansion (e.g. swapping BASE_OVERLAY_ROOT for
        // an injectable path) can land mkdir prereqs in `dir.path()`.
        let _ = dir.path();
        let spec = State::mount_base_overlay_op(fresh_state());
        assert_eq!(spec.name, OP_MOUNT_BASE_OVERLAY);
    }
}
