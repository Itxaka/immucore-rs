//! DAG steps for the custom-mount and bind-mount pipeline.
//!
//! Ports the two Go callbacks in `pkg/state/steps_shared.go`:
//!
//! - `MountCustomMountsDagStep` — iterates `state.custom_mounts` (populated
//!   from the `VOLUMES` / `CUSTOM_MOUNTS` env keys) and mounts each one. The
//!   fstype/options heuristics live in [`crate::op::custom::custom_mount_op`];
//!   this step is just the loop, with the Go "ignore failures on `COS_OEM`"
//!   carve-out preserved.
//!
//! - `MountCustomBindsDagStep` — iterates `state.bind_mounts` (populated from
//!   `PERSISTENT_STATE_PATHS` + `CUSTOM_BIND_PATHS`/`CUSTOM_BIND_MOUNTS`) and
//!   bind-mounts each persistent-state backing dir onto its rootfs target.
//!   When `state.apply_env_layout` recorded `(p, p)` (i.e. source == target,
//!   the raw path straight from the env file), we resolve the real source via
//!   [`crate::op::bind::bind_backing_path`] against
//!   [`crate::constants::PERSISTENT_STATE_TARGET`]. When the source and
//!   target differ we assume the caller already resolved them and pass through.
//!
//! Error policy mirrors the Go original:
//! - `AlreadyMounted` is downgraded to a debug log; the fstab entry is still
//!   recorded (Go's `MountOPWithFstab` returns the entry on already-mounted).
//! - Per-entry errors are accumulated into a single error string returned from
//!   the callback. We do not abort on the first failure — every mount attempt
//!   runs so a single broken disk does not block the rest of the boot.
//! - For custom mounts, failures on a `COS_OEM` source are intentionally
//!   swallowed (Go calls this out: OEM is not mandatory).
//!
//! All work is done in private helpers taking `&mut State`; the public
//! `*_op` constructors just lock the `Arc<Mutex<State>>` from inside the
//! callback closure.

use std::path::{Path, PathBuf};
use std::sync::{Arc, Mutex};

use tracing::{debug, info, warn};

use crate::constants::{OP_CUSTOM_MOUNTS, OP_MOUNT_BIND, PERSISTENT_STATE_TARGET};
use crate::dag::OpSpec;
use crate::env_layout::CustomMount;
use crate::error::Error;
use crate::op::bind::{bind_backing_path, bind_mount_target, mount_bind_op};
use crate::op::custom::custom_mount_op;
use crate::state::State;

impl State {
    /// Mount each entry from `state.custom_mounts` (VOLUMES / CUSTOM_MOUNTS
    /// in cos-layout.env). Mirrors `MountCustomMountsDagStep` in
    /// `pkg/state/steps_shared.go`.
    ///
    /// The returned [`OpSpec`] carries the [`OP_CUSTOM_MOUNTS`] name and an
    /// `FnOnce` callback that re-locks `state` for the duration of the mount
    /// loop. Deps must be wired by the caller (the DAG registrar) — the Go
    /// original adds `WithDeps(OpLoadConfig)`.
    pub fn mount_custom_mounts_op(state: Arc<Mutex<Self>>) -> OpSpec {
        OpSpec::new(OP_CUSTOM_MOUNTS, move || {
            let mut s = state
                .lock()
                .map_err(|e| boxed(format!("state mutex poisoned: {e}")))?;
            run_custom_mounts(&mut s).map_err(boxed)
        })
    }

    /// Bind-mount each entry from `state.bind_mounts` so the persistent
    /// state partition shadows the rootfs directories listed in
    /// PERSISTENT_STATE_PATHS + CUSTOM_BIND_PATHS. Mirrors
    /// `MountCustomBindsDagStep` in `pkg/state/steps_shared.go`.
    ///
    /// Deps in the Go original are
    /// `(OpOverlayMount, OpCustomMounts, OpLoadConfig)` — the registrar adds
    /// them via [`OpSpec::with_deps`].
    pub fn mount_custom_binds_op(state: Arc<Mutex<Self>>) -> OpSpec {
        OpSpec::new(OP_MOUNT_BIND, move || {
            let mut s = state
                .lock()
                .map_err(|e| boxed(format!("state mutex poisoned: {e}")))?;
            run_custom_binds(&mut s).map_err(boxed)
        })
    }
}

// ---------------------------------------------------------------------------
// Private helpers
// ---------------------------------------------------------------------------

/// Run the custom-mounts loop. Accumulates failures into a single string;
/// `COS_OEM` failures are tolerated (matches Go's "OEM not mandatory" rule).
fn run_custom_mounts(s: &mut State) -> Result<(), String> {
    debug!(n = s.custom_mounts.len(), "custom: mounting custom mounts");

    let uki = s.uki;
    // Clone so we don't hold a shared borrow of `s.custom_mounts` while we
    // mutate `s.fstabs` and call `s.path(...)` inside the loop.
    let mounts: Vec<CustomMount> = s.custom_mounts.clone();
    let mut errors: Vec<String> = Vec::new();

    for m in &mounts {
        debug!(what = %m.source, where_ = %m.target, "custom: mount start");

        // Rebase the target under `state.rootdir` and ensure the dir exists.
        let target = s.path(&m.target);
        if let Err(e) = mkdir_p(&target) {
            // Skip mounting if we couldn't even prepare the target.
            warn!(target = %target.display(), error = %e, "custom: mkdir failed");
            if !m.source.contains("COS_OEM") {
                errors.push(format!("mkdir {}: {}", target.display(), e));
            }
            continue;
        }

        // Build an effective CustomMount with the rebased target so the
        // MountOperation has the right absolute path.
        let rebased = CustomMount {
            source: m.source.clone(),
            target: target.to_string_lossy().into_owned(),
            fstype: m.fstype.clone(),
            options: m.options.clone(),
        };

        let op = custom_mount_op(&rebased);
        let fstab_entry = fstab_from_op(&op);

        match op.run(uki) {
            Ok(()) => {
                s.fstabs.push(fstab_entry);
                debug!(what = %m.source, where_ = %m.target, "custom: mount done");
            }
            Err(Error::AlreadyMounted(t)) => {
                debug!(target = %t, "custom: already mounted, recording fstab anyway");
                s.fstabs.push(fstab_entry);
            }
            Err(e) => {
                // OEM is best-effort — Go ignores its failures so old installs
                // without KMS cmdline config can still boot.
                if m.source.contains("COS_OEM") {
                    warn!(what = %m.source, error = %e, "custom: COS_OEM mount failed (ignored)");
                } else {
                    warn!(what = %m.source, error = %e, "custom: mount failed");
                    errors.push(format!("{}: {}", m.source, e));
                }
            }
        }
    }

    if errors.is_empty() {
        info!(n = mounts.len(), "custom: all custom mounts processed");
        Ok(())
    } else {
        Err(errors.join("; "))
    }
}

/// Run the bind-mounts loop. AlreadyMounted is downgraded to a debug log;
/// other errors are accumulated and returned as a single string.
fn run_custom_binds(s: &mut State) -> Result<(), String> {
    debug!(n = s.bind_mounts.len(), "bind: mounting custom binds");

    let uki = s.uki;
    let rootdir = s.rootdir.clone();
    // Clone so the borrow checker is happy while we mutate fstabs.
    let binds: Vec<(PathBuf, PathBuf)> = s.bind_mounts.clone();
    let mut errors: Vec<String> = Vec::new();

    for (source, target) in &binds {
        debug!(
            source = %source.display(),
            target = %target.display(),
            "bind: mount start",
        );

        let (resolved_source, resolved_target) = resolve_bind_paths(source, target, &rootdir);

        // Ensure backing dir and target dir both exist.
        if let Err(e) = mkdir_p(&resolved_source) {
            warn!(path = %resolved_source.display(), error = %e, "bind: source mkdir failed");
            errors.push(format!("mkdir {}: {}", resolved_source.display(), e));
            continue;
        }
        if let Err(e) = mkdir_p(&resolved_target) {
            warn!(path = %resolved_target.display(), error = %e, "bind: target mkdir failed");
            errors.push(format!("mkdir {}: {}", resolved_target.display(), e));
            continue;
        }

        let op = mount_bind_op(&resolved_source, &resolved_target);
        let fstab_entry = fstab_from_op(&op);

        match op.run(uki) {
            Ok(()) => {
                s.fstabs.push(fstab_entry);
                debug!(
                    source = %resolved_source.display(),
                    target = %resolved_target.display(),
                    "bind: mount done",
                );
            }
            Err(Error::AlreadyMounted(t)) => {
                debug!(target = %t, "bind: already mounted, skipping fstab");
                // Matches Go: bind step only appends fstab on Run() success.
            }
            Err(e) => {
                warn!(
                    source = %resolved_source.display(),
                    target = %resolved_target.display(),
                    error = %e,
                    "bind: mount failed",
                );
                errors.push(format!(
                    "{} -> {}: {}",
                    resolved_source.display(),
                    resolved_target.display(),
                    e
                ));
            }
        }
    }

    if errors.is_empty() {
        info!(n = binds.len(), "bind: all bind mounts processed");
        Ok(())
    } else {
        Err(errors.join("; "))
    }
}

/// Decide the on-disk source and target for one `(source, target)` pair from
/// `state.bind_mounts`.
///
/// `apply_env_layout` currently records `(p, p)` because at parse time we only
/// know the rootfs path — the real persistent-state backing dir lives at
/// `<rootdir>/<PERSISTENT_STATE_TARGET>/<sanitized>.bind`. When we see
/// `source == target` we treat the value as that raw rootfs path and resolve;
/// when they differ we assume an upstream step already did the resolution and
/// pass them through, only rebasing the target under `rootdir` if it isn't
/// already absolute-under-rootdir.
fn resolve_bind_paths(source: &Path, target: &Path, rootdir: &Path) -> (PathBuf, PathBuf) {
    if source == target {
        // Typical case: raw `/etc`, `/home`, etc. from cos-layout.env.
        let mp = target.to_string_lossy();
        let backing = bind_backing_path(&mp, rootdir, PERSISTENT_STATE_TARGET);
        let mountpoint = bind_mount_target(&mp, rootdir);
        (backing, mountpoint)
    } else {
        // Already-resolved: pass through, but rebase the target if it's not
        // already under rootdir.
        let target_rebased = if target.starts_with(rootdir) {
            target.to_path_buf()
        } else {
            let stripped = target.strip_prefix("/").unwrap_or(target);
            rootdir.join(stripped)
        };
        (source.to_path_buf(), target_rebased)
    }
}

/// `mkdir -p` wrapper that returns `Ok(())` if the dir already exists.
fn mkdir_p(p: &Path) -> std::io::Result<()> {
    if p.as_os_str().is_empty() {
        return Ok(());
    }
    match std::fs::create_dir_all(p) {
        Ok(()) => Ok(()),
        Err(e) if e.kind() == std::io::ErrorKind::AlreadyExists => Ok(()),
        Err(e) => Err(e),
    }
}

/// Build an [`crate::utils::fstab::FstabEntry`] from a built [`crate::op::mount::MountOperation`].
///
/// Duplicates the rendering logic of `op::mount::render_fstab` (which is
/// `pub(crate)` private to that module). We could expose it but it is small
/// enough to inline here and keeps the op module surface tight.
fn fstab_from_op(op: &crate::op::mount::MountOperation) -> crate::utils::fstab::FstabEntry {
    let opts: Vec<String> = match &op.data {
        Some(d) if !d.is_empty() => d.split(',').map(|s| s.to_string()).collect(),
        _ => vec!["defaults".to_string()],
    };
    crate::utils::fstab::FstabEntry {
        source: op.source.clone(),
        target: op.target.display().to_string(),
        fstype: op.fstype.clone(),
        options: opts,
        dump: 0,
        fsck: 0,
    }
}

/// Box a string error into the trait-object error the DAG callback signature
/// requires.
fn boxed<S: Into<String>>(msg: S) -> Box<dyn std::error::Error + Send + Sync> {
    Box::<dyn std::error::Error + Send + Sync>::from(msg.into())
}

// ---------------------------------------------------------------------------
// Tests
// ---------------------------------------------------------------------------

#[cfg(test)]
mod tests {
    use super::*;
    use crate::env_layout::CustomMount;
    use crate::state::{MountMode, State};
    use std::sync::{Arc, Mutex};

    /// Build a `State` whose `rootdir` is a fresh tempdir. The tempdir is
    /// returned alongside the state so the test keeps it alive.
    fn state_with_tempdir() -> (State, tempfile::TempDir) {
        let tmp = tempfile::tempdir().unwrap();
        let mut s = State::new(false, MountMode::Active);
        s.rootdir = tmp.path().to_path_buf();
        (s, tmp)
    }

    #[test]
    fn custom_mounts_op_has_correct_name() {
        let (s, _tmp) = state_with_tempdir();
        let op = State::mount_custom_mounts_op(Arc::new(Mutex::new(s)));
        assert_eq!(op.name, OP_CUSTOM_MOUNTS);
        assert!(op.deps.is_empty()); // Caller wires deps via with_deps.
    }

    #[test]
    fn custom_binds_op_has_correct_name() {
        let (s, _tmp) = state_with_tempdir();
        let op = State::mount_custom_binds_op(Arc::new(Mutex::new(s)));
        assert_eq!(op.name, OP_MOUNT_BIND);
        assert!(op.deps.is_empty());
    }

    /// Unprivileged `mount(2)` returns EPERM. The callback must surface that
    /// as a boxed `Err`, never panic.
    #[test]
    fn custom_mounts_callback_surfaces_mount_errors_as_err() {
        let (mut s, _tmp) = state_with_tempdir();
        s.custom_mounts.push(CustomMount {
            source: "LABEL=NOPE".to_string(),
            target: "/data".to_string(),
            fstype: Some("ext4".to_string()),
            options: vec![],
        });

        let arc = Arc::new(Mutex::new(s));
        let op = State::mount_custom_mounts_op(Arc::clone(&arc));
        let res = (op.callback)();
        // Either it succeeded (unlikely, would require root + a real device)
        // or it surfaced an Err — never panicked.
        match res {
            Ok(()) => {
                // If we're root in CI on a weird env, fine — just check fstab
                // got written.
                let s = arc.lock().unwrap();
                assert_eq!(s.fstabs.len(), 1);
            }
            Err(e) => {
                let msg = e.to_string();
                assert!(
                    !msg.is_empty(),
                    "boxed error should have a non-empty message"
                );
            }
        }
    }

    /// `COS_OEM` failures are intentionally tolerated — Go does the same for
    /// backwards compat with old installs.
    #[test]
    fn custom_mounts_callback_tolerates_cos_oem_failure() {
        let (mut s, _tmp) = state_with_tempdir();
        s.custom_mounts.push(CustomMount {
            source: "LABEL=COS_OEM".to_string(),
            target: "/oem".to_string(),
            fstype: Some("ext4".to_string()),
            options: vec![],
        });

        let arc = Arc::new(Mutex::new(s));
        let op = State::mount_custom_mounts_op(Arc::clone(&arc));
        let res = (op.callback)();
        // Unprivileged: mount fails with EPERM but we ignore COS_OEM failures.
        // Therefore the loop should return Ok.
        // (If we ARE root, the mount may still fail for other reasons — also
        // ignored.)
        assert!(res.is_ok(), "COS_OEM failures must not surface: {res:?}");
    }

    #[test]
    fn custom_mounts_callback_with_no_entries_is_ok() {
        let (s, _tmp) = state_with_tempdir();
        let arc = Arc::new(Mutex::new(s));
        let op = State::mount_custom_mounts_op(Arc::clone(&arc));
        let res = (op.callback)();
        assert!(res.is_ok());
    }

    #[test]
    fn custom_binds_callback_with_no_entries_is_ok() {
        let (s, _tmp) = state_with_tempdir();
        let arc = Arc::new(Mutex::new(s));
        let op = State::mount_custom_binds_op(Arc::clone(&arc));
        let res = (op.callback)();
        assert!(res.is_ok());
    }

    /// A single bind whose source==target should be resolvable into a
    /// backing dir under `<rootdir>/<PERSISTENT_STATE_TARGET>/<sanitized>.bind`
    /// and the target should be `<rootdir>/<path>`.
    #[test]
    fn resolve_bind_paths_handles_identical_source_target() {
        let rootdir = PathBuf::from("/sysroot");
        let p = PathBuf::from("/etc");
        let (src, tgt) = resolve_bind_paths(&p, &p, &rootdir);
        assert_eq!(
            src,
            PathBuf::from("/sysroot/usr/local/.state/etc.bind"),
            "source should resolve to backing dir under PERSISTENT_STATE_TARGET"
        );
        assert_eq!(tgt, PathBuf::from("/sysroot/etc"));
    }

    #[test]
    fn resolve_bind_paths_handles_already_resolved_paths() {
        let rootdir = PathBuf::from("/sysroot");
        let src = PathBuf::from("/sysroot/usr/local/.state/etc.bind");
        let tgt = PathBuf::from("/sysroot/etc");
        let (rs, rt) = resolve_bind_paths(&src, &tgt, &rootdir);
        assert_eq!(rs, src, "already-resolved source passes through");
        assert_eq!(rt, tgt, "already-rooted target passes through");
    }

    #[test]
    fn resolve_bind_paths_rebases_unrooted_target() {
        let rootdir = PathBuf::from("/sysroot");
        let src = PathBuf::from("/some/backing");
        let tgt = PathBuf::from("/etc");
        let (rs, rt) = resolve_bind_paths(&src, &tgt, &rootdir);
        assert_eq!(rs, src);
        // Differing src/tgt -> already-resolved branch, but unrooted target
        // still gets rebased under rootdir.
        assert_eq!(rt, PathBuf::from("/sysroot/etc"));
    }

    #[test]
    fn custom_binds_callback_surfaces_mount_errors_as_err() {
        let (mut s, _tmp) = state_with_tempdir();
        // (source, target) with source==target triggers the resolver — the
        // backing dir will be created under the tempdir, the actual bind
        // mount(2) will fail unprivileged.
        s.bind_mounts
            .push((PathBuf::from("/etc"), PathBuf::from("/etc")));

        let arc = Arc::new(Mutex::new(s));
        let op = State::mount_custom_binds_op(Arc::clone(&arc));
        let res = (op.callback)();
        // Unprivileged: should surface error string, not panic.
        match res {
            Ok(()) => {
                // Root or otherwise successful — fstab recorded.
                let s = arc.lock().unwrap();
                assert_eq!(s.fstabs.len(), 1);
            }
            Err(e) => {
                let msg = e.to_string();
                assert!(!msg.is_empty());
            }
        }
    }

    #[test]
    fn mkdir_p_is_idempotent() {
        let tmp = tempfile::tempdir().unwrap();
        let p = tmp.path().join("a/b/c");
        mkdir_p(&p).unwrap();
        mkdir_p(&p).unwrap(); // second call must not fail
        assert!(p.exists());
    }

    #[test]
    fn mkdir_p_empty_path_is_noop() {
        // Empty `PathBuf` should not error — we treat it as "nothing to do".
        mkdir_p(Path::new("")).unwrap();
    }

    #[test]
    fn fstab_from_op_uses_defaults_when_no_data() {
        let op = crate::op::mount::MountOperation::new("/dev/sda1", "/mnt", "ext4");
        let e = fstab_from_op(&op);
        assert_eq!(e.source, "/dev/sda1");
        assert_eq!(e.target, "/mnt");
        assert_eq!(e.fstype, "ext4");
        assert_eq!(e.options, vec!["defaults".to_string()]);
    }

    #[test]
    fn fstab_from_op_splits_data_by_comma() {
        let op = crate::op::mount::MountOperation::new("tmpfs", "/run", "tmpfs")
            .with_data("size=20%,nosuid");
        let e = fstab_from_op(&op);
        assert_eq!(e.options, vec!["size=20%".to_string(), "nosuid".to_string()]);
    }
}
