//! Mount DAG steps.
//!
//! Ports three DAG step methods from the Go original:
//!
//! - `MountTmpfsDagStep` (`pkg/state/steps.go::MountTmpfsDagStep`):
//!   mounts a tmpfs on `/tmp` so early-boot scratch is writable. Trivial in
//!   shape; uses [`crate::constants::OP_MOUNT_TMPFS`].
//! - `MountRootDagStep`  (`pkg/state/steps.go::MountRootDagStep`):
//!   the three-phase mount-the-rootfs sequence:
//!     1. mount the state partition (`COS_STATE` / `COS_RECOVERY`) RO at
//!        `<rootdir>/run/initramfs/cos-state` so we can find the loop image,
//!     2. `losetup -f` the active/passive/recovery image and `udevadm trigger`
//!        so the loop label shows up under `/dev/disk/by-label`,
//!     3. mount the loop's by-label device at `<rootdir>` as the real root.
//!   Uses [`crate::constants::OP_MOUNT_STATE`],
//!   [`crate::constants::OP_DISCOVER_STATE`], [`crate::constants::OP_MOUNT_ROOT`].
//! - `MountOemDagStep`   (`pkg/state/steps_shared.go::MountOemDagStep`):
//!   mounts `COS_OEM` (or the cmdline-overridden label) at `<rootdir>/oem`.
//!   No-op for LiveCD and when no OEM label is configured. Uses
//!   [`crate::constants::OP_MOUNT_OEM`].
//!
//! # API shape
//!
//! Each step is exposed as `pub fn <step>_op(state: Arc<Mutex<State>>) ->
//! OpSpec`. The returned [`OpSpec`] has its name set but no deps; the DAG
//! registrar (`crate::dag::registrar`) is responsible for wiring deps with
//! `OpSpec::with_deps([...])` / `OpSpec::with_weak_deps([...])` before
//! handing it to [`DagBuilder::add`]. This split mirrors how the Go side
//! registers the same step in different shapes depending on whether OEM is
//! encrypted (see `dag_normal_boot.go`).
//!
//! # Concurrency
//!
//! The DAG executor calls each callback exactly once on a per-layer thread
//! (`std::thread::scope`). [`State`] is `!Clone`, so we share it via
//! `Arc<Mutex<State>>`. Each callback locks the mutex for the duration of
//! its work — within a layer, ops that touch state run serially under the
//! lock, but ops in different layers can run concurrently with the lock
//! released between calls.
//!
//! Actual mount logic lives in private helper functions taking `&mut State`
//! so they can be exercised in tests without round-tripping the Arc/Mutex.

use std::sync::{Arc, Mutex};
use std::time::Duration;

use nix::mount::MsFlags;
use tracing::{debug, info, warn};

use crate::cmdline::Cmdline;
use crate::constants;
use crate::dag::OpSpec;
use crate::error::{Error, Result};
use crate::op::MountOperation;
use crate::state::State;
use crate::utils::exec;

/// Default OEM mount timeout (seconds) when the cmdline doesn't override.
/// Mirrors Go `GetOemTimeout` default in `internal/utils/mounts.go`.
const DEFAULT_OEM_TIMEOUT_SECS: u64 = 5;

/// Timeout for the state-partition mount. Matches Go's 60s in
/// `MountRootDagStep`.
const STATE_MOUNT_TIMEOUT_SECS: u64 = 60;

/// Timeout for the loop-device root mount. Matches Go's 10s in
/// `MountRootDagStep`.
const ROOT_MOUNT_TIMEOUT_SECS: u64 = 10;

/// Timeout for the tmpfs `/tmp` mount. Matches Go's 10s in `MountTmpfsDagStep`.
const TMPFS_MOUNT_TIMEOUT_SECS: u64 = 10;

impl State {
    /// Build the [`OpSpec`] for the mount-tmpfs step.
    ///
    /// Mounts a tmpfs at `/tmp` so the early-boot environment has writable
    /// scratch space. The registrar attaches any deps it needs.
    ///
    /// Mirrors Go `MountTmpfsDagStep` (`pkg/state/steps.go`).
    pub fn mount_tmpfs_op(state: Arc<Mutex<Self>>) -> OpSpec {
        OpSpec::new(constants::OP_MOUNT_TMPFS, move || {
            let mut guard = state.lock().expect("state mutex poisoned");
            run_mount_tmpfs(&mut guard).map_err(|e| boxed(e))
        })
    }

    /// Build the [`OpSpec`] for the mount-state step (phase 1 of root mount).
    ///
    /// Mounts the state partition (`/dev/disk/by-label/COS_STATE` for
    /// active/passive, `/dev/disk/by-label/COS_RECOVERY` for recovery) at
    /// `<rootdir>/run/initramfs/cos-state`. The image file lives inside this
    /// partition; the discover-state step finds it and `losetup`s it.
    ///
    /// Mirrors the `OpMountState` half of Go's `MountRootDagStep`.
    pub fn mount_state_op(state: Arc<Mutex<Self>>) -> OpSpec {
        OpSpec::new(constants::OP_MOUNT_STATE, move || {
            let mut guard = state.lock().expect("state mutex poisoned");
            run_mount_state(&mut guard).map_err(|e| boxed(e))
        })
    }

    /// Build the [`OpSpec`] for the discover-state step (phase 2 of root mount).
    ///
    /// `losetup -f <image>` on the active/passive/recovery image inside the
    /// state partition, then `udevadm trigger` to materialise the by-label
    /// symlinks. After this runs, `<TargetDevice>` (e.g.
    /// `/dev/disk/by-label/COS_ACTIVE`) is expected to exist.
    ///
    /// Mirrors the `OpDiscoverState` half of Go's `MountRootDagStep`.
    pub fn discover_state_op(state: Arc<Mutex<Self>>) -> OpSpec {
        OpSpec::new(constants::OP_DISCOVER_STATE, move || {
            let mut guard = state.lock().expect("state mutex poisoned");
            run_discover_state(&mut guard).map_err(|e| boxed(e))
        })
    }

    /// Build the [`OpSpec`] for the mount-root step (phase 3 of root mount).
    ///
    /// Mounts the loop device (by-label) at `<rootdir>` (`/sysroot` for
    /// normal boot, `/` for UKI — though UKI does not use this step). Once
    /// this succeeds the rootfs tree is browsable.
    ///
    /// Mirrors the `OpMountRoot` half of Go's `MountRootDagStep`. Note the
    /// hardcoded `ext4` fstype with a Go-source TODO: blkid'ing the loop
    /// before it is mounted races us in some configurations, so the Go
    /// original opts to assume ext4 and we keep the same compromise.
    pub fn mount_root_op(state: Arc<Mutex<Self>>) -> OpSpec {
        OpSpec::new(constants::OP_MOUNT_ROOT, move || {
            let mut guard = state.lock().expect("state mutex poisoned");
            run_mount_root(&mut guard).map_err(|e| boxed(e))
        })
    }

    /// Build the [`OpSpec`] for the wait-for-sysroot step.
    ///
    /// Polls `state.rootdir` and `state.rootdir/system` until both exist or
    /// the timeout fires. Used by the live-media DAG (and as a soft signal
    /// elsewhere): dracut's `live` module mounts the squashfs onto
    /// `/sysroot` from outside our control, so we have to wait for it
    /// before running any step that touches `state.rootdir`. The Go
    /// original lives in `pkg/state/steps.go::WaitForSysrootDagStep`.
    ///
    /// Timeout default 120 s, overridable via `rd.immucore.sysrootwait=<seconds>`.
    pub fn wait_for_sysroot_op(state: Arc<Mutex<Self>>) -> OpSpec {
        OpSpec::new(constants::OP_WAIT_FOR_SYSROOT, move || {
            let guard = state.lock().expect("state mutex poisoned");
            run_wait_for_sysroot(&guard).map_err(|e| boxed(e))
        })
    }

    /// Build the [`OpSpec`] for the mount-oem step.
    ///
    /// Mounts the OEM partition (label from cmdline, default `COS_OEM`) at
    /// `<rootdir>/oem`. No-op for LiveCD boots and when no OEM label is
    /// configured. Errors are tolerated by the caller: OEM is not strictly
    /// required for boot, just for cloud-init configuration.
    ///
    /// Mirrors Go `MountOemDagStep` (`pkg/state/steps_shared.go`).
    pub fn mount_oem_op(state: Arc<Mutex<Self>>) -> OpSpec {
        OpSpec::new(constants::OP_MOUNT_OEM, move || {
            let mut guard = state.lock().expect("state mutex poisoned");
            run_mount_oem(&mut guard).map_err(|e| boxed(e))
        })
    }
}

// ---------------------------------------------------------------------------
// Private helpers — the actual mount logic, taking `&mut State` so unit tests
// can drive them without locking an Arc/Mutex.
// ---------------------------------------------------------------------------

/// Mount a tmpfs at `/tmp` and accumulate the fstab entry.
///
/// `AlreadyMounted` is logged at debug and treated as success (the
/// `run_with_fstab` wrapper already maps it to success and records the
/// fstab entry, but `MountOperation::run` would otherwise bubble it).
/// Poll `state.rootdir` and `state.rootdir/system` until both exist.
///
/// Mirrors Go `WaitForSysrootDagStep`. Used by the live-media DAG because
/// dracut's `live` module owns the `/sysroot` mount and may not be done
/// when immucore.service fires. Without this, the rootfs / initramfs
/// stages (which expect to chroot into `/sysroot`) race against dracut
/// and spawn fails with ENOENT on the target binary.
///
/// Timeout default 120 s, overridable via `rd.immucore.sysrootwait=<secs>`.
fn run_wait_for_sysroot(s: &State) -> Result<()> {
    use std::path::Path;
    use std::thread;

    let cmd = Cmdline::from_path(&s.cmdline_path).unwrap_or_default();
    let timeout_secs = cmd.sysroot_wait().and_then(|v| v.parse::<u64>().ok()).unwrap_or(120);
    let poll = Duration::from_secs(2);
    let deadline = std::time::Instant::now() + Duration::from_secs(timeout_secs);

    let rootdir = &s.rootdir;
    let system = s.path("system");
    info!(
        rootdir = %rootdir.display(),
        system = %system.display(),
        timeout_secs,
        "waiting for sysroot"
    );

    loop {
        if Path::new(rootdir).exists() && system.exists() {
            info!(rootdir = %rootdir.display(), "sysroot ready");
            return Ok(());
        }
        if std::time::Instant::now() >= deadline {
            return Err(Error::other(format!(
                "wait-for-sysroot timed out after {timeout_secs}s waiting for {} and {}",
                rootdir.display(),
                system.display(),
            )));
        }
        debug!(
            rootdir_exists = Path::new(rootdir).exists(),
            system_exists = system.exists(),
            "sysroot not ready yet"
        );
        thread::sleep(poll);
    }
}

fn run_mount_tmpfs(s: &mut State) -> Result<()> {
    let op = MountOperation::new("tmpfs", "/tmp", "tmpfs")
        .with_data("rw")
        .with_prereq("/tmp");
    match op.run_with_fstab(s.uki, Duration::from_secs(TMPFS_MOUNT_TIMEOUT_SECS)) {
        Ok(entry) => {
            s.add_fstab(entry);
            Ok(())
        }
        Err(Error::AlreadyMounted(p)) => {
            debug!(target = %p, "mount-tmpfs: target already mounted, skipping");
            Ok(())
        }
        Err(e) => Err(e),
    }
}

/// Phase 1: mount the state partition RO at `<rootdir>/run/initramfs/cos-state`.
///
/// The device path is derived from the cmdline-detected boot state:
/// - active / passive → `/dev/disk/by-label/COS_STATE`
/// - recovery         → `/dev/disk/by-label/COS_RECOVERY`
///
/// If neither label can be derived (e.g. UKI / livecd path mistakenly
/// reached this step), we return an `UnsupportedBootMode` so the DAG step
/// is skipped via weak/strong deps.
///
/// Fstype is hardcoded to `ext4` to match Go's `DiskFSType`-then-mount race
/// compromise (see Go source comment on `MountRootDagStep`).
fn run_mount_state(s: &mut State) -> Result<()> {
    let cmd = Cmdline::from_path(&s.cmdline_path).unwrap_or_default();
    let label = cmd.persistent_label().ok_or_else(|| {
        Error::UnsupportedBootMode(format!(
            "cannot derive state-partition label from cmdline boot-state {:?}",
            cmd.boot_state()
        ))
    })?;
    let source = format!("/dev/disk/by-label/{label}");
    let target = s.path("/run/initramfs/cos-state");
    let mount_mode = if cmd.is_debug_rw() { "rw" } else { "ro" };

    let op = MountOperation::new(source, target.clone(), "ext4")
        .with_flags(if mount_mode == "ro" {
            MsFlags::MS_RDONLY
        } else {
            MsFlags::empty()
        })
        .with_prereq(target);

    match op.run_with_fstab(s.uki, Duration::from_secs(STATE_MOUNT_TIMEOUT_SECS)) {
        Ok(entry) => {
            s.add_fstab(entry);
            Ok(())
        }
        Err(Error::AlreadyMounted(p)) => {
            debug!(target = %p, "mount-state: target already mounted, skipping");
            Ok(())
        }
        Err(e) => Err(e),
    }
}

/// Phase 2: `losetup -f <image>` then `udevadm trigger` so the loop
/// device's by-label symlink shows up. Mirrors `OpDiscoverState` in Go.
///
/// If the configured `target_device` is already mounted somewhere (rare,
/// only happens on re-entry / debugging) we skip the losetup and just
/// return.
fn run_discover_state(s: &mut State) -> Result<()> {
    let Some(image) = s.target_image.clone() else {
        // No image configured — caller is expected to populate `target_image`
        // from cmdline before this step runs. Treat as no-op rather than
        // erroring so the DAG can continue and weak-dep on this step.
        debug!("discover-state: no target_image set, skipping");
        return Ok(());
    };

    // Build the path to the image inside the state-partition mount point.
    // `s.path("/run/initramfs/cos-state")` joined with the image path.
    let image_in_state = s.path("/run/initramfs/cos-state").join(
        image
            .strip_prefix("/")
            .unwrap_or(image.as_path()),
    );

    if let Some(target_dev) = s.target_device.as_ref() {
        // Skip losetup if the loop device is already mounted — this matches
        // Go's `IsMounted(s.TargetDevice)` short-circuit. We use the same
        // procfs-backed check used by `MountOperation::run`.
        if crate::op::mount::is_mounted(target_dev).unwrap_or(false) {
            debug!(
                target_device = %target_dev.display(),
                target_image = %image.display(),
                "discover-state: loop already mounted, skipping losetup",
            );
            return Ok(());
        }
    }

    // Best-effort fsck of the image. Errors are logged and ignored — Go
    // does the same (`_ = internalUtils.Fsck(...)`).
    let image_str = image_in_state
        .to_str()
        .ok_or_else(|| Error::Other(format!("non-utf8 image path: {image_in_state:?}")))?;
    if let Err(e) = exec::run("fsck", &["-y", image_str]) {
        debug!(error = %e, image = %image_str, "discover-state: fsck failed (ignored)");
    }

    // `losetup -f <image>` — attach next free loop device. Errors are
    // logged but not fatal: a downstream mount that depends on the loop
    // device will fail with a more useful error.
    if let Err(e) = exec::run("losetup", &["-f", image_str]) {
        warn!(error = %e, image = %image_str, "discover-state: losetup failed");
    }

    // `udevadm trigger` to refresh by-label symlinks. Some platforms don't
    // populate the COS_ACTIVE/PASSIVE label automatically on loop
    // attachment; this kicks udev to do it.
    match exec::run("udevadm", &["trigger"]) {
        Ok(r) => debug!(output = %r.stdout.trim(), "discover-state: udevadm trigger"),
        Err(e) => warn!(error = %e, "discover-state: udevadm trigger failed"),
    }

    info!(
        target_image = %image.display(),
        rootdir = %s.rootdir.display(),
        "discover-state: done",
    );
    Ok(())
}

/// Phase 3: mount the loop device at `<rootdir>`.
///
/// Uses `s.target_device` (set earlier from cmdline / boot-mode detection).
/// Fstype hardcoded to `ext4` — see [`run_mount_state`] for rationale.
fn run_mount_root(s: &mut State) -> Result<()> {
    let target_device = s.target_device.clone().ok_or_else(|| {
        Error::Other("mount-root: target_device is not set".to_string())
    })?;
    let rootdir = s.rootdir.clone();
    let cmd = Cmdline::from_path(&s.cmdline_path).unwrap_or_default();
    let mount_mode = if cmd.is_debug_rw() { "rw" } else { "ro" };

    // Translate the "ro"/"rw" + suid/dev/exec/async mode string to MsFlags.
    // Go passes the options through to `mount(8)`; we hand-roll the
    // equivalent flag set here. `async` is the kernel default (no
    // MS_SYNCHRONOUS), and `suid`/`dev`/`exec` are the inverse of
    // MS_NOSUID/MS_NODEV/MS_NOEXEC — i.e. they mean "do NOT set those
    // flags". So the only flag we actually toggle is MS_RDONLY based on
    // mount_mode.
    let flags = if mount_mode == "ro" {
        MsFlags::MS_RDONLY
    } else {
        MsFlags::empty()
    };

    let target_str = target_device
        .to_str()
        .ok_or_else(|| Error::Other(format!("non-utf8 target device: {target_device:?}")))?
        .to_string();

    let op = MountOperation::new(target_str, rootdir.clone(), "ext4")
        .with_flags(flags)
        .with_prereq(rootdir);

    match op.run_with_fstab(s.uki, Duration::from_secs(ROOT_MOUNT_TIMEOUT_SECS)) {
        Ok(entry) => {
            s.add_fstab(entry);
            Ok(())
        }
        Err(Error::AlreadyMounted(p)) => {
            debug!(target = %p, "mount-root: target already mounted, skipping");
            Ok(())
        }
        Err(e) => Err(e),
    }
}

/// Mount the OEM partition at `<rootdir>/oem`. No-op for LiveCD or when no
/// OEM label is configured.
///
/// OEM label resolution mirrors Go's `GetOemLabel`:
/// - `rd.immucore.oemlabel=` / `rd.cos.oemlabel=` from cmdline, then
/// - fall through to no-op if both are absent. The Go original also
///   consults the kairos-sdk runtime, but that path requires partition
///   probing we have not ported yet; for now an explicit cmdline label is
///   required.
fn run_mount_oem(s: &mut State) -> Result<()> {
    use crate::state::MountMode;

    if s.mount_mode == MountMode::LiveCD {
        debug!("mount-oem: livecd mode, skipping");
        return Ok(());
    }

    let cmd = Cmdline::from_path(&s.cmdline_path).unwrap_or_default();
    let Some(label) = cmd.oem_label() else {
        debug!("mount-oem: no OEM label configured, skipping");
        return Ok(());
    };
    let timeout = cmd.oem_timeout_secs().unwrap_or(DEFAULT_OEM_TIMEOUT_SECS);
    let source = format!("/dev/disk/by-label/{label}");
    let target = s.path("/oem");

    // Mirror Go: "rw,suid,dev,exec,async". Only MS_RDONLY (negated) is
    // relevant in MsFlags terms — see `run_mount_root` for the equivalent
    // reasoning.
    let op = MountOperation::new(source, target.clone(), "ext4")
        .with_flags(MsFlags::empty())
        .with_prereq(target);

    match op.run_with_fstab(s.uki, Duration::from_secs(timeout)) {
        Ok(entry) => {
            s.add_fstab(entry);
            Ok(())
        }
        Err(Error::AlreadyMounted(p)) => {
            debug!(target = %p, "mount-oem: target already mounted, skipping");
            Ok(())
        }
        Err(e) => {
            // OEM mount failure is non-fatal in Go — the registrar adds
            // weak deps so downstream steps still run. Propagate the
            // error so the DAG can mark this op failed, but the registrar
            // wiring (not us) decides whether that stops the boot.
            warn!(error = %e, "mount-oem: mount failed");
            Err(e)
        }
    }
}

/// Convenience: box an `Error` into the `Box<dyn std::error::Error + Send +
/// Sync>` shape that [`OpSpec`] callbacks must return.
fn boxed(e: Error) -> Box<dyn std::error::Error + Send + Sync> {
    Box::new(e)
}

// ===========================================================================
// Tests
// ===========================================================================
//
// These exercise the surface — constructor name correctness and the helper
// short-circuits (no target_device → mount-root errors, LiveCD → mount-oem
// no-op, etc.). They do NOT actually mount anything; tests that touch real
// mount(2) need root and an integration-test harness.

#[cfg(test)]
mod tests {
    use super::*;
    use crate::state::MountMode;
    use std::path::PathBuf;
    use tempfile::TempDir;

    /// Build a `State` wrapped in `Arc<Mutex<>>` with a writable rootdir
    /// pointing at a tempdir, so the helpers can `mkdir -p` prereqs
    /// without root.
    fn arc_state(uki: bool, mode: MountMode) -> (Arc<Mutex<State>>, TempDir) {
        let dir = tempfile::tempdir().unwrap();
        let mut s = State::new(uki, mode);
        // Re-root under the tempdir so prereq mkdirs land somewhere we can
        // clean up. Tests don't actually issue mount(2) (the syscall would
        // EPERM under non-root anyway).
        s.rootdir = dir.path().to_path_buf();
        s.cmdline_path = dir.path().join("cmdline");
        // Write an empty cmdline so Cmdline::from_path doesn't error.
        std::fs::write(&s.cmdline_path, "").unwrap();
        (Arc::new(Mutex::new(s)), dir)
    }

    #[test]
    fn mount_tmpfs_op_name_matches_constant() {
        let (s, _d) = arc_state(false, MountMode::Active);
        let spec = State::mount_tmpfs_op(s);
        assert_eq!(spec.name, constants::OP_MOUNT_TMPFS);
        // Default builder leaves deps empty — the registrar wires them.
        assert!(spec.deps.is_empty());
        assert!(spec.weak_deps.is_empty());
    }

    #[test]
    fn mount_state_op_name_matches_constant() {
        let (s, _d) = arc_state(false, MountMode::Active);
        let spec = State::mount_state_op(s);
        assert_eq!(spec.name, constants::OP_MOUNT_STATE);
    }

    #[test]
    fn discover_state_op_name_matches_constant() {
        let (s, _d) = arc_state(false, MountMode::Active);
        let spec = State::discover_state_op(s);
        assert_eq!(spec.name, constants::OP_DISCOVER_STATE);
    }

    #[test]
    fn mount_root_op_name_matches_constant() {
        let (s, _d) = arc_state(false, MountMode::Active);
        let spec = State::mount_root_op(s);
        assert_eq!(spec.name, constants::OP_MOUNT_ROOT);
    }

    #[test]
    fn mount_oem_op_name_matches_constant() {
        let (s, _d) = arc_state(false, MountMode::Active);
        let spec = State::mount_oem_op(s);
        assert_eq!(spec.name, constants::OP_MOUNT_OEM);
    }

    /// The registrar appends deps after constructor; verify the builder
    /// methods don't choke.
    #[test]
    fn with_deps_wires_strong_dep() {
        let (s, _d) = arc_state(false, MountMode::Active);
        let spec = State::mount_root_op(s).with_deps([constants::OP_DISCOVER_STATE]);
        assert_eq!(spec.deps, vec![constants::OP_DISCOVER_STATE.to_string()]);
    }

    /// `run_mount_oem` is a no-op for LiveCD boots regardless of cmdline.
    #[test]
    fn run_mount_oem_livecd_short_circuits() {
        let dir = tempfile::tempdir().unwrap();
        let mut s = State::new(false, MountMode::LiveCD);
        s.rootdir = dir.path().to_path_buf();
        s.cmdline_path = dir.path().join("cmdline");
        std::fs::write(&s.cmdline_path, "rd.immucore.oemlabel=COS_OEM").unwrap();

        // Even though OEM_LABEL is set, LiveCD short-circuits before mount.
        run_mount_oem(&mut s).expect("livecd should be no-op");
        assert!(s.fstabs.is_empty(), "livecd no-op should not add fstabs");
    }

    /// `run_mount_oem` no-ops when no OEM label is configured anywhere.
    #[test]
    fn run_mount_oem_no_label_short_circuits() {
        let dir = tempfile::tempdir().unwrap();
        let mut s = State::new(false, MountMode::Active);
        s.rootdir = dir.path().to_path_buf();
        s.cmdline_path = dir.path().join("cmdline");
        std::fs::write(&s.cmdline_path, "root=LABEL=COS_ACTIVE").unwrap();

        run_mount_oem(&mut s).expect("no-label should be no-op");
        assert!(s.fstabs.is_empty(), "no-label no-op should not add fstabs");
    }

    /// `run_mount_root` errors when `target_device` is unset — surfaced so
    /// the DAG can mark the op failed and downstream steps can decide what
    /// to do via weak/strong deps.
    #[test]
    fn run_mount_root_errors_without_target_device() {
        let dir = tempfile::tempdir().unwrap();
        let mut s = State::new(false, MountMode::Active);
        s.rootdir = dir.path().to_path_buf();
        s.cmdline_path = dir.path().join("cmdline");
        std::fs::write(&s.cmdline_path, "").unwrap();
        assert!(s.target_device.is_none());
        let err = run_mount_root(&mut s).unwrap_err();
        match err {
            Error::Other(msg) => assert!(msg.contains("target_device")),
            other => panic!("expected Error::Other, got {other:?}"),
        }
    }

    /// `run_discover_state` is a no-op when no `target_image` is set —
    /// matches Go which silently skips losetup if the image path is empty.
    #[test]
    fn run_discover_state_noop_without_target_image() {
        let dir = tempfile::tempdir().unwrap();
        let mut s = State::new(false, MountMode::Active);
        s.rootdir = dir.path().to_path_buf();
        s.cmdline_path = dir.path().join("cmdline");
        std::fs::write(&s.cmdline_path, "").unwrap();
        assert!(s.target_image.is_none());
        run_discover_state(&mut s).expect("no-image should be a no-op");
    }

    /// `run_mount_state` errors when the cmdline doesn't disclose a boot
    /// state (and therefore no persistent label can be derived).
    #[test]
    fn run_mount_state_errors_without_boot_state_in_cmdline() {
        let dir = tempfile::tempdir().unwrap();
        let mut s = State::new(false, MountMode::Active);
        s.rootdir = dir.path().to_path_buf();
        s.cmdline_path = dir.path().join("cmdline");
        // No COS_ACTIVE / COS_PASSIVE / COS_RECOVERY → no label.
        std::fs::write(&s.cmdline_path, "quiet").unwrap();
        let err = run_mount_state(&mut s).unwrap_err();
        assert!(
            matches!(err, Error::UnsupportedBootMode(_)),
            "expected UnsupportedBootMode, got {err:?}",
        );
    }

    /// `boxed` does the trivial Error → Box conversion. Existence test only.
    #[test]
    fn boxed_wraps_error() {
        let e = Error::Other("boom".to_string());
        let b = boxed(e);
        assert!(b.to_string().contains("boom"));
    }

    /// Sanity: the OpSpec callback type checks out as `FnOnce() -> Result<
    /// (), Box<dyn Error + Send + Sync>>`. Compiles iff the closure shape
    /// in each constructor is correct.
    #[test]
    fn op_specs_are_send_static() {
        fn is_send_static<T: Send + 'static>(_: &T) {}
        let (s, _d) = arc_state(false, MountMode::Active);
        let spec = State::mount_tmpfs_op(s);
        is_send_static(&spec);
    }

    /// Ensure helpers leave `rootdir` and `cmdline_path` configurable for
    /// tests — regression net against future refactors that hardcode these.
    #[test]
    fn helpers_respect_state_rootdir_and_cmdline_path() {
        let (s, dir) = arc_state(false, MountMode::Active);
        {
            let guard = s.lock().unwrap();
            assert_eq!(guard.rootdir, dir.path().to_path_buf());
            assert_eq!(guard.cmdline_path, dir.path().join("cmdline"));
        }
        // Suppress unused warnings.
        let _ = PathBuf::from("/tmp");
    }
}
