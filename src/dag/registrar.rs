//! Boot-mode-specific DAG wiring.
//!
//! Ports the three registrar functions from `pkg/dag/`:
//!
//! - [`register_live_media`]  ← `pkg/dag/dag_live_media.go::RegisterLiveMedia`
//! - [`register_normal_boot`] ← `pkg/dag/dag_normal_boot.go::RegisterNormalBoot`
//! - [`register_uki_boot`]    ← `pkg/dag/dag_uki_boot.go::RegisterUKI`
//!
//! Each registrar collects ops from `State::*_op(state.clone())` constructors
//! living under [`crate::state::steps`], decorates them with strong/weak
//! deps using names from [`crate::constants`], adds them to a [`DagBuilder`],
//! and returns the frozen [`Dag`].
//!
//! ## Dep wiring is the registrar's responsibility
//!
//! The step modules (`steps/*.rs`) only build the callback + name on each
//! [`OpSpec`]. The graph topology — what depends on what, and which deps are
//! weak — lives here so that boot-mode-specific differences (normal vs UKI
//! ordering, OEM-encrypted vs not, etc.) stay localised to a single file.
//!
//! ## OEM-encrypted dep flip
//!
//! For `register_normal_boot` the relative ordering of `mount-oem` and
//! `unlock-all` flips based on whether the OEM partition is LUKS-encrypted:
//!
//! - **encrypted**: `unlock-all` must run *before* `mount-oem` (kcrypt
//!   exposes the device, then we mount).
//! - **plain**: `mount-oem` runs first so older installs that lack KMS
//!   cmdline configuration can still pull config off OEM and *then* unlock.
//!
//! The discriminator is [`crate::utils::ghw::oem_encrypted`]; a probe error
//! biases toward the "plain" branch (continue booting) to match Go behaviour.

use std::sync::{Arc, Mutex};

use tracing::{info, warn};

#[allow(unused_imports)]
use crate::cmdline::Cmdline;
use crate::constants::{
    OP_CUSTOM_MOUNTS, OP_DISCOVER_STATE, OP_KCRYPT_UNLOCK, OP_KCRYPT_UPGRADE, OP_LOAD_CONFIG,
    OP_LVM_ACTIVATE, OP_MOUNT_BASE_OVERLAY, OP_MOUNT_BIND, OP_MOUNT_OEM, OP_MOUNT_ROOT,
    OP_MOUNT_STATE, OP_MOUNT_TMPFS, OP_OVERLAY_MOUNT, OP_ROOTFS_HOOK, OP_SENTINEL,
    OP_UKI_BASE_MOUNTS, OP_UKI_COPY_SYS_EXTENSIONS, OP_UKI_KCRYPT, OP_UKI_MOUNT_LIVECD,
    OP_UKI_TRANSITION_SYSEXT, OP_UKI_UDEV, OP_WAIT_FOR_SYSROOT, OP_WRITE_FSTAB,
};
use crate::dag::{Dag, DagBuilder, GraphError};
use crate::state::State;
use crate::utils::ghw::{oem_encrypted, Paths};

// ---------------------------------------------------------------------------
// Live media
// ---------------------------------------------------------------------------

/// Register the minimal DAG used for live-media / netboot / `rd.cos.disable`
/// boots.
///
/// Mirrors `pkg/dag/dag_live_media.go::RegisterLiveMedia`. We write the
/// sentinel so cloud-init stages recognise the immucore environment, then
/// best-effort mount OEM (failure is non-fatal — the underlying init system
/// will set up cdrom mounts and such), then run the `rootfs` and
/// `initramfs` yip stages. The OEM dep on the rootfs/initramfs stages is
/// weak so a missing/unmountable OEM doesn't gate boot.
///
/// The Go version also waits on a `wait-for-sysroot` op; that step is not
/// yet ported on the Rust side so the wait is currently elided — rootfs /
/// initramfs depend only on the sentinel and on each other.
pub fn register_live_media(
    state: Arc<Mutex<State>>,
    _cmdline: &Cmdline,
) -> Result<Dag, GraphError> {
    let mut b = DagBuilder::new();

    // Sentinel: no deps. Without it most cloud-init stages won't fire.
    b.add(State::write_sentinel_op(state.clone()))?;

    // Wait for sysroot to be ready. dracut's `live` module owns the
    // /sysroot mount; immucore.service may fire before it is mounted.
    // Polls up to 120 s (override via `rd.immucore.sysrootwait=<secs>`).
    b.add(State::wait_for_sysroot_op(state.clone()))?;

    // Best-effort OEM mount. Strong dep on wait-for-sysroot.
    b.add(State::mount_oem_op(state.clone()).with_deps([OP_WAIT_FOR_SYSROOT]))?;

    // Rootfs stage: requires sentinel + wait-for-sysroot; weak-dep on
    // mount-oem so a missing OEM doesn't block it.
    b.add(
        State::rootfs_stage_op(state.clone())
            .with_deps([OP_SENTINEL, OP_WAIT_FOR_SYSROOT])
            .with_weak_deps([OP_MOUNT_OEM]),
    )?;

    // Initramfs stage: runs after rootfs hook; weak-dep on OEM.
    b.add(
        State::initramfs_stage_op(state.clone())
            .with_deps([OP_SENTINEL, OP_WAIT_FOR_SYSROOT, OP_ROOTFS_HOOK])
            .with_weak_deps([OP_MOUNT_OEM]),
    )?;

    b.build()
}

// ---------------------------------------------------------------------------
// Normal boot (active / passive / recovery)
// ---------------------------------------------------------------------------

/// Register the full normal-boot DAG.
///
/// Mirrors `pkg/dag/dag_normal_boot.go::RegisterNormalBoot`. The dep wiring
/// between `mount-oem`, `unlock-all` (kcrypt) and `upgrade-kcrypt` flips
/// based on whether the OEM partition is LUKS-encrypted; see the module
/// docstring for the rationale. Both branches are wired explicitly here so
/// `--dry-run` is faithful regardless of the discriminator's result.
pub fn register_normal_boot(
    state: Arc<Mutex<State>>,
    _cmdline: &Cmdline,
) -> Result<Dag, GraphError> {
    let mut b = DagBuilder::new();

    // LVM activation: independent of everything else; everything that uses a
    // partition takes it as a strong dep so we don't race against LVM.
    b.add(State::lvm_activation_op(state.clone()))?;

    // Sentinel. No deps — must succeed early for the rest of the pipeline.
    b.add(State::write_sentinel_op(state.clone()))?;

    // tmpfs for /run/overlay scratch. No deps.
    b.add(State::mount_tmpfs_op(state.clone()))?;

    // Mount root is a three-phase op on the Rust side (`mount_state`,
    // `discover_state`, `mount_root`) where the Go side rolled them into a
    // single DAG step. Register them in sequence — `discover_state` runs
    // after `mount_state` (it needs the state partition mounted to find the
    // loop image), and `mount_root` runs after `discover_state`.
    b.add(State::mount_state_op(state.clone()).with_deps([OP_MOUNT_TMPFS]))?;
    b.add(State::discover_state_op(state.clone()).with_deps([OP_MOUNT_STATE]))?;
    b.add(State::mount_root_op(state.clone()).with_deps([OP_DISCOVER_STATE]))?;

    // kcrypt upgrade depends on LVM (in case the LVM is encrypted).
    b.add(State::run_kcrypt_upgrade_op(state.clone()).with_deps([OP_LVM_ACTIVATE]))?;

    // ---- OEM-encrypted dep flip ----
    //
    // `oem_encrypted` probes block devices via the kairos-sdk-equivalent
    // ghw + a blkid fallback. Failure logs and assumes "not encrypted" to
    // keep boot going. The two branches differ only in the relative
    // ordering of `unlock-all` and `mount-oem`.
    let is_oem_encrypted = match oem_encrypted(&Paths::new()) {
        Ok(v) => v,
        Err(e) => {
            warn!(error = %e, "oem encryption probe failed, assuming OEM not encrypted");
            false
        }
    };
    info!(oem_encrypted = is_oem_encrypted, "OEM encryption status");

    if is_oem_encrypted {
        // Encrypted: unlock partitions, THEN mount OEM.
        b.add(
            State::run_kcrypt_op(state.clone())
                .with_deps([OP_MOUNT_ROOT, OP_KCRYPT_UPGRADE]),
        )?;
        b.add(
            State::mount_oem_op(state.clone())
                .with_deps([OP_MOUNT_ROOT, OP_LVM_ACTIVATE, OP_KCRYPT_UNLOCK]),
        )?;
    } else {
        // Plain: mount OEM first so old installs without KMS cmdline can
        // still bootstrap, THEN unlock.
        b.add(
            State::run_kcrypt_op(state.clone())
                .with_deps([OP_MOUNT_ROOT, OP_KCRYPT_UPGRADE, OP_MOUNT_OEM]),
        )?;
        b.add(
            State::mount_oem_op(state.clone()).with_deps([OP_MOUNT_ROOT, OP_LVM_ACTIVATE]),
        )?;
    }

    // Rootfs yip stage: requires root + oem + sentinel.
    b.add(
        State::rootfs_stage_op(state.clone()).with_deps([OP_MOUNT_ROOT, OP_MOUNT_OEM, OP_SENTINEL]),
    )?;

    // Load cos-layout.env. Populates bind/overlay/custom-mount lists.
    // Go side has no explicit deps but conceptually depends on rootfs.
    b.add(State::load_env_layout_op(state.clone()))?;

    // Mount base overlay (/run/overlay).
    b.add(State::mount_base_overlay_op(state.clone()))?;

    // Custom overlays from cos-layout.env.
    b.add(State::mount_custom_overlay_op(state.clone()))?;

    // Custom mounts from cos-layout.env.
    b.add(State::mount_custom_mounts_op(state.clone()))?;

    // Custom binds (typically into COS_PERSISTENT).
    b.add(State::mount_custom_binds_op(state.clone()))?;

    // System + config extension enablement; weak-dep on mount-bind because
    // it stores the extensions under a bind-mounted persistent path.
    b.add(
        State::enable_sys_and_conf_extensions_op(state.clone())
            .with_weak_deps([OP_MOUNT_BIND]),
    )?;

    // fstab write. Strong deps on mount-root + discover-state + load-config
    // (per Go); weak deps on the actual mounts so an absent mount yields an
    // entry-less but present fstab.
    b.add(
        State::write_fstab_op(state.clone())
            .with_deps([OP_MOUNT_ROOT, OP_DISCOVER_STATE, OP_LOAD_CONFIG])
            .with_weak_deps([
                OP_KCRYPT_UNLOCK,
                OP_MOUNT_OEM,
                OP_CUSTOM_MOUNTS,
                OP_MOUNT_BIND,
                OP_OVERLAY_MOUNT,
            ]),
    )?;

    // Initramfs yip stage runs last, after fstab is written.
    b.add(
        State::initramfs_stage_op(state.clone())
            .with_deps([OP_MOUNT_ROOT, OP_DISCOVER_STATE, OP_LOAD_CONFIG, OP_WRITE_FSTAB])
            .with_weak_deps([
                OP_MOUNT_BASE_OVERLAY,
                OP_KCRYPT_UNLOCK,
                OP_MOUNT_OEM,
                OP_MOUNT_BIND,
                OP_CUSTOM_MOUNTS,
                OP_OVERLAY_MOUNT,
            ]),
    )?;

    b.build()
}

// ---------------------------------------------------------------------------
// UKI boot
// ---------------------------------------------------------------------------

/// Register the UKI DAG.
///
/// Mirrors `pkg/dag/dag_uki_boot.go::RegisterUKI`. UKI doesn't `switch_root`
/// — the UKI binary already holds the rootfs. We mount everything under
/// `/sysroot` then chroot into it at the end. The Go version has the
/// network-setup + KMS-unlock path commented out (TODO); we mirror that —
/// `uki-unlock` depends only on sentinel + udev for now.
pub fn register_uki_boot(
    state: Arc<Mutex<State>>,
    _cmdline: &Cmdline,
) -> Result<Dag, GraphError> {
    let mut b = DagBuilder::new();

    // Base mounts (/proc, /sys, /dev, ...). No deps — they're the first
    // thing that happens.
    b.add(State::uki_mount_base_system_op(state.clone()))?;

    // TPM kernel modules.
    b.add(State::uki_load_tpm_modules_op(state.clone()))?;

    // Pivot the running rootdir to /sysroot.
    b.add(State::uki_pivot_to_sysroot_op(state.clone()))?;

    // Sentinel — depends on base mounts being up so that the path is
    // writable.
    b.add(State::write_sentinel_op(state.clone()).with_deps([OP_UKI_BASE_MOUNTS]))?;

    // Generic kernel modules (cdrom, ext4, fat, ...).
    b.add(State::uki_load_kernel_modules_op(state.clone()))?;

    // udev daemon for device discovery.
    b.add(State::uki_udev_daemon_op(state.clone()))?;

    // ESP partition mount.
    b.add(
        State::uki_mount_esp_partition_op(state.clone())
            .with_deps([OP_SENTINEL, OP_UKI_UDEV]),
    )?;

    // Extract EFI public certs for sysextension validation.
    b.add(State::extract_certs_op(state.clone()).with_deps([OP_SENTINEL, OP_UKI_UDEV]))?;

    // Mount cdrom under /run/initramfs/livecd and /run/rootfsbase.
    b.add(State::uki_mount_livecd_op(state.clone()).with_deps([OP_SENTINEL, OP_UKI_UDEV]))?;

    // Network setup is commented out in Go; included here as a no-op step
    // for parity with the upcoming TODO. Currently NOT wired into the DAG.
    // (See Go dag_uki_boot.go for the matching commented-out call.)
    // b.add(State::uki_setup_network_op(state.clone()))?;

    // TPM unlock. Go has it depending on sentinel + udev (network setup is
    // TODO and currently elided).
    b.add(State::uki_unlock_op(state.clone()).with_deps([OP_SENTINEL, OP_UKI_UDEV]))?;

    // OEM mount: strong-dep on uki-unlock so encrypted OEM works; herd's
    // `WeakDeps` toggle on the Go side flips strong→weak on every dep, so
    // we mirror that with `with_weak_deps`.
    b.add(
        State::mount_oem_op(state.clone())
            .with_deps([OP_UKI_KCRYPT])
            .with_weak_deps([OP_UKI_KCRYPT]),
    )?;

    // Rootfs yip stage: strong-dep on sentinel + udev + OEM; weak-dep on
    // livecd mount (so we can read config from the ISO if present).
    b.add(
        State::rootfs_stage_op(state.clone())
            .with_deps([OP_SENTINEL, OP_UKI_UDEV, OP_MOUNT_OEM])
            .with_weak_deps([OP_UKI_MOUNT_LIVECD]),
    )?;

    // cos-layout.env load.
    b.add(State::load_env_layout_op(state.clone()))?;

    // Base overlay.
    b.add(State::mount_base_overlay_op(state.clone()))?;

    // Custom overlays — Go passes `WeakDeps`, which turns *every* dep
    // attached to this op into weak. The Rust step itself adds no deps
    // here, so the weak flag is effectively a no-op; we still pass an empty
    // weak-list for symmetry.
    b.add(State::mount_custom_overlay_op(state.clone()).with_weak_deps::<[&str; 0], &str>([]))?;

    // Custom mounts — same WeakDeps treatment.
    b.add(State::mount_custom_mounts_op(state.clone()).with_weak_deps::<[&str; 0], &str>([]))?;

    // Custom binds — same WeakDeps treatment.
    b.add(State::mount_custom_binds_op(state.clone()).with_weak_deps::<[&str; 0], &str>([]))?;

    // Migrate sysextensions (transition from a previous location). Weak-dep
    // on the bind step because the destination usually lives on a bind
    // mount.
    b.add(State::migrate_sysext_op(state.clone()).with_weak_deps([OP_MOUNT_BIND]))?;

    // Enable sysext + confext.
    b.add(
        State::enable_sys_and_conf_extensions_op(state.clone())
            .with_weak_deps([OP_MOUNT_BIND, OP_UKI_TRANSITION_SYSEXT]),
    )?;

    // Initramfs yip stage: Go uses `WeakDeps` for the whole option set
    // alongside an explicit `WithDeps(OpMountBind, OpUkiCopySysExtensions)`.
    // In Go, `WeakDeps` (the boolean toggle) makes any otherwise-strong dep
    // weak — so the explicit deps here turn weak too.
    b.add(
        State::initramfs_stage_op(state.clone())
            .with_weak_deps([OP_MOUNT_BIND, OP_UKI_COPY_SYS_EXTENSIONS]),
    )?;

    // fstab.
    b.add(
        State::write_fstab_op(state.clone()).with_deps([
            OP_LOAD_CONFIG,
            OP_CUSTOM_MOUNTS,
            OP_MOUNT_BIND,
            OP_OVERLAY_MOUNT,
        ]),
    )?;

    // Final handover to /sbin/init. No deps in Go (it's the terminal step
    // and reaches whatever has succeeded by the time it fires).
    b.add(State::uki_boot_init_op(state.clone()))?;

    b.build()
}

// ---------------------------------------------------------------------------
// Tests
// ---------------------------------------------------------------------------

#[cfg(test)]
mod tests {
    //! These tests only assert the *shape* of each DAG — names present,
    //! relative layer ordering for the critical edges. They deliberately
    //! avoid asserting exact layer numbers because the DAG layout is
    //! sensitive to additions of incidental no-dep ops, and we want the
    //! tests to stay green when an unrelated op moves a layer.
    //!
    //! The OEM-encryption dep flip is tested via the *non-encrypted*
    //! branch — `oem_encrypted(&Paths::new())` in a unit-test environment
    //! returns `Ok(false)` because no `/sys/block` COS_OEM partition exists.
    //! The encrypted branch is covered indirectly by tests in
    //! `crate::utils::ghw::tests`.
    use super::*;
    use crate::cmdline::Cmdline;
    use crate::constants::{OP_INITRAMFS_HOOK, OP_UKI_INIT};
    use crate::state::{MountMode, State};
    use std::sync::{Arc, Mutex};

    fn fresh_state(uki: bool, mode: MountMode) -> Arc<Mutex<State>> {
        Arc::new(Mutex::new(State::new(uki, mode)))
    }

    fn empty_cmdline() -> Cmdline {
        Cmdline::from_str("")
    }

    /// Returns the layer index containing `op_name`, or `None` if absent.
    fn layer_of(dag: &Dag, op_name: &str) -> Option<usize> {
        dag.analyze()
            .iter()
            .position(|layer| layer.iter().any(|n| n == op_name))
    }

    // --- live media ---------------------------------------------------------

    #[test]
    fn live_media_contains_expected_ops() {
        let s = fresh_state(false, MountMode::LiveCD);
        let dag = register_live_media(s, &empty_cmdline()).expect("build");
        let names = dag.names();
        for expected in [
            OP_SENTINEL,
            OP_MOUNT_OEM,
            OP_ROOTFS_HOOK,
            OP_INITRAMFS_HOOK,
        ] {
            assert!(
                names.contains(&expected.to_string()),
                "live-media DAG missing op `{expected}`: {names:?}"
            );
        }
    }

    #[test]
    fn live_media_rootfs_after_sentinel() {
        let s = fresh_state(false, MountMode::LiveCD);
        let dag = register_live_media(s, &empty_cmdline()).expect("build");
        let sentinel = layer_of(&dag, OP_SENTINEL).expect("sentinel present");
        let rootfs = layer_of(&dag, OP_ROOTFS_HOOK).expect("rootfs present");
        assert!(
            rootfs > sentinel,
            "rootfs (layer {rootfs}) must come after sentinel (layer {sentinel})"
        );
    }

    #[test]
    fn live_media_initramfs_after_rootfs() {
        let s = fresh_state(false, MountMode::LiveCD);
        let dag = register_live_media(s, &empty_cmdline()).expect("build");
        let rootfs = layer_of(&dag, OP_ROOTFS_HOOK).expect("rootfs present");
        let initramfs = layer_of(&dag, OP_INITRAMFS_HOOK).expect("initramfs present");
        assert!(
            initramfs > rootfs,
            "initramfs (layer {initramfs}) must come after rootfs (layer {rootfs})"
        );
    }

    // --- normal boot --------------------------------------------------------

    #[test]
    fn normal_boot_contains_expected_ops() {
        let s = fresh_state(false, MountMode::Active);
        let dag = register_normal_boot(s, &empty_cmdline()).expect("build");
        let names = dag.names();
        for expected in [
            OP_LVM_ACTIVATE,
            OP_SENTINEL,
            OP_MOUNT_ROOT,
            OP_KCRYPT_UPGRADE,
            OP_KCRYPT_UNLOCK,
            OP_MOUNT_OEM,
            OP_ROOTFS_HOOK,
            OP_LOAD_CONFIG,
            OP_MOUNT_BASE_OVERLAY,
            OP_OVERLAY_MOUNT,
            OP_CUSTOM_MOUNTS,
            OP_MOUNT_BIND,
            OP_WRITE_FSTAB,
            OP_INITRAMFS_HOOK,
        ] {
            assert!(
                names.contains(&expected.to_string()),
                "normal-boot DAG missing op `{expected}`: {names:?}"
            );
        }
    }

    #[test]
    fn normal_boot_non_encrypted_branch_oem_before_kcrypt_unlock() {
        // In the test environment, `oem_encrypted(&Paths::new())` errors or
        // returns false (no real /sys/block COS_OEM partition). Either way
        // the registrar falls into the non-encrypted branch where OEM mount
        // precedes kcrypt unlock.
        let s = fresh_state(false, MountMode::Active);
        let dag = register_normal_boot(s, &empty_cmdline()).expect("build");
        let oem = layer_of(&dag, OP_MOUNT_OEM).expect("oem present");
        let unlock = layer_of(&dag, OP_KCRYPT_UNLOCK).expect("unlock present");
        assert!(
            unlock > oem,
            "non-encrypted branch: kcrypt unlock (layer {unlock}) must come after mount-oem (layer {oem})"
        );
    }

    #[test]
    fn normal_boot_kcrypt_upgrade_after_lvm() {
        let s = fresh_state(false, MountMode::Active);
        let dag = register_normal_boot(s, &empty_cmdline()).expect("build");
        let lvm = layer_of(&dag, OP_LVM_ACTIVATE).expect("lvm present");
        let upgrade = layer_of(&dag, OP_KCRYPT_UPGRADE).expect("upgrade present");
        assert!(
            upgrade > lvm,
            "kcrypt upgrade (layer {upgrade}) must come after LVM activation (layer {lvm})"
        );
    }

    #[test]
    fn normal_boot_initramfs_after_write_fstab() {
        let s = fresh_state(false, MountMode::Active);
        let dag = register_normal_boot(s, &empty_cmdline()).expect("build");
        let fstab = layer_of(&dag, OP_WRITE_FSTAB).expect("fstab present");
        let initramfs = layer_of(&dag, OP_INITRAMFS_HOOK).expect("initramfs present");
        assert!(
            initramfs > fstab,
            "initramfs (layer {initramfs}) must come after write-fstab (layer {fstab})"
        );
    }

    // --- uki boot ----------------------------------------------------------

    #[test]
    fn uki_boot_contains_expected_ops() {
        let s = fresh_state(true, MountMode::Uki);
        let dag = register_uki_boot(s, &empty_cmdline()).expect("build");
        let names = dag.names();
        for expected in [
            OP_UKI_BASE_MOUNTS,
            OP_SENTINEL,
            OP_UKI_UDEV,
            OP_UKI_KCRYPT,
            OP_UKI_MOUNT_LIVECD,
            OP_MOUNT_OEM,
            OP_ROOTFS_HOOK,
            OP_LOAD_CONFIG,
            OP_MOUNT_BASE_OVERLAY,
            OP_OVERLAY_MOUNT,
            OP_CUSTOM_MOUNTS,
            OP_MOUNT_BIND,
            OP_UKI_TRANSITION_SYSEXT,
            OP_UKI_COPY_SYS_EXTENSIONS,
            OP_INITRAMFS_HOOK,
            OP_WRITE_FSTAB,
            OP_UKI_INIT,
        ] {
            assert!(
                names.contains(&expected.to_string()),
                "uki-boot DAG missing op `{expected}`: {names:?}"
            );
        }
    }

    #[test]
    fn uki_boot_sentinel_after_base_mounts() {
        let s = fresh_state(true, MountMode::Uki);
        let dag = register_uki_boot(s, &empty_cmdline()).expect("build");
        let base = layer_of(&dag, OP_UKI_BASE_MOUNTS).expect("base mounts present");
        let sentinel = layer_of(&dag, OP_SENTINEL).expect("sentinel present");
        assert!(
            sentinel > base,
            "sentinel (layer {sentinel}) must come after base mounts (layer {base})"
        );
    }

    #[test]
    fn uki_boot_rootfs_after_oem_and_udev() {
        let s = fresh_state(true, MountMode::Uki);
        let dag = register_uki_boot(s, &empty_cmdline()).expect("build");
        let oem = layer_of(&dag, OP_MOUNT_OEM).expect("oem present");
        let udev = layer_of(&dag, OP_UKI_UDEV).expect("udev present");
        let rootfs = layer_of(&dag, OP_ROOTFS_HOOK).expect("rootfs present");
        assert!(
            rootfs > oem && rootfs > udev,
            "rootfs (layer {rootfs}) must come after both oem (layer {oem}) and udev (layer {udev})"
        );
    }

    // --- render-text golden snapshot ---------------------------------------

    #[test]
    fn live_media_render_text_is_deterministic() {
        // Build the DAG twice and confirm the rendered text is byte-equal.
        // We don't assert on the exact contents because that's brittle —
        // adding an op upstream would force every test to update. Equality
        // across runs is the load-bearing property here.
        let s1 = fresh_state(false, MountMode::LiveCD);
        let s2 = fresh_state(false, MountMode::LiveCD);
        let a = register_live_media(s1, &empty_cmdline()).expect("build a");
        let b = register_live_media(s2, &empty_cmdline()).expect("build b");
        assert_eq!(a.render_text(), b.render_text(), "render_text non-deterministic");
    }

    #[test]
    fn live_media_first_layer_contains_sentinel_and_wait_for_sysroot() {
        let s = fresh_state(false, MountMode::LiveCD);
        let dag = register_live_media(s, &empty_cmdline()).expect("build");
        let layers = dag.analyze();
        // sentinel + wait-for-sysroot both have no deps in the live-media
        // DAG, so both land on layer 0. mount-oem now depends on
        // wait-for-sysroot (live module owns /sysroot) and lands on layer 1.
        let first = &layers[0];
        assert!(first.contains(&OP_SENTINEL.to_string()));
        assert!(first.contains(&OP_WAIT_FOR_SYSROOT.to_string()));
        assert!(!first.contains(&OP_MOUNT_OEM.to_string()));
    }
}
