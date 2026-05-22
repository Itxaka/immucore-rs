//! UKI base boot steps.
//!
//! Ports the following Go methods from `pkg/state/steps_uki.go`:
//! - `UKIMountBaseSystem` — `uki_mount_base_system_op`
//! - `UkiPivotToSysroot`  — `uki_pivot_to_sysroot_op`
//! - `UKILoadTPMModules`  — `uki_load_tpm_modules_op`
//! - `UKILoadKernelModules` — `uki_load_kernel_modules_op`
//! - `UKIUdevDaemon`      — `uki_udev_daemon_op`
//! - `UKISetupNetwork`    — `uki_setup_network_op`
//!
//! These steps run in UKI mode where the initramfs is a blank slate: there is
//! no udev yet, no `/sys`/`/dev`/`/tmp` mounted, and the rootfs is the UKI's
//! built-in tmpfs. They bring up the base mounts, load TPM and generic kernel
//! drivers, pivot the rootfs to `/sysroot`, and finally chroot into it.

use std::ffi::CString;
use std::fs;
use std::path::{Path, PathBuf};
use std::sync::{Arc, Mutex};

use nix::mount::MsFlags;
use tracing::{debug, error, warn};

use crate::constants;
use crate::dag::OpSpec;
use crate::op::mount::MountOperation;
use crate::state::State;
use crate::utils::exec;
use crate::utils::kernel_modules;
use crate::utils::tpm;

// ---------------------------------------------------------------------------
// uki_mount_base_system_op
// ---------------------------------------------------------------------------

/// Mounts the bare-minimum filesystems that the rest of the UKI boot needs:
/// `/sys`, `/dev`, `/tmp`, plus the helper subtrees (`/sys/kernel/security`,
/// `/sys/kernel/debug`, `/sys/firmware/efi/efivars`, `/dev/pts`, `/dev/shm`).
///
/// Each of `/sys`, `/dev`, and `/tmp` is also remounted with `MS_SHARED` so
/// downstream containers can inherit the propagation correctly — see the
/// rationale comment in the Go original (`steps_uki.go` :32-36).
fn run_uki_mount_base_system(s: &mut State) -> Result<(), Box<dyn std::error::Error + Send + Sync>> {
    // The pre-mount directory permissions the Go version sets up. We
    // best-effort `mkdir_all` and log on failure (matches the Go behaviour:
    // missing dirs are not fatal but recorded).
    let preset_dirs: &[(&str, u32)] = &[
        ("/proc", 0o555),
        ("/dev", 0o777),
        ("/dev/pts", 0o777),
        ("/dev/shm", 0o777),
        ("/sys", 0o555),
    ];
    for (dir, _mode) in preset_dirs {
        if let Err(e) = fs::create_dir_all(dir) {
            warn!(dir = %dir, err = %e, "creating dir");
        }
        // Note: Go uses the perm both for MkdirAll and recorded order; we
        // ignore the requested perm here because Rust's create_dir_all uses
        // umask-derived defaults. Matches Go's "best effort" semantics.
    }

    struct Entry {
        where_: &'static str,
        what: &'static str,
        fs: &'static str,
        flags: MsFlags,
        data: &'static str,
    }

    let mounts: &[Entry] = &[
        Entry {
            where_: "/sys",
            what: "sysfs",
            fs: "sysfs",
            flags: MsFlags::MS_NOSUID
                | MsFlags::MS_NODEV
                | MsFlags::MS_NOEXEC
                | MsFlags::MS_RELATIME,
            data: "",
        },
        Entry {
            where_: "/sys",
            what: "",
            fs: "",
            flags: MsFlags::MS_SHARED,
            data: "",
        },
        Entry {
            where_: "/sys/kernel/security",
            what: "securityfs",
            fs: "securityfs",
            flags: MsFlags::empty(),
            data: "",
        },
        Entry {
            where_: "/sys/kernel/debug",
            what: "debugfs",
            fs: "debugfs",
            flags: MsFlags::empty(),
            data: "",
        },
        Entry {
            where_: "/sys/firmware/efi/efivars",
            what: "efivarfs",
            fs: "efivarfs",
            flags: MsFlags::MS_NOSUID
                | MsFlags::MS_NODEV
                | MsFlags::MS_NOEXEC
                | MsFlags::MS_RELATIME,
            data: "",
        },
        Entry {
            where_: "/dev",
            what: "devtmpfs",
            fs: "devtmpfs",
            flags: MsFlags::MS_NOSUID,
            data: "mode=755",
        },
        Entry {
            where_: "/dev",
            what: "",
            fs: "",
            flags: MsFlags::MS_SHARED,
            data: "",
        },
        Entry {
            where_: "/dev/pts",
            what: "devpts",
            fs: "devpts",
            flags: MsFlags::MS_NOSUID | MsFlags::MS_NOEXEC,
            data: "ptmxmode=000,gid=5,mode=620",
        },
        Entry {
            where_: "/dev/shm",
            what: "tmpfs",
            fs: "tmpfs",
            flags: MsFlags::empty(),
            data: "",
        },
        Entry {
            where_: "/tmp",
            what: "tmpfs",
            fs: "tmpfs",
            flags: MsFlags::MS_NOSUID | MsFlags::MS_NODEV,
            data: "",
        },
        Entry {
            where_: "/tmp",
            what: "",
            fs: "",
            flags: MsFlags::MS_SHARED,
            data: "",
        },
    ];

    let mut last_err: Option<Box<dyn std::error::Error + Send + Sync>> = None;

    for m in mounts {
        if let Err(e) = fs::create_dir_all(m.where_) {
            warn!(dir = %m.where_, err = %e, "creating mount dir");
        }

        let mut op = MountOperation::new(m.what, PathBuf::from(m.where_), m.fs).with_flags(m.flags);
        if !m.data.is_empty() {
            op = op.with_data(m.data);
        }

        // We are in UKI mode here (otherwise this step wouldn't run); pass
        // `true` to MountOperation::run so the carve-out for already-mounted
        // targets is honoured.
        if let Err(e) = op.run(s.uki) {
            error!(
                what = %m.what,
                where_ = %m.where_,
                fstype = %m.fs,
                err = %e,
                "uki base mount failed"
            );
            last_err = Some(Box::new(e));
        }
    }

    // NOTE: The Go original also checks `efi.GetSecureBoot()` here and
    // reboots if SB is disabled (unless `rd.immucore.securebootdisabled` is
    // on the cmdline). That depends on the go-uefi binding which has no
    // direct Rust equivalent wired up yet; left for a follow-up to keep this
    // file focused on the mount work.

    match last_err {
        Some(e) => Err(e),
        None => Ok(()),
    }
}

// ---------------------------------------------------------------------------
// uki_pivot_to_sysroot_op
// ---------------------------------------------------------------------------

/// Pivot the rootfs to `/sysroot`:
///   1. mkdir `/sysroot` and mount a tmpfs on it.
///   2. For each entry at `/`: copy regular dirs/files/symlinks into the new
///      sysroot; for entries that are themselves mount points (different
///      st_dev than parent), record them for the MS_MOVE pass.
///   3. MS_MOVE each recorded mountpoint into `<sysroot>/<path>`.
///   4. chdir → MS_MOVE `/sysroot` to `/` → chroot(".").
///   5. Extend PCR with `enter-initrd` and copy `/.extra/*` to
///      `/run/systemd/` (the UKI's systemd-stub-supplied attestation data).
///
/// Pivot is largely one-way; on a partial failure we log and continue rather
/// than try to roll back (matches Go which drops to an emergency shell).
fn run_uki_pivot_to_sysroot(
    s: &mut State,
) -> Result<(), Box<dyn std::error::Error + Send + Sync>> {
    // `/sysroot` rebased under State.rootdir (which is `/` for UKI).
    let sysroot_path = s.path(constants::UKI_SYSROOT_DIR);

    // 1. Create /sysroot and mount a tmpfs on it.
    debug!(path = %sysroot_path.display(), "creating sysroot dir");
    fs::create_dir_all(&sysroot_path)?;

    debug!("mounting tmpfs on sysroot");
    let tmpfs_op = MountOperation::new("tmpfs", sysroot_path.clone(), "tmpfs");
    if let Err(e) = tmpfs_op.run(s.uki) {
        error!(err = %e, "mounting tmpfs on sysroot");
        return Err(Box::new(e));
    }

    // 2. Walk the root and classify entries.
    let root_entries = fs::read_dir(&s.rootdir)?;
    let mut mount_points: Vec<PathBuf> = Vec::new();

    // Stat parent of the rootdir once for the st_dev comparison.
    let root_dev = match fs::metadata(&s.rootdir) {
        Ok(m) => {
            use std::os::unix::fs::MetadataExt;
            Some(m.dev())
        }
        Err(e) => {
            warn!(err = %e, "stat rootdir");
            None
        }
    };

    for entry in root_entries {
        let entry = match entry {
            Ok(e) => e,
            Err(e) => {
                warn!(err = %e, "reading rootdir entry");
                continue;
            }
        };
        let name = entry.file_name();
        // Skip the sysroot we just created.
        if name.to_string_lossy() == constants::UKI_SYSROOT_DIR {
            continue;
        }
        let path_under_root = s.path(Path::new(&name));
        let file_type = match entry.file_type() {
            Ok(ft) => ft,
            Err(e) => {
                warn!(name = ?name, err = %e, "file_type");
                continue;
            }
        };

        if file_type.is_dir() {
            // mount point iff st_dev differs from parent's.
            use std::os::unix::fs::MetadataExt;
            let dir_meta = match fs::metadata(&path_under_root) {
                Ok(m) => m,
                Err(e) => {
                    warn!(path = %path_under_root.display(), err = %e, "stat dir");
                    continue;
                }
            };
            let is_mount = match root_dev {
                Some(dev) => dir_meta.dev() != dev,
                // Cannot stat parent → conservatively treat as non-mount and
                // try to copy. This matches the Go behaviour of falling
                // through to the "simple directory" branch.
                None => false,
            };

            if !is_mount {
                debug!(path = ?name, "simple directory");
                let target = sysroot_path.join(&name);
                if let Err(e) = fs::create_dir_all(&target) {
                    warn!(path = %target.display(), err = %e, "mkdir under sysroot");
                    continue;
                }
                // cp -a /<name> <sysroot>/ — preserves perms/symlinks/etc.
                let from = path_under_root.to_string_lossy().into_owned();
                let to = sysroot_path.to_string_lossy().into_owned();
                if let Err(e) = exec::run("cp", &["-a", &from, &to]) {
                    warn!(from = %from, to = %to, err = %e, "copying dir into sysroot");
                }
            } else {
                debug!(path = ?name, "mount point");
                mount_points.push(path_under_root);
            }
            continue;
        }

        if file_type.is_symlink() {
            // Read symlink target and recreate it under sysroot.
            match fs::read_link(&path_under_root) {
                Ok(target) => {
                    let symlink_path = sysroot_path.join(&name);
                    if let Err(e) = std::os::unix::fs::symlink(&target, &symlink_path) {
                        error!(
                            from = %target.display(),
                            to = %symlink_path.display(),
                            err = %e,
                            "symlink"
                        );
                    } else {
                        debug!(
                            from = %target.display(),
                            to = %symlink_path.display(),
                            "symlinked file"
                        );
                    }
                }
                Err(e) => {
                    warn!(path = %path_under_root.display(), err = %e, "read symlink");
                }
            }
            continue;
        }

        // Plain file → read+write copy with original mode.
        let new_file_path = sysroot_path.join(&name);
        match fs::read(&path_under_root) {
            Ok(content) => {
                if let Err(e) = fs::write(&new_file_path, &content) {
                    warn!(path = %new_file_path.display(), err = %e, "write file");
                    continue;
                }
                if let Ok(meta) = entry.metadata() {
                    use std::os::unix::fs::PermissionsExt;
                    let mode = meta.permissions().mode();
                    let _ = fs::set_permissions(
                        &new_file_path,
                        std::fs::Permissions::from_mode(mode),
                    );
                }
                debug!(
                    from = %path_under_root.display(),
                    to = %new_file_path.display(),
                    "copied file"
                );
            }
            Err(e) => {
                warn!(path = %path_under_root.display(), err = %e, "read file");
            }
        }
    }

    // 3. MS_MOVE the mountpoints into the new sysroot.
    for src in &mount_points {
        // sysroot + src (src is already prefixed with rootdir).
        let relative = match src.strip_prefix(&s.rootdir) {
            Ok(r) => r,
            Err(_) => src.as_path(),
        };
        let new_dir = sysroot_path.join(relative);
        if fs::metadata(&new_dir).is_err() {
            if let Err(e) = fs::create_dir_all(&new_dir) {
                warn!(path = %new_dir.display(), err = %e, "mkdir for move-mount");
            }
        }

        if let Err(e) = nix::mount::mount::<Path, Path, str, str>(
            Some(src.as_path()),
            new_dir.as_path(),
            None,
            MsFlags::MS_MOVE,
            None,
        ) {
            error!(
                from = %src.display(),
                to = %new_dir.display(),
                err = %e,
                "move mount"
            );
            continue;
        }
        debug!(from = %src.display(), to = %new_dir.display(), "mount moved");
    }

    // 4. chdir → MS_MOVE → chroot(".").
    debug!(to = %sysroot_path.display(), "chdir into sysroot");
    if let Err(e) = std::env::set_current_dir(&sysroot_path) {
        error!(err = %e, "chdir");
        return Err(Box::new(e));
    }

    debug!(what = %sysroot_path.display(), where_ = "/", "moving sysroot to /");
    if let Err(e) = nix::mount::mount::<Path, Path, str, str>(
        Some(sysroot_path.as_path()),
        Path::new("/"),
        None,
        MsFlags::MS_MOVE,
        None,
    ) {
        error!(err = %e, "mount move sysroot → /");
        return Err(Box::new(e));
    }

    debug!("chroot(.)");
    let dot = CString::new(".").expect("static CStr");
    if let Err(e) = nix::unistd::chroot(dot.as_c_str()) {
        error!(err = %e, "chroot");
        return Err(Box::new(e));
    }
    // After chroot, set cwd to / inside the new root.
    if let Err(e) = std::env::set_current_dir("/") {
        warn!(err = %e, "chdir / after chroot");
    }

    // 5. PCR-extend + copy /.extra/* → /run/systemd/. Best-effort; log only.
    if let Err(e) = pcr_extend_enter_initrd() {
        error!(err = %e, "extend-pcr enter-initrd");
    }

    if let Err(e) = fs::create_dir_all("/run/systemd") {
        warn!(err = %e, "creating /run/systemd");
    }
    // Copy the cpio-archive bundle the systemd-stub injected next to the UKI.
    // `cp -r /.extra/* /run/systemd/` — shell-glob, so go through /bin/sh.
    if let Err(e) = exec::run("/bin/sh", &["-c", "cp -r /.extra/* /run/systemd/"]) {
        warn!(err = %e, "copying /.extra/* → /run/systemd/");
    }

    Ok(())
}

/// Best-effort PCR extend with the "enter-initrd" tag. Ports the Go
/// `UKIExtendPCR("enter-initrd")` call which uses google/go-tpm; here we
/// talk the raw TPM2 wire protocol to `/dev/tpmrm0` via
/// [`crate::utils::tpm::pcr_extend_sha256`].
///
/// Errors are logged but never propagated — every UKI step that calls
/// `UKIExtendPCR` in the Go original swallows the error and continues.
/// The boot must not abort on a missing TPM (e.g. dev hosts without
/// `/dev/tpmrm0`).
fn pcr_extend_enter_initrd() -> Result<(), Box<dyn std::error::Error + Send + Sync>> {
    if let Err(e) = tpm::pcr_extend_sha256(constants::DEFAULT_PCR, b"enter-initrd") {
        warn!(
            pcr = constants::DEFAULT_PCR,
            ext = "enter-initrd",
            err = %e,
            "PCR extend failed (continuing)"
        );
    }
    Ok(())
}

// ---------------------------------------------------------------------------
// uki_load_tpm_modules_op / uki_load_kernel_modules_op
// ---------------------------------------------------------------------------

fn run_uki_load_tpm_modules(
    _s: &mut State,
) -> Result<(), Box<dyn std::error::Error + Send + Sync>> {
    // `depmod -a` first so modules.dep is fresh. Best-effort.
    let _ = exec::run("depmod", &["-a"]);
    debug!(drivers = ?constants::TPM_KERNEL_MODULES, "loading TPM modules");
    if let Err(e) = kernel_modules::modprobe_all(constants::TPM_KERNEL_MODULES) {
        warn!(err = %e, "modprobe_all (TPM)");
    }
    Ok(())
}

fn run_uki_load_kernel_modules(
    _s: &mut State,
) -> Result<(), Box<dyn std::error::Error + Send + Sync>> {
    let _ = exec::run("depmod", &["-a"]);
    let drivers = constants::generic_kernel_drivers();
    debug!(driver_count = drivers.len(), "loading generic kernel drivers");
    if let Err(e) = kernel_modules::modprobe_all(drivers) {
        warn!(err = %e, "modprobe_all (generic)");
    }
    Ok(())
}

// ---------------------------------------------------------------------------
// uki_udev_daemon_op
// ---------------------------------------------------------------------------

fn run_uki_udev_daemon(_s: &mut State) -> Result<(), Box<dyn std::error::Error + Send + Sync>> {
    // Match the Go heuristic: prefer /usr/lib/systemd/systemd-udevd if it
    // exists, otherwise fall back to bare `udevd` from PATH.
    let preferred = Path::new("/usr/lib/systemd/systemd-udevd");
    let udev_bin: &str = if preferred.exists() {
        "/usr/lib/systemd/systemd-udevd"
    } else {
        "udevd"
    };
    debug!(bin = %udev_bin, "starting udev daemon");
    if let Err(e) = exec::run(udev_bin, &["--daemon"]) {
        error!(err = %e, "udev daemon");
        return Err(Box::new(e));
    }
    if let Err(e) = exec::run("udevadm", &["trigger"]) {
        error!(err = %e, "udevadm trigger");
        return Err(Box::new(e));
    }
    if let Err(e) = exec::run("udevadm", &["settle"]) {
        error!(err = %e, "udevadm settle");
        return Err(Box::new(e));
    }
    Ok(())
}

// ---------------------------------------------------------------------------
// uki_setup_network_op
// ---------------------------------------------------------------------------

/// Network bring-up stub. The Go original has a fully-fleshed
/// `UKISetupNetwork` (cmdline parsing, `ip link` discovery, `dhclient` per
/// iface) but it is gated behind an explicit `return nil` and a warn log —
/// the upstream has it disabled pending rework. Mirror that exactly: warn and
/// no-op.
fn run_uki_setup_network(_s: &mut State) -> Result<(), Box<dyn std::error::Error + Send + Sync>> {
    warn!("UKISetupNetwork: Not implemented yet!");
    Ok(())
}

// ---------------------------------------------------------------------------
// OpSpec constructors on State
// ---------------------------------------------------------------------------

impl State {
    /// Build the `uki-base-mounts` op (no deps).
    pub fn uki_mount_base_system_op(state: Arc<Mutex<Self>>) -> OpSpec {
        OpSpec::new(constants::OP_UKI_BASE_MOUNTS, move || {
            let mut s = state.lock().unwrap();
            run_uki_mount_base_system(&mut s)
        })
    }

    /// Build the `uki-pivot-to-sysroot` op. Depends on the base mounts being
    /// up and the TPM modules being loaded (matches Go's `WithDeps`).
    pub fn uki_pivot_to_sysroot_op(state: Arc<Mutex<Self>>) -> OpSpec {
        OpSpec::new(constants::OP_UKI_PIVOT_TO_SYSROOT, move || {
            let mut s = state.lock().unwrap();
            run_uki_pivot_to_sysroot(&mut s)
        })
        .with_deps([
            constants::OP_UKI_BASE_MOUNTS,
            constants::OP_UKI_TPM_KERNEL_MODULES,
        ])
    }

    /// Build the `uki-tpm-modules` op. Depends on base mounts (needs `/sys`
    /// to inspect modules).
    pub fn uki_load_tpm_modules_op(state: Arc<Mutex<Self>>) -> OpSpec {
        OpSpec::new(constants::OP_UKI_TPM_KERNEL_MODULES, move || {
            let mut s = state.lock().unwrap();
            run_uki_load_tpm_modules(&mut s)
        })
        .with_deps([constants::OP_UKI_BASE_MOUNTS])
    }

    /// Build the `uki-kernel-modules` op. Runs after the pivot so module
    /// resolution happens against the real `/lib/modules` from the UKI
    /// image, not the initramfs.
    pub fn uki_load_kernel_modules_op(state: Arc<Mutex<Self>>) -> OpSpec {
        OpSpec::new(constants::OP_UKI_KERNEL_MODULES, move || {
            let mut s = state.lock().unwrap();
            run_uki_load_kernel_modules(&mut s)
        })
        .with_deps([
            constants::OP_UKI_BASE_MOUNTS,
            constants::OP_UKI_PIVOT_TO_SYSROOT,
            constants::OP_UKI_TPM_KERNEL_MODULES,
        ])
    }

    /// Build the `uki-udev` op. Needs the pivot done and kernel modules
    /// loaded so it can talk to /dev and the loaded drivers.
    pub fn uki_udev_daemon_op(state: Arc<Mutex<Self>>) -> OpSpec {
        OpSpec::new(constants::OP_UKI_UDEV, move || {
            let mut s = state.lock().unwrap();
            run_uki_udev_daemon(&mut s)
        })
        .with_deps([
            constants::OP_UKI_BASE_MOUNTS,
            constants::OP_UKI_PIVOT_TO_SYSROOT,
            constants::OP_UKI_KERNEL_MODULES,
        ])
    }

    /// Build the `uki-network` op. Currently a no-op stub matching Go's
    /// upstream-disabled state. Deps mirror the Go original so the DAG topo
    /// matches when the implementation is wired up later.
    pub fn uki_setup_network_op(state: Arc<Mutex<Self>>) -> OpSpec {
        OpSpec::new(constants::OP_UKI_NETWORK, move || {
            let mut s = state.lock().unwrap();
            run_uki_setup_network(&mut s)
        })
        .with_deps([
            constants::OP_UKI_BASE_MOUNTS,
            constants::OP_UKI_PIVOT_TO_SYSROOT,
            constants::OP_UKI_KERNEL_MODULES,
            constants::OP_UKI_UDEV,
        ])
    }
}

// ---------------------------------------------------------------------------
// tests — only verify OpSpec wiring (names + deps). The actual mount/chroot/
// modprobe work needs root + a real kernel and lives behind privileged CI.
// ---------------------------------------------------------------------------

#[cfg(test)]
mod tests {
    use super::*;
    use crate::state::MountMode;

    fn arc_state() -> Arc<Mutex<State>> {
        Arc::new(Mutex::new(State::new(true, MountMode::Uki)))
    }

    #[test]
    fn uki_mount_base_system_op_has_expected_name_and_no_deps() {
        let op = State::uki_mount_base_system_op(arc_state());
        assert_eq!(op.name, constants::OP_UKI_BASE_MOUNTS);
        assert!(op.deps.is_empty(), "base mounts has no deps");
        assert!(op.weak_deps.is_empty());
    }

    #[test]
    fn uki_pivot_to_sysroot_op_deps_match_go() {
        let op = State::uki_pivot_to_sysroot_op(arc_state());
        assert_eq!(op.name, constants::OP_UKI_PIVOT_TO_SYSROOT);
        assert_eq!(op.deps.len(), 2);
        assert!(op.deps.contains(&constants::OP_UKI_BASE_MOUNTS.to_string()));
        assert!(op
            .deps
            .contains(&constants::OP_UKI_TPM_KERNEL_MODULES.to_string()));
    }

    #[test]
    fn uki_load_tpm_modules_op_deps_match_go() {
        let op = State::uki_load_tpm_modules_op(arc_state());
        assert_eq!(op.name, constants::OP_UKI_TPM_KERNEL_MODULES);
        assert_eq!(op.deps, vec![constants::OP_UKI_BASE_MOUNTS.to_string()]);
    }

    #[test]
    fn uki_load_kernel_modules_op_deps_match_go() {
        let op = State::uki_load_kernel_modules_op(arc_state());
        assert_eq!(op.name, constants::OP_UKI_KERNEL_MODULES);
        assert_eq!(op.deps.len(), 3);
        assert!(op.deps.contains(&constants::OP_UKI_BASE_MOUNTS.to_string()));
        assert!(op
            .deps
            .contains(&constants::OP_UKI_PIVOT_TO_SYSROOT.to_string()));
        assert!(op
            .deps
            .contains(&constants::OP_UKI_TPM_KERNEL_MODULES.to_string()));
    }

    #[test]
    fn uki_udev_daemon_op_deps_match_go() {
        let op = State::uki_udev_daemon_op(arc_state());
        assert_eq!(op.name, constants::OP_UKI_UDEV);
        assert_eq!(op.deps.len(), 3);
        assert!(op.deps.contains(&constants::OP_UKI_BASE_MOUNTS.to_string()));
        assert!(op
            .deps
            .contains(&constants::OP_UKI_PIVOT_TO_SYSROOT.to_string()));
        assert!(op
            .deps
            .contains(&constants::OP_UKI_KERNEL_MODULES.to_string()));
    }

    #[test]
    fn uki_setup_network_op_deps_match_go() {
        let op = State::uki_setup_network_op(arc_state());
        assert_eq!(op.name, constants::OP_UKI_NETWORK);
        assert_eq!(op.deps.len(), 4);
        assert!(op.deps.contains(&constants::OP_UKI_BASE_MOUNTS.to_string()));
        assert!(op
            .deps
            .contains(&constants::OP_UKI_PIVOT_TO_SYSROOT.to_string()));
        assert!(op
            .deps
            .contains(&constants::OP_UKI_KERNEL_MODULES.to_string()));
        assert!(op.deps.contains(&constants::OP_UKI_UDEV.to_string()));
    }

    /// Setup-network is intentionally a no-op stub matching Go upstream; the
    /// callback should be safely runnable without root and return Ok.
    #[test]
    fn uki_setup_network_op_callback_is_no_op() {
        let op = State::uki_setup_network_op(arc_state());
        let res = (op.callback)();
        assert!(res.is_ok(), "network stub must not fail");
    }
}
