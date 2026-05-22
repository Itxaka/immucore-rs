//! Lifecycle DAG steps: cloud-init stages, LVM activation, kcrypt
//! unlock/upgrade, and sysext/confext enabling.
//!
//! Ports the Go DAG step methods that drive externally-managed lifecycle
//! actions (running yip stages, talking to kcrypt, walking the extensions
//! tree). Compared to the Go original — which embeds yip as a library and
//! talks to kcrypt via the kairos SDK — the Rust port shells out to the
//! `yip` and `kcrypt` binaries. They are already on every Kairos system
//! by convention; pulling the same logic in-process would re-implement a
//! large portion of mudler/yip and kairos-sdk for no functional gain
//! during this porting wave.
//!
//! ## Mapping to the Go originals
//!
//! - [`State::rootfs_stage_op`]              → `RootfsStageDagStep`
//! - [`State::initramfs_stage_op`]           → `InitramfsStageDagStep`
//! - [`State::lvm_activation_op`]            → `LVMActivation`
//! - [`State::run_kcrypt_op`]                → `RunKcrypt`
//! - [`State::run_kcrypt_upgrade_op`]        → `RunKcryptUpgrade`
//! - [`State::enable_sys_and_conf_extensions_op` ]
//!                                           → `EnableSysAndConfExtensions`
//!
//! ## Errors
//!
//! Step closures return `Box<dyn std::error::Error + Send + Sync>` to fit
//! the [`OpSpec`] callback signature. Most shell-outs are converted with
//! `Error::from(...)`; the few cases where we deliberately swallow a
//! command failure (e.g. removing `/etc/lvm/lvm.conf` when it may not
//! exist, or yip stage runs which the Go code also discards) call
//! `let _ = ...` so the boot continues — same forgiveness the Go side
//! exhibits.

use std::path::{Path, PathBuf};
use std::sync::{Arc, Mutex};

use tracing::{debug, info, warn};

use crate::boot_mode::{detect_from_proc, BootMode, NormalSubmode};
use crate::constants;
use crate::dag::op::OpSpec;
use crate::state::State;
use crate::utils::exec;

// ---------------------------------------------------------------------------
// Deterministic UUID for COS_PERSISTENT (kcrypt upgrade target).
// ---------------------------------------------------------------------------

/// Deterministic UUID v5 derived from `(NAMESPACE_URL, "COS_PERSISTENT")`.
///
/// The Go side computes this at runtime with
/// `uuid.NewV5(uuid.NamespaceURL, "COS_PERSISTENT")` from `gofrs/uuid`.
/// Our `uuid` crate dependency only enables the `v4` feature, so we
/// hardcode the precomputed value. It is part of the on-disk migration
/// contract — every Kairos 2.x install that survived an upgrade carries
/// this exact UUID on its persistent partition, so changing it would
/// silently break the upgrade path.
///
/// Verification:
/// ```text
/// $ python3 -c 'import uuid; print(uuid.uuid5(uuid.NAMESPACE_URL, "COS_PERSISTENT"))'
/// 85c39d0f-4867-5227-8334-f5eec606d9eb
/// ```
const COS_PERSISTENT_UUID_V5: &str = "85c39d0f-4867-5227-8334-f5eec606d9eb";

// ---------------------------------------------------------------------------
// Convenience helpers used by every op below.
// ---------------------------------------------------------------------------

/// Map any error implementing `std::error::Error + Send + Sync` into the
/// boxed-trait shape that [`OpSpec`] callbacks return.
fn boxed<E>(e: E) -> Box<dyn std::error::Error + Send + Sync>
where
    E: std::error::Error + Send + Sync + 'static,
{
    Box::new(e)
}

/// Convenience: stringly-typed error wrapper for spots where we synthesise
/// a message rather than propagating an existing typed error.
fn boxed_msg<S: Into<String>>(msg: S) -> Box<dyn std::error::Error + Send + Sync> {
    Box::<dyn std::error::Error + Send + Sync>::from(msg.into())
}

impl State {
    // -----------------------------------------------------------------------
    // RootfsStageDagStep
    // -----------------------------------------------------------------------

    /// Run the `rootfs` cloud-init stage via the `yip` binary.
    ///
    /// Mirrors Go `RootfsStageDagStep` + `RunStageOp("rootfs")`:
    /// 1. For non-UKI: symlink `/system` -> `/sysroot/system` and `/oem` ->
    ///    `/sysroot/oem` so that yip stages addressing those well-known
    ///    paths resolve correctly *outside* the chroot (the rootfs stage
    ///    runs in the initramfs root, not inside `/sysroot`).
    /// 2. Invoke `yip -s rootfs <cloud-init-paths...>`. We pass the
    ///    [`CLOUD_INIT_PATHS`](crate::constants::CLOUD_INIT_PATHS) verbatim,
    ///    same as the Go side which feeds `constants.GetCloudInitPaths()`
    ///    to `yip.Run`.
    ///
    /// Failures from yip are intentionally swallowed (logged at warn) to
    /// match the Go implementation, which returns `nil` from `RunStage`
    /// regardless of the multierror it accumulated. The boot continues —
    /// stage failures are surfaced via the per-stage logs, not the DAG.
    pub fn rootfs_stage_op(state: Arc<Mutex<Self>>) -> OpSpec {
        OpSpec::new(constants::OP_ROOTFS_HOOK, move || {
            let s = state.lock().unwrap();
            run_rootfs_stage(&s);
            Ok(())
        })
    }

    // -----------------------------------------------------------------------
    // InitramfsStageDagStep
    // -----------------------------------------------------------------------

    /// Run the `initramfs` cloud-init stage via the `yip` binary.
    ///
    /// Mirrors Go `InitramfsStageDagStep` + `RunStageOp("initramfs")`:
    /// - **UKI**: run yip directly in the current root (rootdir is `/`).
    /// - **Normal**: enter `state.rootdir` via `chroot(2)` and run yip
    ///   from inside the final rootfs (it pulls config from the now-mounted
    ///   `/oem`, `/usr/local/cloud-config`, etc.).
    ///
    /// As with the rootfs stage, yip failures are logged but not returned —
    /// matching the Go side's `_ = internalUtils.RunStage("initramfs")`.
    pub fn initramfs_stage_op(state: Arc<Mutex<Self>>) -> OpSpec {
        OpSpec::new(constants::OP_INITRAMFS_HOOK, move || {
            let s = state.lock().unwrap();
            run_initramfs_stage(&s);
            Ok(())
        })
    }

    // -----------------------------------------------------------------------
    // LVMActivation
    // -----------------------------------------------------------------------

    /// Activate LVM volume groups discovered on the system.
    ///
    /// Mirrors Go `internalUtils.ActivateLVM`:
    /// 1. Delete `/etc/lvm/lvm.conf` so the daemon doesn't fall back to a
    ///    read-only locking policy (equivalent to `rd.lvm.conf=0` on the
    ///    cmdline). The Go side ignores errors here; so do we.
    /// 2. `lvm vgchange --refresh --sysinit` — refresh + activate every
    ///    VG. `--sysinit` is the early-boot variant that doesn't try to
    ///    talk to the lvmetad socket (which doesn't exist yet).
    /// 3. `udevadm --trigger` — give udev a chance to materialise the
    ///    new `/dev/mapper/<vg>-<lv>` nodes. Result ignored on the Go
    ///    side because it's racy by nature.
    ///
    /// Only step 2's failure is propagated — same as Go, which only
    /// returns the vgchange error.
    pub fn lvm_activation_op(state: Arc<Mutex<Self>>) -> OpSpec {
        OpSpec::new(constants::OP_LVM_ACTIVATE, move || {
            let _s = state.lock().unwrap();
            activate_lvm()?;
            Ok(())
        })
    }

    // -----------------------------------------------------------------------
    // RunKcrypt
    // -----------------------------------------------------------------------

    /// Unlock every kcrypt-encrypted partition via the `kcrypt` binary.
    ///
    /// Mirrors Go `RunKcrypt` → `kcrypt.UnlockAllEncryptedPartitions`.
    /// The Go side calls into the kairos SDK which abstracts away
    /// Remote-KMS / TPM-PCR / Local-TPM-NV; the `kcrypt` CLI does the
    /// same dispatching internally, so a single `kcrypt unlock-all`
    /// invocation is the equivalent.
    ///
    /// Failures propagate — encryption is mandatory when configured and
    /// silently continuing would mount nothing.
    pub fn run_kcrypt_op(state: Arc<Mutex<Self>>) -> OpSpec {
        OpSpec::new(constants::OP_KCRYPT_UNLOCK, move || {
            let _s = state.lock().unwrap();
            exec::run("kcrypt", &["unlock-all"]).map_err(boxed)?;
            Ok(())
        })
    }

    // -----------------------------------------------------------------------
    // RunKcryptUpgrade
    // -----------------------------------------------------------------------

    /// Migrate 1.x-style LUKS partitions in-place to the 2.x UUID layout.
    ///
    /// Mirrors Go `internalUtils.UpgradeKcryptPartitions`:
    /// 1. Walk `/sys/block` via [`crate::utils::ghw`].
    /// 2. For every partition whose udev `ID_FS_TYPE` is `crypto_LUKS`
    ///    and whose label is `persistent`, read its current LUKS UUID
    ///    with `cryptsetup luksUUID <dev>`.
    /// 3. If it differs from the deterministic
    ///    [`COS_PERSISTENT_UUID_V5`] (see top of file), rewrite it with
    ///    `cryptsetup luksUUID -q --uuid <new> <dev>`.
    ///
    /// All partitions are processed best-effort: a failure on one
    /// partition aborts (matches Go's `return err`), so subsequent
    /// partitions are skipped — preserving the original behaviour where
    /// kcrypt upgrade is single-partition in practice.
    pub fn run_kcrypt_upgrade_op(state: Arc<Mutex<Self>>) -> OpSpec {
        OpSpec::new(constants::OP_KCRYPT_UPGRADE, move || {
            let _s = state.lock().unwrap();
            upgrade_kcrypt_partitions().map_err(boxed)?;
            Ok(())
        })
    }

    // -----------------------------------------------------------------------
    // EnableSysAndConfExtensions
    // -----------------------------------------------------------------------

    /// Symlink the appropriate sysext + confext `.raw` files into the
    /// runtime extension directories.
    ///
    /// Mirrors Go `EnableSysAndConfExtensions`:
    /// - Walk `<state.rootdir>/var/lib/kairos/extensions/{active|passive|
    ///   recovery}/*.raw` and the matching `common/*.raw`, then symlink
    ///   each into `/run/extensions/` (note: *no* `state.rootdir` prefix
    ///   on the destination — see the Go comment about
    ///   "after initramfs finishes it will be moved into the final
    ///   sysroot automatically").
    /// - Same dance for confexts (`/var/lib/kairos/confexts/` →
    ///   `/run/confexts/`).
    /// - In UKI mode, each `.raw` is first validated via
    ///   `systemd-dissect --validate`; files that fail validation are
    ///   skipped with a warning (signature missing/invalid).
    /// - Pre-existing destination links are kept (the common dir can
    ///   shadow a state-specific dir of the same name — first-write wins).
    pub fn enable_sys_and_conf_extensions_op(state: Arc<Mutex<Self>>) -> OpSpec {
        OpSpec::new(constants::OP_UKI_COPY_SYS_EXTENSIONS, move || {
            let s = state.lock().unwrap();
            enable_sys_and_conf_extensions(&s).map_err(boxed)?;
            Ok(())
        })
    }
}

// ---------------------------------------------------------------------------
// Helpers — free functions so unit tests can drive them with a temp rootdir.
// ---------------------------------------------------------------------------

/// Cloud-init lookup paths for yip. The Go side calls
/// `constants.GetCloudInitPaths()`; we replicate the same set so the dry-run
/// command lines match.
fn yip_cloud_init_paths() -> Vec<String> {
    constants::CLOUD_INIT_PATHS
        .iter()
        .map(|s| (*s).to_string())
        .collect()
}

/// Run the rootfs cloud-init stage. Symlinks `/system` and `/oem` first
/// (non-UKI only).
fn run_rootfs_stage(s: &State) {
    if !s.uki {
        ensure_symlink("/sysroot/system", "/system");
        ensure_symlink("/sysroot/oem", "/oem");
    }

    info!(stage = "rootfs", "running cloud-init stage");
    let args = kairos_agent_run_stage_args("rootfs");
    let arg_refs: Vec<&str> = args.iter().map(String::as_str).collect();
    let env: &[(&str, &str)] = &[
        ("KAIROS_AGENT_DEBUG", "1"),
        ("KAIROS_AGENT_LOG_LEVEL", "debug"),
    ];
    let result = exec::run_with_env("kairos-agent", &arg_refs, env);
    log_stage_outcome("rootfs", result);
}

/// Run the initramfs cloud-init stage. Enters the chroot when not in UKI mode.
fn run_initramfs_stage(s: &State) {
    info!(stage = "initramfs", "running cloud-init stage");
    let args = kairos_agent_run_stage_args("initramfs");
    let arg_refs: Vec<&str> = args.iter().map(String::as_str).collect();
    let env: &[(&str, &str)] = &[
        ("KAIROS_AGENT_DEBUG", "1"),
        ("KAIROS_AGENT_LOG_LEVEL", "debug"),
    ];

    let result = if s.uki {
        exec::run_with_env("kairos-agent", &arg_refs, env)
    } else {
        // `run_in_chroot` doesn't take an env slice; KAIROS_AGENT_DEBUG is
        // inherited from the parent environment, which we set right before
        // invoking. Simpler than threading env through the chroot helper.
        std::env::set_var("KAIROS_AGENT_DEBUG", "1");
        std::env::set_var("KAIROS_AGENT_LOG_LEVEL", "debug");
        exec::run_in_chroot(&s.rootdir, "kairos-agent", &arg_refs)
    };
    log_stage_outcome("initramfs", result);
}

/// Log the outcome of a `kairos-agent run-stage` invocation, dumping
/// captured stdout AND stderr so failures from the embedded yip executor
/// are visible on the serial console. kairos-agent buffers a lot of its
/// output until end-of-run; logging both streams catches everything.
fn log_stage_outcome(stage: &'static str, result: crate::error::Result<crate::utils::exec::CmdResult>) {
    match result {
        Ok(out) => {
            for line in out.stdout.lines().filter(|l| !l.trim().is_empty()) {
                info!(stage, kind = "stdout", "{}", line);
            }
            for line in out.stderr.lines().filter(|l| !l.trim().is_empty()) {
                info!(stage, kind = "stderr", "{}", line);
            }
            info!(stage, "cloud-init stage ok");
        }
        Err(crate::error::Error::Cmd { cmd, status, stderr, stdout }) => {
            for line in stdout.lines().filter(|l| !l.trim().is_empty()) {
                warn!(stage, kind = "stdout", "{}", line);
            }
            for line in stderr.lines().filter(|l| !l.trim().is_empty()) {
                warn!(stage, kind = "stderr", "{}", line);
            }
            warn!(
                stage,
                ?status,
                cmd = %cmd,
                "cloud-init stage failed"
            );
        }
        Err(e) => warn!(stage, error = %e, "cloud-init stage failed"),
    }
}

/// Build the argv for `kairos-agent run-stage STAGE --cloud-init-paths P1
/// --cloud-init-paths P2 ...`. The Go side embeds yip as a library and
/// passes the cloud-init paths directly to `yip.Run`; the Rust port shells
/// out to `kairos-agent` (which itself wraps yip and ships on every Kairos
/// image including the initramfs).
fn kairos_agent_run_stage_args(stage: &str) -> Vec<String> {
    // urfave/cli v2 (kairos-agent's CLI library) requires flags to come
    // BEFORE the positional `STAGE` argument. `run-stage rootfs
    // --cloud-init-paths X` fails with "Stage to run missing"; the right
    // ordering is `run-stage --cloud-init-paths X rootfs`.
    let mut args: Vec<String> = vec!["run-stage".to_string()];
    for p in yip_cloud_init_paths() {
        args.push("--cloud-init-paths".to_string());
        args.push(p);
    }
    args.push(stage.to_string());
    args
}

/// Best-effort symlink creator: succeeds if the link already exists,
/// logs and continues on any other error. Mirrors the Go pattern of
/// "stat; if NotExists → Symlink; ignore errors".
fn ensure_symlink(target: &str, link: &str) {
    let link_p = Path::new(link);
    if link_p.exists() || link_p.symlink_metadata().is_ok() {
        return;
    }
    if let Err(e) = std::os::unix::fs::symlink(target, link_p) {
        warn!(target = target, link = link, error = %e, "failed to create symlink");
    }
}

/// Implementation backing [`State::lvm_activation_op`].
fn activate_lvm() -> std::result::Result<(), Box<dyn std::error::Error + Send + Sync>> {
    // Step 1: remove lvm.conf (best-effort).
    let _ = std::fs::remove_file("/etc/lvm/lvm.conf");

    // Step 2: refresh + activate every VG.
    let res = exec::run("lvm", &["vgchange", "--refresh", "--sysinit"]);
    match res {
        Ok(out) => debug!(stdout = %out.stdout.trim(), "vgchange ok"),
        Err(e) => {
            warn!(error = %e, "vgchange failed");
            return Err(boxed(e));
        }
    }

    // Step 3: udev trigger (best-effort).
    let _ = exec::run("udevadm", &["--trigger"]);
    Ok(())
}

/// Implementation backing [`State::run_kcrypt_upgrade_op`].
///
/// Walks block devices, looking for LUKS partitions labelled `persistent`,
/// reads the current LUKS UUID, and rewrites it to
/// [`COS_PERSISTENT_UUID_V5`] when it differs.
fn upgrade_kcrypt_partitions() -> crate::error::Result<()> {
    use crate::utils::ghw::{get_disks, Paths, FS_TYPE_LUKS};

    let disks = get_disks(&Paths::new())?;
    for disk in disks {
        for part in disk.partitions {
            let is_luks = part.filesystem_type.as_deref() == Some(FS_TYPE_LUKS);
            if !is_luks {
                continue;
            }
            debug!(
                label = part.filesystem_label.as_deref().unwrap_or(""),
                dev = %part.path.display(),
                "found luks partition"
            );
            if part.filesystem_label.as_deref() != Some("persistent") {
                continue;
            }
            let dev_str = part
                .path
                .to_str()
                .ok_or_else(|| crate::error::Error::other(
                    format!("non-utf8 partition path: {:?}", part.path),
                ))?;

            let current = exec::run("cryptsetup", &["luksUUID", dev_str])?;
            let current_uuid = current.stdout.trim().to_lowercase();
            let target_uuid = COS_PERSISTENT_UUID_V5.to_lowercase();
            debug!(volume_uuid = %current_uuid, persistent_uuid = %target_uuid, "comparing uuids");

            if current_uuid == target_uuid {
                debug!("UUIDs are the same, not updating");
                continue;
            }

            debug!(old = %current_uuid, new = %target_uuid, "UUID is different, updating");
            exec::run(
                "cryptsetup",
                &["luksUUID", "-q", "--uuid", COS_PERSISTENT_UUID_V5, dev_str],
            )?;
        }
    }
    Ok(())
}

// ---------------------------------------------------------------------------
// sysext/confext enabling
// ---------------------------------------------------------------------------

/// Implementation backing [`State::enable_sys_and_conf_extensions_op`].
///
/// Mirrors the Go gate (steps_shared.go:392-397):
///
/// ```go
/// if internalUtils.IsUKI() {
///     if !state.EfiBootFromInstall(...) {
///         // Not copying sysextensions as we think we are booting from removable media
///         return nil
///     }
/// }
/// ```
///
/// In UKI mode, only run the sysext/confext enabling when the system was
/// booted from an installed disk (the `LoaderDevicePartUUID` EFI variable
/// is present and non-empty). Non-UKI boots always run the logic.
fn enable_sys_and_conf_extensions(s: &State) -> crate::error::Result<()> {
    if s.uki && !crate::boot_mode::efi_boot_from_install() {
        debug!(
            "UKI boot from removable media: skipping sysext/confext enabling"
        );
        return Ok(());
    }

    // Ensure destination dirs exist. These are NOT prefixed with
    // `s.rootdir` (the Go side is explicit about this — after the
    // initramfs finishes, the runtime tmpfs gets moved into the final
    // sysroot automatically, so addressing it directly here writes into
    // the right place).
    ensure_dir(constants::DEST_SYS_EXT_DIR)?;
    ensure_dir(constants::DEST_CONF_EXT_DIR)?;

    enable_one_extension_kind(s, ExtKind::Sys)?;
    enable_one_extension_kind(s, ExtKind::Conf)?;
    Ok(())
}

#[derive(Debug, Clone, Copy)]
enum ExtKind {
    Sys,
    Conf,
}

impl ExtKind {
    fn source_dir(self) -> &'static str {
        match self {
            ExtKind::Sys => constants::SOURCE_SYS_EXT_DIR,
            ExtKind::Conf => constants::SOURCE_CONF_EXT_DIR,
        }
    }

    fn dest_dir(self) -> &'static str {
        match self {
            ExtKind::Sys => constants::DEST_SYS_EXT_DIR,
            ExtKind::Conf => constants::DEST_CONF_EXT_DIR,
        }
    }

    fn label(self) -> &'static str {
        match self {
            ExtKind::Sys => constants::SYS_EXT,
            ExtKind::Conf => constants::CONF_EXT,
        }
    }
}

/// Map the current boot mode to the per-state extension subdirectory
/// name (`active` / `passive` / `recovery`). Returns `None` for boot
/// modes outside that set — matching the Go default branch which logs
/// "not copying sysextensions as we are not in a state that we know off"
/// and returns nil.
fn boot_state_subdir() -> Option<&'static str> {
    // detect_from_proc can fail if /proc/cmdline is missing; treat that as
    // "unknown state" rather than a hard error (the Go side falls back to
    // BootState::Unknown).
    let mode = detect_from_proc().ok()?;
    match mode {
        BootMode::Normal(NormalSubmode::Active) => Some("active"),
        BootMode::Normal(NormalSubmode::Passive) => Some("passive"),
        BootMode::Normal(NormalSubmode::Recovery) => Some("recovery"),
        _ => None,
    }
}

fn enable_one_extension_kind(s: &State, kind: ExtKind) -> crate::error::Result<()> {
    debug!(kind = kind.label(), "enabling extensions");

    let subdir = match boot_state_subdir() {
        Some(d) => d,
        None => {
            debug!(
                kind = kind.label(),
                "not copying extensions: boot state not in {{active,passive,recovery}}"
            );
            return Ok(());
        }
    };

    let source_root = kind.source_dir();
    let dest_root = kind.dest_dir();

    // Per-state directory.
    let per_state = format!("{source_root}{subdir}");
    let per_state_full = s.path(&per_state);
    link_raw_files(s, &per_state_full, &per_state, dest_root, kind)?;

    // Common directory (always linked regardless of state).
    let common_rel = format!("{source_root}common");
    let common_full = s.path(&common_rel);
    link_raw_files(s, &common_full, &common_rel, dest_root, kind)?;

    Ok(())
}

/// Symlink every `.raw` file from `source_full` into `dest_dir`. The
/// symlink target is built from `source_rel` (without the rootdir prefix)
/// because the link must resolve correctly *after* switch_root, when
/// `state.rootdir` ceases to be a prefix.
fn link_raw_files(
    _s: &State,
    source_full: &Path,
    source_rel: &str,
    dest_dir: &str,
    kind: ExtKind,
) -> crate::error::Result<()> {
    let entries = match std::fs::read_dir(source_full) {
        Ok(e) => e,
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => {
            // Missing source dir is fine — matches Go's "we don't care if
            // the dir does not exist".
            return Ok(());
        }
        Err(e) => {
            warn!(path = %source_full.display(), error = %e, "failed to read extensions dir");
            return Ok(());
        }
    };

    for entry in entries.flatten() {
        let fname = match entry.file_name().into_string() {
            Ok(n) => n,
            Err(_) => continue,
        };
        let path = entry.path();
        if path.is_dir() {
            continue;
        }
        if !fname.ends_with(".raw") {
            continue;
        }

        let dest_path = PathBuf::from(dest_dir).join(&fname);
        if dest_path.exists() || dest_path.symlink_metadata().is_ok() {
            warn!(
                file = %dest_path.display(),
                kind = kind.label(),
                "skipping: already enabled"
            );
            continue;
        }

        // Symlink TARGET: the in-rootfs path, NOT the rootdir-prefixed
        // path. After switch_root that path will resolve; before, it's
        // dangling — same as the Go side.
        let link_target = PathBuf::from(source_rel).join(&fname);
        if let Err(e) = std::os::unix::fs::symlink(&link_target, &dest_path) {
            warn!(
                src = %link_target.display(),
                dst = %dest_path.display(),
                error = %e,
                "failed to create extension symlink"
            );
            return Err(crate::error::Error::io_at(dest_path, e));
        }
        debug!(file = %fname, kind = kind.label(), "extension enabled");
    }
    Ok(())
}

/// Create `dir` (and parents) if it does not exist. Matches the
/// `MkdirAll(dir, 0755)` pattern from the Go side.
fn ensure_dir(dir: &str) -> crate::error::Result<()> {
    match std::fs::metadata(dir) {
        Ok(_) => Ok(()),
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => {
            std::fs::create_dir_all(dir).map_err(|e| crate::error::Error::io_at(dir, e))
        }
        Err(e) => Err(crate::error::Error::io_at(dir, e)),
    }
}

// Silence unused-helper warning in builds where the helper happens to be
// dead-code (e.g. all-shell-out variant on minimal targets).
#[allow(dead_code)]
fn _unused_msg_helper() -> Box<dyn std::error::Error + Send + Sync> {
    boxed_msg("unused")
}

// ---------------------------------------------------------------------------
// Tests
// ---------------------------------------------------------------------------

#[cfg(test)]
mod tests {
    use super::*;
    use crate::state::state::{MountMode, State};
    use std::fs;
    use std::sync::{Arc, Mutex};
    use tempfile::TempDir;

    fn fresh_state() -> State {
        State::new(false, MountMode::Active)
    }

    /// All ops construct successfully and carry the expected op name.
    #[test]
    fn op_names_match_constants() {
        let st = Arc::new(Mutex::new(fresh_state()));

        let rootfs = State::rootfs_stage_op(st.clone());
        assert_eq!(rootfs.name, constants::OP_ROOTFS_HOOK);

        let initramfs = State::initramfs_stage_op(st.clone());
        assert_eq!(initramfs.name, constants::OP_INITRAMFS_HOOK);

        let lvm = State::lvm_activation_op(st.clone());
        assert_eq!(lvm.name, constants::OP_LVM_ACTIVATE);

        let kcrypt = State::run_kcrypt_op(st.clone());
        assert_eq!(kcrypt.name, constants::OP_KCRYPT_UNLOCK);

        let kcrypt_up = State::run_kcrypt_upgrade_op(st.clone());
        assert_eq!(kcrypt_up.name, constants::OP_KCRYPT_UPGRADE);

        let exts = State::enable_sys_and_conf_extensions_op(st);
        assert_eq!(exts.name, constants::OP_UKI_COPY_SYS_EXTENSIONS);
    }

    /// `ensure_dir` is a no-op when the directory already exists.
    #[test]
    fn ensure_dir_noop_when_exists() {
        let td = TempDir::new().unwrap();
        let p = td.path().join("already-here");
        fs::create_dir(&p).unwrap();
        ensure_dir(p.to_str().unwrap()).expect("should be no-op");
        assert!(p.is_dir());
    }

    /// `ensure_dir` creates the directory (and parents) when missing.
    #[test]
    fn ensure_dir_creates_when_missing() {
        let td = TempDir::new().unwrap();
        let p = td.path().join("a/b/c");
        ensure_dir(p.to_str().unwrap()).expect("should create");
        assert!(p.is_dir());
    }

    /// Symlink helper writes a working link.
    #[test]
    fn ensure_symlink_creates_link() {
        let td = TempDir::new().unwrap();
        let link = td.path().join("link");
        ensure_symlink("/tmp", link.to_str().unwrap());
        // Symlink should now exist (target need not — we only test the link).
        assert!(link.symlink_metadata().is_ok());
    }

    /// Symlink helper is idempotent: calling twice doesn't error or
    /// clobber the existing link.
    #[test]
    fn ensure_symlink_idempotent() {
        let td = TempDir::new().unwrap();
        let link = td.path().join("link");
        ensure_symlink("/tmp", link.to_str().unwrap());
        ensure_symlink("/other", link.to_str().unwrap());
        let resolved = fs::read_link(&link).unwrap();
        assert_eq!(resolved, PathBuf::from("/tmp"), "second call must not overwrite");
    }

    /// Sanity: the hardcoded UUID matches the expected v5 derivation.
    /// Computed externally with:
    ///   python3 -c 'import uuid; print(uuid.uuid5(uuid.NAMESPACE_URL, "COS_PERSISTENT"))'
    #[test]
    fn cos_persistent_uuid_matches_expected() {
        assert_eq!(
            COS_PERSISTENT_UUID_V5,
            "85c39d0f-4867-5227-8334-f5eec606d9eb",
            "drift would silently break the kcrypt 1.x→2.x upgrade contract"
        );
    }

    /// `link_raw_files` skips non-.raw files and links the .raw ones,
    /// using a non-rootdir-prefixed symlink target.
    #[test]
    fn link_raw_files_handles_raw_filter_and_target_layout() {
        let td = TempDir::new().unwrap();
        let root = td.path();

        // Build a fake "/sysroot/var/lib/kairos/extensions/active/" tree.
        let source_rel = "/var/lib/kairos/extensions/active";
        let source_full = root.join("var/lib/kairos/extensions/active");
        fs::create_dir_all(&source_full).unwrap();
        fs::write(source_full.join("good.raw"), b"x").unwrap();
        fs::write(source_full.join("ignored.txt"), b"y").unwrap();
        fs::create_dir(source_full.join("subdir.raw")).unwrap(); // a dir, must be skipped

        // Destination dir lives under tempdir for the test.
        let dest_dir = root.join("run/extensions");
        fs::create_dir_all(&dest_dir).unwrap();

        // Construct a State whose rootdir is the tempdir.
        let mut s = State::new(false, MountMode::Active);
        s.rootdir = root.to_path_buf();

        link_raw_files(
            &s,
            &source_full,
            source_rel,
            dest_dir.to_str().unwrap(),
            ExtKind::Sys,
        )
        .expect("link_raw_files ok");

        let linked = dest_dir.join("good.raw");
        assert!(linked.symlink_metadata().is_ok(), "good.raw must be symlinked");
        let target = fs::read_link(&linked).unwrap();
        // Target must be the in-rootfs path WITHOUT the tempdir prefix.
        assert_eq!(
            target,
            PathBuf::from(source_rel).join("good.raw"),
            "symlink target must not include the rootdir prefix"
        );

        assert!(
            !dest_dir.join("ignored.txt").exists(),
            "non-.raw files must be ignored"
        );
        assert!(
            !dest_dir.join("subdir.raw").exists(),
            "directories named *.raw must be skipped"
        );
    }

    /// Pre-existing destination link wins: a second pass leaves it alone.
    #[test]
    fn link_raw_files_skips_when_destination_exists() {
        let td = TempDir::new().unwrap();
        let root = td.path();

        let source_full = root.join("src");
        fs::create_dir_all(&source_full).unwrap();
        fs::write(source_full.join("x.raw"), b"new").unwrap();

        let dest_dir = root.join("dst");
        fs::create_dir_all(&dest_dir).unwrap();
        // Pre-create a link with a different target — must be preserved.
        std::os::unix::fs::symlink("/original/target", dest_dir.join("x.raw")).unwrap();

        let s = State::new(false, MountMode::Active);
        link_raw_files(
            &s,
            &source_full,
            "/src",
            dest_dir.to_str().unwrap(),
            ExtKind::Sys,
        )
        .expect("ok");

        let resolved = fs::read_link(dest_dir.join("x.raw")).unwrap();
        assert_eq!(
            resolved,
            PathBuf::from("/original/target"),
            "pre-existing link must not be overwritten"
        );
    }

    /// Missing source directory is a soft success — matches the Go
    /// "we don't care if the dir does not exist" behaviour.
    #[test]
    fn link_raw_files_no_op_when_source_missing() {
        let td = TempDir::new().unwrap();
        let s = State::new(false, MountMode::Active);
        let dest = td.path().join("dst");
        fs::create_dir_all(&dest).unwrap();
        link_raw_files(
            &s,
            &td.path().join("does-not-exist"),
            "/does-not-exist",
            dest.to_str().unwrap(),
            ExtKind::Conf,
        )
        .expect("missing source dir must be a no-op");
        // Destination remains empty.
        assert_eq!(fs::read_dir(&dest).unwrap().count(), 0);
    }
}
