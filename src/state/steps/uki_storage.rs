//! UKI storage-side DAG steps.
//!
//! Ports `pkg/state/steps_uki.go` — the half of the UKI flow that runs after
//! the base mounts / pivot / udev are up and the system is ready to touch
//! storage devices:
//!
//! - [`State::uki_unlock_op`]           — `UKIUnlock`: PATH-wrap + kcrypt unlock-all.
//! - [`State::uki_mount_livecd_op`]     — `UKIMountLiveCd`: CDROM + loop-mount efiboot.img.
//! - [`State::uki_boot_init_op`]        — `UKIBootInitDagStep`: PCR extend, remount RO, exec `/sbin/init`.
//! - [`State::uki_mount_esp_partition_op`] — `UKIMountESPPartition`: lsblk → ESP PARTTYPE → mount `/efi`.
//! - [`State::extract_certs_op`]        — `ExtractCerts`: PK / KEK / DB → `/run/verity.d/`.
//! - [`State::migrate_sysext_op`]       — `MigrateSysExt`: 3.3.x → 3.4.x extension layout migration.
//!
//! ## Rust-port caveats
//!
//! Most of these steps wrap functionality the Go side gets from third-party
//! Go libraries that don't have direct Rust equivalents in this crate yet
//! (or at all):
//!
//! - **kcrypt unlock** (`UKIUnlock`): Go calls `unlockEncryptedPartitions()`
//!   which lives in `pkg/state` and ultimately drives the `kcrypt` Go SDK.
//!   Here we shell out to the `kcrypt` binary which is what kairos ships in
//!   the initramfs anyway.
//! - **TPM PCR extend** (`uki_boot_init_op`): Go uses `go-tpm` to call into
//!   `/dev/tpm0` directly. We do the same via [`crate::utils::tpm`], which
//!   speaks the raw TPM2 wire protocol (one command: `TPM2_PCR_Extend`) on
//!   `/dev/tpmrm0` with a fallback to `/dev/tpm0`. No `tss-esapi` /
//!   tpm2-tools dependency needed.
//! - **EFI cert extraction** (`extract_certs_op`): Go uses `go-uefi` /
//!   kairos-sdk `signatures.GetAllFullCerts()` which parses
//!   `/sys/firmware/efi/efivars/{PK,KEK,db}-*` (EFI_VARIABLE_AUTHENTICATION_2
//!   envelope → EFI_SIGNATURE_LIST → EFI_SIGNATURE_DATA → DER X.509). A
//!   from-scratch port is non-trivial and only meaningful on a Kairos image
//!   booted in UKI mode with Secure Boot enrolled; the helper is stubbed
//!   with a TODO and a unit test for the OpSpec name.
//! - **`EfiBootFromInstall`** (used by livecd/ESP/sysext/unlock branches in
//!   Go): provided by [`crate::boot_mode::efi_boot_from_install`]. Each of
//!   `uki_unlock`, `uki_mount_livecd`, `uki_mount_esp_partition`, and
//!   `migrate_sysext` calls it to decide whether to run, mirroring the
//!   corresponding Go gates in `pkg/state/steps_uki.go` (note that
//!   `uki_mount_livecd` is the INVERTED case — it runs only on removable
//!   media).

use std::path::PathBuf;
use std::sync::{Arc, Mutex};
use std::thread;
use std::time::Duration;

use nix::mount::{mount, MsFlags};
use scopeguard::defer;
use tracing::{debug, error, info, warn};

use crate::constants;
use crate::dag::OpSpec;
use crate::error::{Error, Result};
use crate::state::State;
use crate::utils::efi::{get_all_full_certs, pem_encode_certificate, EfiVarPaths};
use crate::utils::exec;

// ---------------------------------------------------------------------------
// Public OpSpec constructors
// ---------------------------------------------------------------------------

impl State {
    /// `UKIUnlock` — kcrypt unlock-all wrapper for UKI.
    ///
    /// Ports `pkg/state/steps_uki.go::UKIUnlock`. Sets `PATH` so the kcrypt
    /// binary can find its helpers, then shells out to `kcrypt unlock-all`.
    /// On error the Go original calls `RebootOrWait`; here we just log and
    /// surface the error to the DAG.
    ///
    /// TODO(rust-port): exercise on a real Kairos image — unit-testing on
    /// dev hosts is impractical because it requires kcrypt + LUKS volumes.
    pub fn uki_unlock_op(state: Arc<Mutex<Self>>) -> OpSpec {
        OpSpec::new(constants::OP_UKI_KCRYPT, move || {
            let mut s = state.lock().unwrap();
            uki_unlock(&mut s).map_err(|e| {
                error!(error = %e, "uki_unlock failed");
                Box::<dyn std::error::Error + Send + Sync>::from(e.to_string())
            })
        })
    }

    /// `UKIMountLiveCd` — discover and mount the livecd ISO + nested efiboot.img.
    ///
    /// Ports `pkg/state/steps_uki.go::UKIMountLiveCd`. Tries
    /// `/dev/disk/by-label/UKI_ISO_INSTALL` first (5 retries with linear
    /// back-off because udev may not have settled yet), falls back to
    /// `/dev/sr0`. Mounts at [`constants::UKI_LIVECD_MOUNT_POINT`] then
    /// loop-mounts the nested `efiboot.img` at [`constants::UKI_ISO_BASE_TREE`].
    pub fn uki_mount_livecd_op(state: Arc<Mutex<Self>>) -> OpSpec {
        OpSpec::new(constants::OP_UKI_MOUNT_LIVECD, move || {
            let mut s = state.lock().unwrap();
            uki_mount_livecd(&mut s).map_err(|e| {
                error!(error = %e, "uki_mount_livecd failed");
                Box::<dyn std::error::Error + Send + Sync>::from(e.to_string())
            })
        })
    }

    /// `UKIBootInitDagStep` — PCR-extend "leave-initrd", remount `/` RO, exec `/sbin/init`.
    ///
    /// Ports `pkg/state/steps_uki.go::UKIBootInitDagStep`. This is the last
    /// step of the UKI DAG; on success it does not return (execv replaces
    /// the current process image). Failure paths drop to an emergency shell
    /// in Go — we log and surface the error here (the registrar may still
    /// call into the emergency-shell helper once it exists in the Rust port).
    ///
    /// TODO(rust-port): exercise on a real Kairos image — unit-testing on
    /// dev hosts is impractical because exec'ing `/sbin/init` would replace
    /// the test runner.
    pub fn uki_boot_init_op(state: Arc<Mutex<Self>>) -> OpSpec {
        OpSpec::new(constants::OP_UKI_INIT, move || {
            let mut s = state.lock().unwrap();
            uki_boot_init(&mut s).map_err(|e| {
                error!(error = %e, "uki_boot_init failed");
                Box::<dyn std::error::Error + Send + Sync>::from(e.to_string())
            })
        })
    }

    /// `UKIMountESPPartition` — locate the ESP via PARTTYPE GUID, bind-mount at `/efi`.
    ///
    /// Ports `pkg/state/steps_uki.go::UKIMountESPPartition`. Runs `lsblk -J
    /// -o NAME,PARTTYPE`, walks the children looking for the well-known ESP
    /// PARTTYPE GUID `c12a7328-f81f-11d2-ba4b-00a0c93ec93b`, and mounts the
    /// first match at [`constants::EFI_DIR`]. Best-effort: failures are
    /// logged but not propagated.
    pub fn uki_mount_esp_partition_op(state: Arc<Mutex<Self>>) -> OpSpec {
        OpSpec::new("mount-esp", move || {
            let mut s = state.lock().unwrap();
            uki_mount_esp_partition(&mut s).map_err(|e| {
                error!(error = %e, "uki_mount_esp_partition failed");
                Box::<dyn std::error::Error + Send + Sync>::from(e.to_string())
            })
        })
    }

    /// `ExtractCerts` — pull PK / KEK / DB X.509 certs out of EFI variables and
    /// write them as PEM into [`constants::VERITY_CERT_DIR`].
    ///
    /// Ports `pkg/state/steps_uki.go::ExtractCerts`. Used by the sysextension
    /// verifier to validate signed extensions.
    ///
    /// TODO(rust-port): wire up an EFI variable parser (the Go side uses
    /// `go-uefi` + `kairos-sdk/signatures`). The `efivar` system helper or
    /// direct parsing of `/sys/firmware/efi/efivars/{PK,KEK,db}-*` is the
    /// likely path. Exercise on a real Kairos UKI image with Secure Boot
    /// enrolled — unit-testing on dev hosts is impractical.
    pub fn extract_certs_op(state: Arc<Mutex<Self>>) -> OpSpec {
        OpSpec::new(constants::OP_UKI_EXTRACT_CERTS, move || {
            let mut s = state.lock().unwrap();
            extract_certs(&mut s).map_err(|e| {
                error!(error = %e, "extract_certs failed");
                Box::<dyn std::error::Error + Send + Sync>::from(e.to_string())
            })
        })
    }

    /// `MigrateSysExt` — 3.3.x → 3.4.x sysextension layout migration.
    ///
    /// Ports `pkg/state/steps_uki.go::MigrateSysExt`. In 3.3.x extensions
    /// lived under `/efi/EFI/kairos/{active,passive}.efi.extra.d/`; in 3.4.x
    /// they moved to `/var/lib/kairos/extensions/` with enabled-for-boot-state
    /// symlinks under `/var/lib/kairos/extensions/{active,passive}/`. We
    /// remount the EFI partition RW (the [`scopeguard::defer!`] ensures it
    /// goes back to RO no matter how this function exits), copy each old
    /// extension into the new location, create the symlink, and delete the
    /// old file.
    pub fn migrate_sysext_op(state: Arc<Mutex<Self>>) -> OpSpec {
        OpSpec::new(constants::OP_UKI_TRANSITION_SYSEXT, move || {
            let mut s = state.lock().unwrap();
            migrate_sysext(&mut s).map_err(|e| {
                error!(error = %e, "migrate_sysext failed");
                Box::<dyn std::error::Error + Send + Sync>::from(e.to_string())
            })
        })
    }
}

// ---------------------------------------------------------------------------
// Helpers — one per DAG step. All take `&mut State` so they're easy to test
// once the surrounding infrastructure (kcrypt SDK, TPM/EFI-variable readers)
// lands. `EfiBootFromInstall` is wired via `crate::boot_mode`.
// ---------------------------------------------------------------------------

/// Implementation of [`State::uki_unlock_op`]. See its docs.
fn uki_unlock(_s: &mut State) -> Result<()> {
    // Go (steps_uki.go:519): if !state.EfiBootFromInstall(...) { return nil }
    // — skip kcrypt unlock when booting from removable media.
    if !crate::boot_mode::efi_boot_from_install() {
        debug!("not booting from installed system, skipping kcrypt unlock");
        return Ok(());
    }

    // PATH was set explicitly by the Go code via os.Setenv — we pass it
    // through `run_with_env` instead so we don't leak the env mutation to
    // sibling DAG steps.
    let env = [(constants::PATH, constants::PATH_APPEND)];
    info!("uki_unlock: shelling out to `kcrypt unlock-all`");
    match exec::run_with_env("kcrypt", &["unlock-all"], &env) {
        Ok(r) => {
            debug!(stdout = %r.stdout, stderr = %r.stderr, "kcrypt unlock-all done");
            Ok(())
        }
        Err(e) => {
            // Go: RebootOrWait("Unlocking partitions failed", err); return err
            // We surface the error to the DAG and let the executor decide.
            warn!(error = %e, "kcrypt unlock-all failed");
            Err(e)
        }
    }
}

/// Implementation of [`State::uki_mount_livecd_op`]. See its docs.
fn uki_mount_livecd(s: &mut State) -> Result<()> {
    // Go (steps_uki.go:544): if state.EfiBootFromInstall(...) { return nil }
    // — INVERTED gate: skip livecd mount when we are NOT on removable media
    // (i.e. when booting from a real install). Mirrors the Go logic exactly.
    if crate::boot_mode::efi_boot_from_install() {
        debug!("booting from installed system, skipping livecd mount");
        return Ok(());
    }

    let livecd_mp = s.path(constants::UKI_LIVECD_MOUNT_POINT);
    let iso_base = s.path(constants::UKI_ISO_BASE_TREE);

    std::fs::create_dir_all(&livecd_mp).map_err(|e| {
        warn!(path = %livecd_mp.display(), error = %e, "create livecd mountpoint");
        Error::io_at(livecd_mp.clone(), e)
    })?;
    if let Err(e) = std::fs::create_dir_all(&iso_base) {
        // Go original returns nil (not the error) when this mkdir fails — so
        // do we, to keep behaviour parity.
        warn!(path = %iso_base.display(), error = %e, "create iso base tree dir");
        return Ok(());
    }

    // Try the labelled path 5 times with linear back-off — udev may not
    // have created the symlink yet.
    let mut cdrom: Option<&str> = None;
    for i in 0..5u64 {
        if std::path::Path::new(constants::UKI_LIVECD_PATH).exists() {
            cdrom = Some(constants::UKI_LIVECD_PATH);
            break;
        }
        debug!(path = constants::UKI_LIVECD_PATH, "no media with label found");
        // Mirror Go: ls -ltra /dev/disk/by-label for debug
        if let Ok(r) = exec::run("ls", &["-ltra", "/dev/disk/by-label/"]) {
            debug!(out = %r.stdout, "contents of /dev/disk/by-label/");
        }
        thread::sleep(Duration::from_secs(i));
    }

    // Fallback: the raw /dev/sr0 (no retry — it appears synchronously
    // with the kernel module).
    if cdrom.is_none() {
        if std::path::Path::new(constants::UKI_DEFAULT_CDROM).exists() {
            cdrom = Some(constants::UKI_DEFAULT_CDROM);
        } else {
            debug!(path = constants::UKI_DEFAULT_CDROM, "no media found");
        }
    }

    let Some(cdrom) = cdrom else {
        debug!("no livecd/install media found");
        return Ok(());
    };

    // Mount the ISO read-only.
    info!(what = cdrom, where_ = %livecd_mp.display(), fstype = constants::UKI_DEFAULT_CDROM_FS_TYPE, "mounting livecd");
    mount::<str, std::path::Path, str, str>(
        Some(cdrom),
        livecd_mp.as_path(),
        Some(constants::UKI_DEFAULT_CDROM_FS_TYPE),
        MsFlags::MS_RDONLY,
        None,
    )
    .map_err(|e| {
        error!(what = cdrom, error = %e, "mounting livecd");
        Error::from(e)
    })?;
    debug!(what = cdrom, "mounted livecd");

    // Now loop-mount the nested efiboot.img. losetup requires the `loop`
    // kernel module to be present — UKI's generic-driver insmod list covers
    // that earlier in the DAG.
    let efi_img = livecd_mp.join(constants::UKI_ISO_BOOT_IMAGE);
    let efi_img_s = efi_img
        .to_str()
        .ok_or_else(|| Error::other(format!("non-utf8 efiboot.img path: {efi_img:?}")))?;
    let losetup = exec::run("losetup", &["--show", "-f", efi_img_s]).map_err(|e| {
        error!(path = efi_img_s, error = %e, "losetup");
        e
    })?;
    let loop_dev = losetup.stdout.trim().to_string();
    if loop_dev.is_empty() {
        let msg = format!("losetup returned empty loop device for {efi_img_s}");
        error!("{}", msg);
        return Err(Error::other(msg));
    }

    info!(what = %loop_dev, where_ = %iso_base.display(), fstype = constants::UKI_DEFAULT_EFIIMG_FS_TYPE, "mounting efiboot.img");
    mount::<str, std::path::Path, str, str>(
        Some(loop_dev.as_str()),
        iso_base.as_path(),
        Some(constants::UKI_DEFAULT_EFIIMG_FS_TYPE),
        MsFlags::MS_RDONLY,
        None,
    )
    .map_err(|e| {
        error!(what = %loop_dev, where_ = %iso_base.display(), error = %e, "mounting efiboot.img");
        Error::from(e)
    })?;

    Ok(())
}

/// Implementation of [`State::uki_boot_init_op`]. See its docs.
///
/// On the happy path this does not return — `execv("/sbin/init", ...)`
/// replaces the current process image.
fn uki_boot_init(s: &mut State) -> Result<()> {
    // Step 1: extend PCR with the "leave-initrd" extension. The Go side
    // uses go-tpm; we speak the raw TPM2 protocol via
    // `crate::utils::tpm::pcr_extend_sha256` (talks to /dev/tpmrm0 with
    // /dev/tpm0 fallback). Log-and-continue on failure: a missing TPM must
    // not abort the boot, matching the Go behaviour where `UKIExtendPCR`
    // errors are logged and swallowed.
    let ext = "leave-initrd";
    if let Err(e) = crate::utils::tpm::pcr_extend_sha256(constants::DEFAULT_PCR, ext.as_bytes()) {
        error!(ext = ext, error = %e, "extend-pcr (continuing)");
    }

    // Step 2: remount the rootfs read-only. Go calls
    // syscall.Mount("", s.path(s.Rootdir), "", MS_REMOUNT|MS_RDONLY, "ro").
    let rootdir = s.path(s.rootdir.clone());
    debug!(what = %rootdir.display(), "remounting / read-only");
    if let Err(e) = mount::<str, std::path::Path, str, str>(
        None,
        rootdir.as_path(),
        None,
        MsFlags::MS_REMOUNT | MsFlags::MS_RDONLY,
        Some("ro"),
    ) {
        error!(where_ = %rootdir.display(), error = %e, "remount RO");
        // Go: DropToEmergencyShell — we surface the error.
        return Err(Error::from(e));
    }

    // Step 3: exec /sbin/init. Falls back to /bin/init like the Go code.
    info!("uki_boot_init: exec /sbin/init");
    let path_init = std::ffi::CString::new("/sbin/init")
        .map_err(|e| Error::other(format!("CString /sbin/init: {e}")))?;
    let argv0 = path_init.clone();
    // execv: on success does not return; on failure returns errno.
    match nix::unistd::execv(&path_init, &[&argv0]) {
        Ok(_) => unreachable!("execv returned Ok"),
        Err(e) => {
            warn!(error = %e, "exec /sbin/init failed, trying /bin/init");
            let path_init_bin = std::ffi::CString::new("/bin/init")
                .map_err(|e| Error::other(format!("CString /bin/init: {e}")))?;
            let argv0_bin = path_init_bin.clone();
            match nix::unistd::execv(&path_init_bin, &[&argv0_bin]) {
                Ok(_) => unreachable!("execv returned Ok"),
                Err(e2) => {
                    error!(error = %e2, "exec /bin/init failed");
                    // Go drops to emergency shell. We surface the error so the
                    // DAG executor sees the failure.
                    Err(Error::from(e2))
                }
            }
        }
    }
}

/// Implementation of [`State::uki_mount_esp_partition_op`]. See its docs.
fn uki_mount_esp_partition(s: &mut State) -> Result<()> {
    // Go (steps_uki.go:667): if !state.EfiBootFromInstall(...) { return nil }
    // — skip ESP mount when booting from removable media.
    if !crate::boot_mode::efi_boot_from_install() {
        debug!("not booting from installed system, skipping ESP mount");
        return Ok(());
    }

    let lsblk = match exec::run("lsblk", &["-J", "-o", "NAME,PARTTYPE"]) {
        Ok(r) => r,
        Err(e) => {
            // Go logs and returns nil. We do the same.
            warn!(error = %e, "lsblk for ESP");
            return Ok(());
        }
    };
    debug!(out = %lsblk.stdout, "lsblk for ESP");

    let v: serde_json::Value = match serde_json::from_str(&lsblk.stdout) {
        Ok(v) => v,
        Err(e) => {
            warn!(error = %e, "parse lsblk JSON");
            return Ok(());
        }
    };

    const ESP_PARTTYPE: &str = "c12a7328-f81f-11d2-ba4b-00a0c93ec93b";
    let target = s.path(constants::EFI_DIR);

    let Some(devs) = v.get("blockdevices").and_then(|x| x.as_array()) else {
        return Ok(());
    };
    for bd in devs {
        let Some(children) = bd.get("children").and_then(|x| x.as_array()) else {
            continue;
        };
        for cd in children {
            let parttype = cd
                .get("parttype")
                .and_then(|x| x.as_str())
                .unwrap_or("")
                .trim()
                .to_ascii_lowercase();
            if parttype != ESP_PARTTYPE {
                continue;
            }
            let Some(name) = cd.get("name").and_then(|x| x.as_str()) else {
                continue;
            };
            let device = PathBuf::from("/dev").join(name);

            // Skip if already mounted (Go also does !IsMounted check).
            let mounted = crate::op::mount::is_mounted(target.as_path()).unwrap_or(false);
            if mounted {
                debug!(target = %target.display(), "ESP already mounted, skipping");
                return Ok(());
            }

            // Build a mount op and run with fstab capture (5s timeout — same
            // as Go).
            let mut op = crate::op::mount::MountOperation::new(
                device.to_string_lossy().to_string(),
                target.clone(),
                "vfat",
            );
            op = op.with_flags(MsFlags::MS_RDONLY).with_data("ro");
            match op.run_with_fstab(s.uki, Duration::from_secs(5)) {
                Ok(fstab_entry) => {
                    s.fstabs.push(fstab_entry);
                    return Ok(());
                }
                Err(e) => {
                    warn!(device = %device.display(), error = %e, "mount ESP");
                    return Err(e);
                }
            }
        }
    }

    debug!("no ESP partition found via PARTTYPE");
    Ok(())
}

/// Implementation of [`State::extract_certs_op`]. See its docs.
///
/// Parses `/sys/firmware/efi/efivars/{PK,KEK,db}-*`, pulls every X.509 DER
/// blob out, PEM-encodes it, and writes one file per cert under
/// `s.path(constants::VERITY_CERT_DIR)` as `PK<i>.crt` / `KEK<i>.crt` /
/// `DB<i>.crt`. The Go original lives in `pkg/state/steps_uki.go::ExtractCerts`.
///
/// Note the asymmetric naming: the EFI variable is lowercase `db` but the
/// filename uses uppercase `DB` to match the Go code byte-for-byte (the
/// sysextension verifier expects exactly those filenames).
///
/// Missing efivars (we are not booted under UEFI, or Secure Boot is not
/// enrolled) are tolerated: `get_all_full_certs` returns an empty `AllCerts`
/// and we simply write no files. Real errors (malformed envelope, write
/// failure) propagate.
fn extract_certs(s: &mut State) -> Result<()> {
    let target = s.path(constants::VERITY_CERT_DIR);
    if let Err(e) = std::fs::create_dir_all(&target) {
        return Err(Error::io_at(target.clone(), e));
    }

    let certs = match get_all_full_certs(&EfiVarPaths::new()) {
        Ok(c) => c,
        Err(e) => {
            // On non-UEFI dev hosts the whole code path is moot — log and
            // bail out without taking down the DAG. Matches the spirit of
            // the Go original on hosts where the efivar files simply don't
            // exist (go-uefi maps ENOENT -> empty database).
            warn!(error = %e, "extract_certs: failed to read EFI variables; skipping");
            return Ok(());
        }
    };

    debug!(
        pk = certs.pk.len(),
        kek = certs.kek.len(),
        db = certs.db.len(),
        target = %target.display(),
        "extract_certs: writing PEM certs"
    );

    write_cert_group(&target, "PK", &certs.pk)?;
    write_cert_group(&target, "KEK", &certs.kek)?;
    write_cert_group(&target, "DB", &certs.db)?;

    Ok(())
}

/// PEM-encode each DER blob in `ders` and write it under `dir` as
/// `<prefix><i>.crt` (zero-indexed). Matches Go's
/// `os.WriteFile(..., 0644)` — `std::fs::write` defaults to mode 0666 which,
/// after the standard umask 0022, lands at 0644.
fn write_cert_group(dir: &std::path::Path, prefix: &str, ders: &[Vec<u8>]) -> Result<()> {
    for (i, der) in ders.iter().enumerate() {
        let pem = pem_encode_certificate(der);
        let path = dir.join(format!("{prefix}{i}.crt"));
        std::fs::write(&path, pem.as_bytes()).map_err(|e| Error::io_at(path, e))?;
    }
    Ok(())
}

/// Implementation of [`State::migrate_sysext_op`]. See its docs.
fn migrate_sysext(s: &mut State) -> Result<()> {
    // Go (steps_uki.go:778): if !state.EfiBootFromInstall(...) { return nil }
    // — skip the 3.3.x → 3.4.x sysext migration when booting from removable
    // media (nothing to migrate from on a livecd).
    if !crate::boot_mode::efi_boot_from_install() {
        debug!("not booting from installed system, skipping sysext migration");
        return Ok(());
    }

    let extensions_root = s.path("/var/lib/kairos/extensions");
    if !extensions_root.exists() {
        std::fs::create_dir_all(&extensions_root)
            .map_err(|e| Error::io_at(extensions_root.clone(), e))?;
    }

    // Remount EFI partition RW so we can move files out of it.
    let efi_dir = std::path::Path::new(constants::EFI_DIR);
    debug!(path = %efi_dir.display(), "remounting EFI partition RW");
    if let Err(e) = mount::<str, std::path::Path, str, str>(
        Some(constants::EFI_DIR),
        efi_dir,
        Some(constants::UKI_DEFAULT_EFIIMG_FS_TYPE),
        MsFlags::MS_REMOUNT,
        Some("rw"),
    ) {
        error!(error = %e, "remount EFI RW");
        return Err(Error::from(e));
    }

    // Ensure we go back to RO no matter how we leave this function (early
    // return, error, panic). scopeguard::defer! gives us the Go-style
    // `defer func() { ... }()` semantics.
    defer! {
        if let Err(e) = mount::<str, std::path::Path, str, str>(
            Some(constants::EFI_DIR),
            std::path::Path::new(constants::EFI_DIR),
            Some(constants::UKI_DEFAULT_EFIIMG_FS_TYPE),
            MsFlags::MS_REMOUNT | MsFlags::MS_RDONLY,
            None,
        ) {
            error!(error = %e, "remount EFI partition RO (deferred)");
        } else {
            debug!("remounted EFI partition RO");
        }
    }

    for boot_state in ["active", "passive"] {
        let source_dir =
            s.path(format!("/efi/EFI/kairos/{}.efi.extra.d/", boot_state));
        debug!(dir = %source_dir.display(), "checking for sysextensions");
        let target_dir = s.path(format!("/var/lib/kairos/extensions/{}", boot_state));

        if !source_dir.exists() {
            debug!(dir = %source_dir.display(), "no sysextensions found");
            continue;
        }
        if !target_dir.exists() {
            std::fs::create_dir_all(&target_dir)
                .map_err(|e| Error::io_at(target_dir.clone(), e))?;
        }

        let entries = match std::fs::read_dir(&source_dir) {
            Ok(it) => it,
            Err(e) => {
                warn!(dir = %source_dir.display(), error = %e, "reading dir");
                continue;
            }
        };

        for entry in entries.flatten() {
            // Skip subdirectories — Go does the same.
            let ft = match entry.file_type() {
                Ok(f) => f,
                Err(e) => {
                    warn!(error = %e, "file_type");
                    continue;
                }
            };
            if ft.is_dir() {
                continue;
            }

            let fname = entry.file_name();
            let source = source_dir.join(&fname);
            let target = s.path("/var/lib/kairos/extensions").join(&fname);

            debug!(source = %source.display(), target = %target.display(), "moving sysextension");
            if let Err(e) = std::fs::copy(&source, &target) {
                warn!(source = %source.display(), target = %target.display(), error = %e, "copying sysextension");
                continue;
            }
            debug!(source = %source.display(), target = %target.display(), "moved sysextension");

            // Symlink into the enabled-for-this-boot-state dir.
            let link =
                s.path(format!("/var/lib/kairos/extensions/{}", boot_state)).join(&fname);
            debug!(target = %target.display(), to = %link.display(), "creating symlink");
            if let Err(e) = std::os::unix::fs::symlink(&target, &link) {
                warn!(target = %target.display(), to = %link.display(), error = %e, "creating symlink");
                continue;
            }

            // Remove the original sysext from the EFI partition.
            if let Err(e) = std::fs::remove_file(&source) {
                warn!(source = %source.display(), error = %e, "removing old sysext");
                continue;
            }
            debug!(source = %source.display(), "done sysext");
        }
    }

    Ok(())
}

// ---------------------------------------------------------------------------
// Tests — OpSpec name parity only (full behavioural tests need a Kairos image).
// ---------------------------------------------------------------------------

#[cfg(test)]
mod tests {
    use super::*;
    use crate::state::MountMode;

    fn fresh_state() -> Arc<Mutex<State>> {
        Arc::new(Mutex::new(State::new(true, MountMode::Uki)))
    }

    #[test]
    fn uki_unlock_op_name_matches_constant() {
        let s = fresh_state();
        let op = State::uki_unlock_op(s);
        assert_eq!(op.name, constants::OP_UKI_KCRYPT);
    }

    #[test]
    fn uki_mount_livecd_op_name_matches_constant() {
        let s = fresh_state();
        let op = State::uki_mount_livecd_op(s);
        assert_eq!(op.name, constants::OP_UKI_MOUNT_LIVECD);
    }

    #[test]
    fn uki_boot_init_op_name_matches_constant() {
        let s = fresh_state();
        let op = State::uki_boot_init_op(s);
        assert_eq!(op.name, constants::OP_UKI_INIT);
    }

    #[test]
    fn uki_mount_esp_partition_op_name_matches_go_string() {
        // Go uses the bare string "mount-esp" (no constant). Mirror that.
        let s = fresh_state();
        let op = State::uki_mount_esp_partition_op(s);
        assert_eq!(op.name, "mount-esp");
    }

    #[test]
    fn extract_certs_op_name_matches_constant() {
        let s = fresh_state();
        let op = State::extract_certs_op(s);
        assert_eq!(op.name, constants::OP_UKI_EXTRACT_CERTS);
    }

    #[test]
    fn migrate_sysext_op_name_matches_constant() {
        let s = fresh_state();
        let op = State::migrate_sysext_op(s);
        assert_eq!(op.name, constants::OP_UKI_TRANSITION_SYSEXT);
    }
}
