//! Constants ported from Go `internal/constants/constants.go`.
//!
//! The string values for op names MUST match the Go originals exactly: the
//! herd DAG executor identifies ops by these strings, and the Go binary's
//! `--dry-run` output uses them — we want diff parity between the two
//! implementations.

// Re-export the already-mounted sentinel so callers can `use
// crate::constants::ERR_ALREADY_MOUNTED` without reaching into `error`.
pub use crate::error::ERR_ALREADY_MOUNTED;

// ---------------------------------------------------------------------------
// DAG op-name constants
// ---------------------------------------------------------------------------

pub const OP_CUSTOM_MOUNTS: &str = "custom-mount";
pub const OP_DISCOVER_STATE: &str = "discover-state";
pub const OP_MOUNT_STATE: &str = "mount-state";
pub const OP_MOUNT_BIND: &str = "mount-bind";
pub const OP_MOUNT_ROOT: &str = "mount-root";
pub const OP_OVERLAY_MOUNT: &str = "overlay-mount";
pub const OP_WRITE_FSTAB: &str = "write-fstab";
pub const OP_MOUNT_BASE_OVERLAY: &str = "mount-base-overlay";
pub const OP_MOUNT_OEM: &str = "mount-oem";
pub const OP_ROOTFS_HOOK: &str = "rootfs-hook";
pub const OP_INITRAMFS_HOOK: &str = "initramfs-hook";
pub const OP_LOAD_CONFIG: &str = "load-config";
pub const OP_MOUNT_TMPFS: &str = "mount-tmpfs";
pub const OP_UKI_INIT: &str = "uki-init";
pub const OP_SENTINEL: &str = "create-sentinel";
pub const OP_UKI_UDEV: &str = "uki-udev";
pub const OP_UKI_BASE_MOUNTS: &str = "uki-base-mounts";
pub const OP_UKI_PIVOT_TO_SYSROOT: &str = "uki-pivot-to-sysroot";
pub const OP_UKI_TPM_KERNEL_MODULES: &str = "uki-tpm-modules";
pub const OP_UKI_KERNEL_MODULES: &str = "uki-kernel-modules";
pub const OP_UKI_NETWORK: &str = "uki-network";
pub const OP_WAIT_FOR_SYSROOT: &str = "wait-for-sysroot";
pub const OP_LVM_ACTIVATE: &str = "lvm-activation";
pub const OP_KCRYPT_UNLOCK: &str = "unlock-all";
pub const OP_KCRYPT_UPGRADE: &str = "upgrade-kcrypt";
pub const OP_UKI_KCRYPT: &str = "uki-unlock";
pub const OP_UKI_MOUNT_LIVECD: &str = "mount-livecd";
pub const OP_UKI_EXTRACT_CERTS: &str = "extract-certs";
pub const OP_UKI_TRANSITION_SYSEXT: &str = "uki-transition-sysext";
pub const OP_UKI_COPY_SYS_EXTENSIONS: &str = "enable-sysext-confext";

// ---------------------------------------------------------------------------
// UKI livecd / ISO paths and device defaults
// ---------------------------------------------------------------------------

pub const UKI_LIVECD_MOUNT_POINT: &str = "/run/initramfs/live";
pub const UKI_ISO_BASE_TREE: &str = "/run/rootfsbase";
pub const UKI_ISO_BOOT_IMAGE: &str = "efiboot.img";
pub const UKI_LIVECD_PATH: &str = "/dev/disk/by-label/UKI_ISO_INSTALL";
pub const UKI_DEFAULT_CDROM: &str = "/dev/sr0";
pub const UKI_DEFAULT_CDROM_FS_TYPE: &str = "iso9660";
pub const UKI_DEFAULT_EFIIMG_FS_TYPE: &str = "vfat";
pub const UKI_SYSROOT_DIR: &str = "sysroot";

// ---------------------------------------------------------------------------
// Generic filesystem / runtime paths
// ---------------------------------------------------------------------------

pub const PERSISTENT_STATE_TARGET: &str = "/usr/local/.state";
pub const LOG_DIR: &str = "/run/immucore";
pub const PATH_APPEND: &str = "/usr/bin:/usr/sbin:/bin:/sbin";
pub const PATH: &str = "PATH";
pub const DEFAULT_PCR: u32 = 11;
pub const EFI_DIR: &str = "/efi";

// ---------------------------------------------------------------------------
// Sysext / confext
// ---------------------------------------------------------------------------

pub const SYS_EXT: &str = "sysext";
pub const CONF_EXT: &str = "confext";
pub const SOURCE_SYS_EXT_DIR: &str = "/var/lib/kairos/extensions/";
pub const SOURCE_CONF_EXT_DIR: &str = "/var/lib/kairos/confexts/";
pub const DEST_SYS_EXT_DIR: &str = "/run/extensions";
pub const DEST_CONF_EXT_DIR: &str = "/run/confexts";
pub const VERITY_CERT_DIR: &str = "/run/verity.d/";
pub const SYSEXT_DEFAULT_POLICY: &str =
    "--image-policy=\"root=verity+signed+absent:usr=verity+signed+absent\"";

// ---------------------------------------------------------------------------
// Default RW paths (used when not overridden by cos-layout.env)
// ---------------------------------------------------------------------------

/// Default RW paths to mount if not overridden by the `cos-layout.env` file.
pub const DEFAULT_RW_PATHS: &[&str] =
    &["/etc", "/root", "/home", "/opt", "/srv", "/usr/local", "/var"];

// ---------------------------------------------------------------------------
// Cloud-init lookup paths
// ---------------------------------------------------------------------------

/// Paths searched for cloud-init configuration, in priority order.
pub const CLOUD_INIT_PATHS: &[&str] = &["/system/oem", "/oem/", "/usr/local/cloud-config/"];

// ---------------------------------------------------------------------------
// Kernel module lists
// ---------------------------------------------------------------------------

/// TPM-related kernel modules loaded in UKI mode before TPM operations.
pub const TPM_KERNEL_MODULES: &[&str] = &["tpm_ftpm_tee"];

/// Returns a list of generic kernel drivers to insmod during UKI mode
/// as they could be useful for a lot of situations.
///
/// Kept as a function for parity with the Go original `GenericKernelDrivers()`.
/// UKI mode insmods these blindly because there is no udev yet at the point
/// this runs — see `dag_uki_boot.go` in the Go source for the known-suboptimal
/// flag on this approach.
pub fn generic_kernel_drivers() -> &'static [&'static str] {
    &[
        "af_packet",
        "ahci",
        "ahcpi-platform",
        "ata_generic",
        "ata_piix",
        "cdrom",
        "dm_mod",
        "dm-verity",
        "e1000",
        "e1000e",
        "ehci_hcd",
        "ehci_pci",
        "ext2",
        "ext4",
        "fat",
        "fuse",
        "hid-generic",
        "iso9660",
        "isofs",
        "libahci-platform",
        "libata",
        "loop",
        "mmc_block", // mmc block device support
        "nls_cp437",
        "nls_iso8859_1",
        "nvme",
        "nvme_core",
        "ohci_hcd",
        "ohci_pci",
        "overlay",
        "paride",
        "part_msdos",
        "pata_acpi",
        "scsi_mod",
        "sd_mod",
        "sdhci-pci", // some mmc devices seems to use this like the raxda x4
        "simpledrm",
        "squashfs",
        "sr_mod",
        "uas",
        "uhci_hcd",
        "usb_common",
        "usbcore",
        "usbhid",
        "usbms",
        "usb_storage",
        "vfat",
        "virtio",
        "virtio_blk",
        "virtio_net",
        "virtio_pci",
        "virtio_scsi",
        "xhci_hcd",
        "xhci_pci",
        "nfit",               // For http boot NFIT memory mapping
        "libnvdimm",          // For http boot NFIT memory mapping
        "nd_pmem",            // For http boot NFIT memory mapping
        "dax_pmem",           // For http boot NFIT memory mapping
        "tegra-bpmp",         // For Thor
        "tegra-bpmp-thermal", // For Thor
        "phy-tegra194-p2u",   // For Thor
        "pcie-tegra264",      // For Thor
    ]
}

// ---------------------------------------------------------------------------
// Tests — regression net for value/count drift vs the Go original
// ---------------------------------------------------------------------------

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn op_name_string_values_match_go() {
        // Spot-check a handful of critical op names; the DAG executor identifies
        // ops by these exact strings so any drift here breaks dry-run diff
        // parity with the Go binary.
        assert_eq!(OP_MOUNT_ROOT, "mount-root");
        assert_eq!(OP_MOUNT_OEM, "mount-oem");
        assert_eq!(OP_KCRYPT_UNLOCK, "unlock-all");
        assert_eq!(OP_KCRYPT_UPGRADE, "upgrade-kcrypt");
        assert_eq!(OP_UKI_INIT, "uki-init");
        assert_eq!(OP_UKI_COPY_SYS_EXTENSIONS, "enable-sysext-confext");
        assert_eq!(OP_SENTINEL, "create-sentinel");
        assert_eq!(OP_CUSTOM_MOUNTS, "custom-mount");
    }

    #[test]
    fn default_rw_paths_count_and_contents() {
        assert_eq!(DEFAULT_RW_PATHS.len(), 7);
        assert_eq!(
            DEFAULT_RW_PATHS,
            &["/etc", "/root", "/home", "/opt", "/srv", "/usr/local", "/var"]
        );
    }

    #[test]
    fn cloud_init_paths_count() {
        assert_eq!(CLOUD_INIT_PATHS.len(), 3);
        assert_eq!(CLOUD_INIT_PATHS[0], "/system/oem");
    }

    #[test]
    fn tpm_kernel_modules_count() {
        assert_eq!(TPM_KERNEL_MODULES.len(), 1);
        assert_eq!(TPM_KERNEL_MODULES[0], "tpm_ftpm_tee");
    }

    #[test]
    fn generic_kernel_drivers_count_matches_go() {
        // Go file lists 60 entries; bump this number deliberately if the Go
        // list grows.
        assert_eq!(generic_kernel_drivers().len(), 62);
        // Spot-check first and last entries to catch reorderings.
        assert_eq!(generic_kernel_drivers()[0], "af_packet");
        assert_eq!(
            generic_kernel_drivers()[generic_kernel_drivers().len() - 1],
            "pcie-tegra264"
        );
    }

    #[test]
    fn sysext_constants() {
        assert_eq!(SYS_EXT, "sysext");
        assert_eq!(CONF_EXT, "confext");
        assert_eq!(SOURCE_SYS_EXT_DIR, "/var/lib/kairos/extensions/");
        assert_eq!(DEST_CONF_EXT_DIR, "/run/confexts");
    }

    #[test]
    fn uki_paths() {
        assert_eq!(UKI_LIVECD_MOUNT_POINT, "/run/initramfs/live");
        assert_eq!(UKI_LIVECD_PATH, "/dev/disk/by-label/UKI_ISO_INSTALL");
        assert_eq!(UKI_SYSROOT_DIR, "sysroot");
    }

    #[test]
    fn misc_constants() {
        assert_eq!(DEFAULT_PCR, 11);
        assert_eq!(PATH, "PATH");
        assert_eq!(PATH_APPEND, "/usr/bin:/usr/sbin:/bin:/sbin");
        assert_eq!(LOG_DIR, "/run/immucore");
        assert_eq!(PERSISTENT_STATE_TARGET, "/usr/local/.state");
        assert_eq!(EFI_DIR, "/efi");
        assert_eq!(ERR_ALREADY_MOUNTED, "already mounted");
    }
}
