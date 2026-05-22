//! Utility helpers ported from the Go `internal/utils` package.
//!
//! Sub-modules:
//! - [`exec`]: thin wrapper around `std::process::Command` (debug tracing,
//!   structured error type, chroot/env variants).
//! - [`efi`]: parser for `/sys/firmware/efi/efivars/*` Secure Boot variables;
//!   `extract-certs` reads PK / KEK / db through this.
//! - [`fstab`]: rendering and writing fstab(5) entries; the DAG `write-fstab`
//!   step calls into this after every mount step accumulates its entry.
//! - [`ghw`]: sysfs/block-device walker (filled in by another agent).
//! - [`kernel_modules`]: `modprobe` / `insmod` wrappers; the UKI path
//!   bulk-loads the generic driver list from `constants` before udev exists.
//! - [`sysroot`]: tiny boot-mode helpers (`/` in UKI, `/sysroot` otherwise)
//!   and sentinel-path computation.
//! - [`tpm`]: minimal TPM2 client speaking the raw protocol on `/dev/tpmrm0`
//!   for the one command we need (`TPM2_PCR_Extend`).

pub mod efi;
pub mod exec;
pub mod fstab;
pub mod ghw;
pub mod kernel_modules;
pub mod sysroot;
pub mod tpm;
