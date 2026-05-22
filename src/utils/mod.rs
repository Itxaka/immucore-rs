//! Utility helpers ported from the Go `internal/utils` package.
//!
//! Sub-modules:
//! - [`exec`]: thin wrapper around `std::process::Command` (debug tracing,
//!   structured error type, chroot/env variants).
//! - [`fstab`]: rendering and writing fstab(5) entries; the DAG `write-fstab`
//!   step calls into this after every mount step accumulates its entry.
//! - [`ghw`]: sysfs/block-device walker (filled in by another agent).
//! - [`kernel_modules`]: `modprobe` / `insmod` wrappers; the UKI path
//!   bulk-loads the generic driver list from `constants` before udev exists.
//! - [`sysroot`]: tiny boot-mode helpers (`/` in UKI, `/sysroot` otherwise)
//!   and sentinel-path computation.

pub mod exec;
pub mod fstab;
pub mod ghw;
pub mod kernel_modules;
pub mod sysroot;
