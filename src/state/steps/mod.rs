//! DAG step methods implemented on `&mut State`.
//!
//! Each submodule provides one or more `*_dag_step` methods via
//! `impl State { ... }`. The DAG registrar in
//! [`crate::dag::registrar`] wires them up with names from
//! [`crate::constants`] and the appropriate dep edges.
//!
//! Layout:
//! - `mount`      — mount tmpfs, mount root, mount oem
//! - `overlay`    — mount base overlay, mount custom overlay
//! - `bind`       — mount custom mounts, mount custom binds
//! - `io`         — write sentinel, load env layout, write fstab
//! - `lifecycle`  — rootfs stage, initramfs stage, run kcrypt,
//!                  run kcrypt upgrade, LVM activation,
//!                  enable sys/conf extensions
//! - `uki_base`   — UKI base mounts, pivot, kernel/TPM modules, udev,
//!                  network setup
//! - `uki_storage`— UKI unlock, livecd mount, ESP mount, certs extract,
//!                  sysext migrate, boot init

pub mod bind;
pub mod io;
pub mod lifecycle;
pub mod mount;
pub mod overlay;
pub mod uki_base;
pub mod uki_storage;
