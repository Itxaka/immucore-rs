//! Mount / overlay / bind operations. Mirrors Go `pkg/op/`.
//!
//! Submodules:
//! - [`mount`]: [`MountOperation`] core — the actual mount syscall wrapper with
//!   the **UKI carve-out** (re-mount even if already mounted, needed to swap
//!   ephemeral tmpfs for persistent backing on paths like `/home`).
//! - [`overlay`]: builders for base overlay (tmpfs or block-device backed) and
//!   per-path overlay mounts (lowerdir/upperdir/workdir).
//! - [`bind`]: builder for `MS_BIND` mounts (source dir on persistent state
//!   into the rootfs at the same relative path).
//! - [`custom`]: builder for user-specified custom mounts from
//!   `cos-layout.env`'s `CUSTOM_MOUNTS` map.
//!
//! See `pkg/op/{operation.go,mount.go,fs.go}` for the original implementations
//! and `CLAUDE.md` (Mount op section) for the UKI ordering contract.

pub mod bind;
pub mod custom;
pub mod mount;
pub mod overlay;

pub use bind::mount_bind_op;
pub use custom::custom_mount_op;
pub use mount::MountOperation;
pub use overlay::{base_overlay_op, custom_overlay_op, OverlaySpec};
