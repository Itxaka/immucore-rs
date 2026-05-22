//! Runtime state shared across DAG steps.
//!
//! Mirrors Go `pkg/state/state.go`. Every DAG step is (will be) a method on
//! `&mut State`; the struct itself is just plain data — accumulated mount
//! plans, paths to config sources, and the booted mode discriminator.
//!
//! Two related signals coexist intentionally: `MountMode::Uki` *and* the
//! `uki` boolean. The Go code does the same because the mount mode is
//! orthogonal to UKI-ness — a UKI boot can still have an Active/Passive
//! semantic, and code paths that branch on UKI care about the binary boolean
//! rather than matching against the mode enum.

use std::path::{Path, PathBuf};

use tracing::{debug, error};

use crate::env_layout::{CustomMount, EnvLayout, OverlaySpec};
use crate::utils::fstab::FstabEntry;

/// How the root filesystem is being mounted.
///
/// `Uki` is set when the kernel cmdline carries `rd.immucore.uki`; the boot
/// flow then registers the UKI DAG instead of the normal one. `AutoReset`
/// covers the recovery-driven factory reset path. `LiveCD` is the no-op
/// boot mode used when `rd.cos.disable` / `rd.immucore.disable` /
/// netboot / livecd is detected.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum MountMode {
    Active,
    Passive,
    Recovery,
    LiveCD,
    Uki,
    AutoReset,
}

/// Plain data carried across DAG steps.
///
/// Fields:
/// - `rootdir`: where the final rootfs lives during the initramfs run.
///   `"/sysroot"` for a normal boot (we switch_root into it at the end),
///   `"/"` for UKI (the UKI image already holds the rootfs and we chroot
///   into `/sysroot` only at the very end).
/// - `target_image` / `target_device`: the active/passive/recovery loop
///   image and the underlying block device (usually `/dev/disk/by-label/COS_STATE`).
///   Both `None` for live-media and UKI flows where no loop image is mounted.
/// - `mount_mode`: see [`MountMode`].
/// - `uki`: see module docs — intentionally separate from `mount_mode`.
/// - `overlay_dirs` / `bind_mounts` / `custom_mounts` / `overlay`: populated
///   by `LoadEnvLayoutDagStep` from `/run/cos/cos-layout.env` and then
///   consumed by the various mount steps.
/// - `fstabs`: accumulated by mount steps; flushed to `/etc/fstab` inside the
///   final rootfs by `WriteFstabDagStep`.
/// - `cmdline_path` / `env_layout_path`: overridable so tests can point at
///   fixture files instead of `/proc/cmdline` and `/run/cos/cos-layout.env`.
pub struct State {
    /// `"/sysroot"` for normal boots, `"/"` for UKI.
    pub rootdir: PathBuf,
    /// Path to the active/passive/recovery loop image, when applicable.
    pub target_image: Option<PathBuf>,
    /// Path to the backing block device, when applicable.
    pub target_device: Option<PathBuf>,
    /// How the root partition is being mounted.
    pub mount_mode: MountMode,
    /// Set when booting from a UKI image. See module docs.
    pub uki: bool,

    /// Overlay directories to layer on top of the rootfs (e.g. `/var`).
    pub overlay_dirs: Vec<String>,
    /// Bind mounts as `(source, target)`.
    pub bind_mounts: Vec<(PathBuf, PathBuf)>,
    /// Custom mounts pulled verbatim from `cos-layout.env`.
    pub custom_mounts: Vec<CustomMount>,
    /// Backing storage for the rw overlay (tmpfs or block).
    pub overlay: Option<OverlaySpec>,
    /// Accumulated fstab entries; written by the final DAG step.
    pub fstabs: Vec<FstabEntry>,

    /// Cmdline source path. `/proc/cmdline` in production; fixtures in tests.
    pub cmdline_path: PathBuf,
    /// cos-layout.env source path. `/run/cos/cos-layout.env` in production.
    pub env_layout_path: PathBuf,
}

impl State {
    /// Construct a fresh `State` with sensible defaults.
    ///
    /// `rootdir` is derived from `uki`: `/` for UKI (the UKI binary already
    /// holds the rootfs), `/sysroot` otherwise. All accumulators start empty.
    pub fn new(uki: bool, mount_mode: MountMode) -> Self {
        let rootdir = if uki {
            PathBuf::from("/")
        } else {
            PathBuf::from("/sysroot")
        };
        Self {
            rootdir,
            target_image: None,
            target_device: None,
            mount_mode,
            uki,
            overlay_dirs: Vec::new(),
            bind_mounts: Vec::new(),
            custom_mounts: Vec::new(),
            overlay: None,
            fstabs: Vec::new(),
            cmdline_path: PathBuf::from("/proc/cmdline"),
            env_layout_path: PathBuf::from("/run/cos/cos-layout.env"),
        }
    }

    /// Join a path relative to `rootdir`.
    ///
    /// Mirrors Go `s.path(...)`: an absolute input is rebased under
    /// `rootdir` (the Go version uses `filepath.Join` which collapses the
    /// leading slash — we replicate that by stripping a leading `/` so that
    /// `path("/etc/fstab")` yields `<rootdir>/etc/fstab` rather than
    /// `/etc/fstab` (which is what `PathBuf::join` would otherwise produce
    /// because Rust treats `/etc/...` as absolute).
    pub fn path(&self, p: impl AsRef<Path>) -> PathBuf {
        let p = p.as_ref();
        let stripped = p.strip_prefix("/").unwrap_or(p);
        self.rootdir.join(stripped)
    }

    /// Append an overlay directory (e.g. `/var`).
    pub fn add_overlay_dir(&mut self, dir: impl Into<String>) {
        self.overlay_dirs.push(dir.into());
    }

    /// Append a bind mount `(source, target)`.
    pub fn add_bind_mount(&mut self, source: impl Into<PathBuf>, target: impl Into<PathBuf>) {
        self.bind_mounts.push((source.into(), target.into()));
    }

    /// Append a custom mount.
    pub fn add_custom_mount(&mut self, m: CustomMount) {
        self.custom_mounts.push(m);
    }

    /// Append an fstab entry. Unlike Go's `AddToFstab`, we do not de-dupe
    /// here — callers are expected to call this exactly once per mount step.
    /// If a future need for dedup arises it should mirror Go's
    /// `s.fstabs[i].Spec == new.Spec` check.
    pub fn add_fstab(&mut self, entry: FstabEntry) {
        self.fstabs.push(entry);
    }

    /// Merge a parsed env layout into the running state.
    ///
    /// Mirrors the field-mapping work `LoadEnvLayoutDagStep` does in Go after
    /// parsing `/run/cos/cos-layout.env`:
    ///
    /// - `RW_PATHS` → `overlay_dirs`
    /// - `PERSISTENT_STATE_PATHS` + `CUSTOM_BIND_PATHS`/`CUSTOM_BIND_MOUNTS`
    ///   → `bind_mounts` (source defaults to the same path under
    ///   `PERSISTENT_STATE_TARGET` — actual source resolution happens at mount
    ///   time, so we just record the target path on both sides of the tuple
    ///   for now; the mount step picks the real source).
    /// - `VOLUMES`/`CUSTOM_MOUNTS` → `custom_mounts`
    /// - `OVERLAY` → `overlay`
    pub fn apply_env_layout(&mut self, layout: &EnvLayout) {
        self.overlay_dirs.extend(layout.rw_paths.iter().cloned());

        for p in layout
            .persistent_state_paths
            .iter()
            .chain(layout.custom_bind_paths.iter())
        {
            let pb = PathBuf::from(p);
            self.bind_mounts.push((pb.clone(), pb));
        }

        self.custom_mounts
            .extend(layout.custom_mounts.iter().cloned());

        if let Some(o) = layout.overlay.as_ref() {
            self.overlay = Some(o.clone());
        }
    }

    /// Log an error but do not propagate. Mirrors Go `LogIfError`.
    ///
    /// `Ok(())` is logged at debug level for trace continuity; an `Err` is
    /// logged at error level. The DAG decides via weak/strong deps whether
    /// downstream steps still run, so a logged-and-swallowed error is the
    /// common case rather than the exception.
    pub fn log_if_error<E: std::fmt::Display>(&self, step: &str, res: std::result::Result<(), E>) {
        match res {
            Ok(()) => debug!(step = step, "step ok"),
            Err(e) => error!(step = step, error = %e, "step failed"),
        }
    }

    /// Log an error and convert it to `()` so the caller can use `?`.
    /// Mirrors Go `LogIfErrorAndReturn`.
    pub fn log_if_error_and_return<T, E: std::fmt::Display>(
        &self,
        step: &str,
        res: std::result::Result<T, E>,
    ) -> std::result::Result<T, ()> {
        match res {
            Ok(v) => Ok(v),
            Err(e) => {
                error!(step = step, error = %e, "step failed");
                Err(())
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::env_layout::{CustomMount, EnvLayout, OverlaySpec};
    use std::path::PathBuf;

    #[test]
    fn new_uki_rootdir_is_root() {
        let s = State::new(true, MountMode::Uki);
        assert_eq!(s.rootdir, PathBuf::from("/"));
        assert!(s.uki);
        assert_eq!(s.mount_mode, MountMode::Uki);
    }

    #[test]
    fn new_normal_rootdir_is_sysroot() {
        let s = State::new(false, MountMode::Active);
        assert_eq!(s.rootdir, PathBuf::from("/sysroot"));
        assert!(!s.uki);
        assert_eq!(s.mount_mode, MountMode::Active);
    }

    #[test]
    fn path_joins_under_sysroot_for_normal_boot() {
        let s = State::new(false, MountMode::Active);
        assert_eq!(s.path("/etc/fstab"), PathBuf::from("/sysroot/etc/fstab"));
        // Relative paths join too.
        assert_eq!(s.path("etc/fstab"), PathBuf::from("/sysroot/etc/fstab"));
    }

    #[test]
    fn path_joins_under_root_for_uki() {
        let s = State::new(true, MountMode::Uki);
        assert_eq!(s.path("/etc/fstab"), PathBuf::from("/etc/fstab"));
        assert_eq!(s.path("etc/fstab"), PathBuf::from("/etc/fstab"));
    }

    #[test]
    fn add_overlay_dir_appends() {
        let mut s = State::new(false, MountMode::Active);
        s.add_overlay_dir("/var");
        s.add_overlay_dir(String::from("/opt"));
        assert_eq!(s.overlay_dirs, vec!["/var".to_string(), "/opt".to_string()]);
    }

    #[test]
    fn add_bind_mount_appends() {
        let mut s = State::new(false, MountMode::Active);
        s.add_bind_mount("/usr/local/.state/etc-kubernetes.bind", "/etc/kubernetes");
        assert_eq!(s.bind_mounts.len(), 1);
        assert_eq!(
            s.bind_mounts[0],
            (
                PathBuf::from("/usr/local/.state/etc-kubernetes.bind"),
                PathBuf::from("/etc/kubernetes"),
            )
        );
    }

    #[test]
    fn add_custom_mount_appends() {
        let mut s = State::new(false, MountMode::Active);
        s.add_custom_mount(CustomMount {
            source: "LABEL=DATA".to_string(),
            target: "/data".to_string(),
            fstype: Some("ext4".to_string()),
            options: vec!["defaults".to_string()],
        });
        assert_eq!(s.custom_mounts.len(), 1);
        assert_eq!(s.custom_mounts[0].target, "/data");
    }

    #[test]
    fn add_fstab_appends() {
        let mut s = State::new(false, MountMode::Active);
        s.add_fstab(FstabEntry {
            source: "LABEL=COS_STATE".to_string(),
            target: "/run/initramfs/cos-state".to_string(),
            fstype: "ext4".to_string(),
            options: vec!["ro".to_string()],
            dump: 0,
            fsck: 0,
        });
        assert_eq!(s.fstabs.len(), 1);
        assert_eq!(s.fstabs[0].source, "LABEL=COS_STATE");
    }

    #[test]
    fn apply_env_layout_extends_all_collections() {
        let mut s = State::new(false, MountMode::Active);
        s.add_overlay_dir("/preexisting");
        s.add_bind_mount("/a", "/b");

        let mut layout = EnvLayout::empty();
        layout.rw_paths = vec!["/var".to_string(), "/opt".to_string()];
        layout.persistent_state_paths = vec!["/etc".to_string()];
        layout.custom_bind_paths = vec!["/srv".to_string()];
        layout.custom_mounts = vec![CustomMount {
            source: "LABEL=PERSISTENT".to_string(),
            target: "/usr/local".to_string(),
            fstype: Some("ext4".to_string()),
            options: vec![],
        }];
        layout.overlay = Some(OverlaySpec::Tmpfs {
            size: "20%".to_string(),
        });

        s.apply_env_layout(&layout);

        assert_eq!(
            s.overlay_dirs,
            vec!["/preexisting".to_string(), "/var".to_string(), "/opt".to_string()]
        );
        // 1 preexisting + 2 from layout (persistent_state_paths + custom_bind_paths).
        assert_eq!(s.bind_mounts.len(), 3);
        assert_eq!(
            s.bind_mounts[1],
            (PathBuf::from("/etc"), PathBuf::from("/etc"))
        );
        assert_eq!(
            s.bind_mounts[2],
            (PathBuf::from("/srv"), PathBuf::from("/srv"))
        );
        assert_eq!(s.custom_mounts.len(), 1);
        assert!(matches!(s.overlay, Some(OverlaySpec::Tmpfs { .. })));
    }

    #[test]
    fn apply_env_layout_does_not_clobber_overlay_when_none() {
        let mut s = State::new(false, MountMode::Active);
        s.overlay = Some(OverlaySpec::Tmpfs {
            size: "10%".to_string(),
        });
        let layout = EnvLayout::empty();
        s.apply_env_layout(&layout);
        assert!(matches!(s.overlay, Some(OverlaySpec::Tmpfs { .. })));
    }

    #[test]
    fn log_if_error_and_return_maps_err_to_unit() {
        let s = State::new(false, MountMode::Active);
        let res: std::result::Result<u32, &str> = Err("boom");
        assert!(s.log_if_error_and_return("step", res).is_err());

        let ok: std::result::Result<u32, &str> = Ok(7);
        assert_eq!(s.log_if_error_and_return("step", ok), Ok(7));
    }
}
