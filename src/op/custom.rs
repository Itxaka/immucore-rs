//! Custom-mount builder. Ports the per-entry logic of
//! `pkg/state/steps_shared.go::MountCustomMountsDagStep` (lines 313-352), which
//! constructs a mount per `(disk-spec → mountpoint)` entry from `cos-layout.env`.
//!
//! The Go DAG step does fstype detection + RW/RO heuristics inline; we lift
//! that into [`custom_mount_op`] so the DAG step itself can be a thin
//! `for m in &state.custom_mounts { op.run() }` loop.
//!
//! Heuristics ported from Go:
//! - Default fstype is `"ext4"` if the [`CustomMount`] didn't carry one (the
//!   Go code uses a literal `"ext4"` with a `TODO: scan for the custom mount
//!   disk to know the underlying fs and set it proper`).
//! - Default mount options are `["ro"]` *unless* the source contains
//!   `"COS_PERSISTENT"`, in which case `["rw"]`. The persistent partition has
//!   to be writable; everything else defaults to read-only.

use nix::mount::MsFlags;
use tracing::debug;

use super::mount::MountOperation;

/// Build a [`MountOperation`] from a [`crate::env_layout::CustomMount`].
///
/// Field expectations on `CustomMount` (see `crate::env_layout`):
/// - `source: String` — disk spec, e.g. `"LABEL=COS_PERSISTENT"` or a `/dev/...`
///   path. Already resolved upstream by the env-layout loader; passed through
///   unmodified to `mount(2)`.
/// - `target: PathBuf` — absolute path (caller should pre-apply `state.path()`).
/// - `fstype: Option<String>` — `None` falls back to `"ext4"`.
/// - `options: Vec<String>` — empty falls back to the RO/RW heuristic above.
pub fn custom_mount_op(m: &crate::env_layout::CustomMount) -> MountOperation {
    let fstype = m.fstype.clone().unwrap_or_else(|| "ext4".to_string());

    let options: Vec<String> = if !m.options.is_empty() {
        m.options.clone()
    } else if m.source.contains("COS_PERSISTENT") {
        vec!["rw".to_string()]
    } else {
        vec!["ro".to_string()]
    };

    debug!(
        what = %m.source,
        where_ = %m.target,
        fstype = %fstype,
        options = ?options,
        "custom: building custom-mount op",
    );

    // Translate the options vec into kernel flags + data. mount(2) wants the
    // flags-vs-data split: "ro" / "rw" / "noexec" etc. become MsFlags; anything
    // unrecognised stays in `data` joined by ','.
    let mut flags = MsFlags::empty();
    let mut data_parts: Vec<String> = Vec::new();
    for opt in &options {
        match opt.as_str() {
            "ro" => flags |= MsFlags::MS_RDONLY,
            "rw" => flags.remove(MsFlags::MS_RDONLY),
            "noexec" => flags |= MsFlags::MS_NOEXEC,
            "nosuid" => flags |= MsFlags::MS_NOSUID,
            "nodev" => flags |= MsFlags::MS_NODEV,
            "noatime" => flags |= MsFlags::MS_NOATIME,
            "relatime" => flags |= MsFlags::MS_RELATIME,
            "sync" => flags |= MsFlags::MS_SYNCHRONOUS,
            other => data_parts.push(other.to_string()),
        }
    }

    let mut op =
        MountOperation::new(m.source.clone(), m.target.clone(), fstype).with_flags(flags);
    if !data_parts.is_empty() {
        op = op.with_data(data_parts.join(","));
    }
    op.with_prereq(m.target.clone())
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::env_layout::CustomMount;
    use std::path::PathBuf;

    fn cm(source: &str, target: &str) -> CustomMount {
        CustomMount {
            source: source.to_string(),
            target: target.to_string(),
            fstype: None,
            options: Vec::new(),
        }
    }

    #[test]
    fn cos_persistent_defaults_to_rw() {
        let m = cm("LABEL=COS_PERSISTENT", "/usr/local");
        let op = custom_mount_op(&m);
        // rw == not read-only.
        assert!(!op.flags.contains(MsFlags::MS_RDONLY));
        assert_eq!(op.fstype, "ext4");
        assert_eq!(op.source, "LABEL=COS_PERSISTENT");
        assert_eq!(op.target, PathBuf::from("/usr/local"));
        assert!(op.prereqs.contains(&PathBuf::from("/usr/local")));
    }

    #[test]
    fn non_persistent_defaults_to_ro() {
        let m = cm("LABEL=DATA", "/data");
        let op = custom_mount_op(&m);
        assert!(op.flags.contains(MsFlags::MS_RDONLY));
    }

    #[test]
    fn explicit_options_override_heuristic() {
        let mut m = cm("LABEL=COS_PERSISTENT", "/usr/local");
        m.options = vec!["ro".to_string(), "noexec".to_string()];
        let op = custom_mount_op(&m);
        assert!(op.flags.contains(MsFlags::MS_RDONLY));
        assert!(op.flags.contains(MsFlags::MS_NOEXEC));
    }

    #[test]
    fn explicit_fstype_used() {
        let mut m = cm("LABEL=BTR", "/btr");
        m.fstype = Some("btrfs".to_string());
        let op = custom_mount_op(&m);
        assert_eq!(op.fstype, "btrfs");
    }

    #[test]
    fn unrecognised_options_go_into_data() {
        let mut m = cm("LABEL=X", "/x");
        m.options = vec!["ro".to_string(), "subvol=@".to_string()];
        let op = custom_mount_op(&m);
        assert!(op.flags.contains(MsFlags::MS_RDONLY));
        assert_eq!(op.data.as_deref(), Some("subvol=@"));
    }

    #[test]
    fn no_data_when_only_flag_options() {
        let mut m = cm("LABEL=X", "/x");
        m.options = vec!["ro".to_string(), "noexec".to_string()];
        let op = custom_mount_op(&m);
        assert!(op.data.is_none());
    }

    #[test]
    fn rw_clears_ro_flag() {
        let mut m = cm("LABEL=X", "/x");
        m.options = vec!["ro".to_string(), "rw".to_string()];
        let op = custom_mount_op(&m);
        // Later "rw" wins.
        assert!(!op.flags.contains(MsFlags::MS_RDONLY));
    }
}
