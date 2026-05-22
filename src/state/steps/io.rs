//! I/O DAG steps: sentinel file, cos-layout.env load, /etc/fstab write.
//!
//! Ports the three "shared" DAG steps from Go `pkg/state/steps_shared.go`
//! that do plain filesystem I/O rather than mount syscalls:
//!
//! * [`State::write_sentinel_op`] — write `/run/cos/<bootmode>_mode` so
//!   downstream tooling (cloud-init stages, etc.) can identify the boot
//!   mode without re-parsing the cmdline. Mirrors `WriteSentinelDagStep`.
//! * [`State::load_env_layout_op`] — parse `/run/cos/cos-layout.env` and
//!   merge the result into `State` via `apply_env_layout`. Mirrors
//!   `LoadEnvLayoutDagStep`.
//! * [`State::write_fstab_op`] — render `state.fstabs` to
//!   `<rootdir>/etc/fstab` for the post-switch_root init to read. Mirrors
//!   `WriteFstabDagStep`.
//!
//! All three are wrapped in [`OpSpec`]s so the DAG executor can wire them
//! up the same way the Go side wires `herd.WithCallback(...)` ops.

use std::sync::{Arc, Mutex};

use tracing::{debug, info, warn};

use crate::constants::{OP_LOAD_CONFIG, OP_SENTINEL, OP_WRITE_FSTAB};
use crate::dag::OpSpec;
use crate::env_layout::EnvLayout;
use crate::error::Error;
use crate::state::{MountMode, State};
use crate::utils::fstab::write_fstab;
use crate::utils::sysroot::boot_state_sentinel_path;

/// String form of [`MountMode`] used as the sentinel filename prefix.
///
/// Mirrors the `switch runtime.BootState` block in Go
/// `WriteSentinelDagStep`. Values must match the Go originals — downstream
/// tooling (yip stages, `kairos-sdk/state`) keys off these exact strings.
fn boot_mode_str(mode: MountMode) -> &'static str {
    match mode {
        MountMode::Active => "active",
        MountMode::Passive => "passive",
        MountMode::Recovery => "recovery",
        MountMode::LiveCD => "live",
        MountMode::Uki => "uki",
        MountMode::AutoReset => "autoreset",
    }
}

impl State {
    /// Build the `create-sentinel` op.
    ///
    /// Writes `/run/cos/<bootmode>_mode` (rebased under `state.rootdir` via
    /// `state.path()` so tests can redirect the write into a tempdir). The
    /// file contents are the literal byte `1`, matching the Go original
    /// (`os.WriteFile(..., []byte("1"), os.ModePerm)`).
    ///
    /// The parent directory is created if missing — in production it
    /// already exists (the initramfs `/run` tmpfs is mounted before any
    /// DAG step runs), but tests need the mkdir for the rebased path.
    pub fn write_sentinel_op(state: Arc<Mutex<Self>>) -> OpSpec {
        OpSpec::new(OP_SENTINEL, move || {
            let st = state.lock().expect("state mutex poisoned");
            let mode = boot_mode_str(st.mount_mode);
            let target = st.path(boot_state_sentinel_path(mode));
            drop(st);

            if let Some(parent) = target.parent() {
                std::fs::create_dir_all(parent).map_err(|e| -> Box<dyn std::error::Error + Send + Sync> {
                    Box::new(Error::io_at(parent.to_path_buf(), e))
                })?;
            }

            info!(path = %target.display(), mode, "writing boot-mode sentinel");
            std::fs::write(&target, b"1").map_err(|e| -> Box<dyn std::error::Error + Send + Sync> {
                Box::new(Error::io_at(target.clone(), e))
            })?;
            Ok(())
        })
    }

    /// Build the `load-config` op.
    ///
    /// Parses the cos-layout.env file at `state.env_layout_path` and merges
    /// the result via [`State::apply_env_layout`]. A missing file is
    /// non-fatal: we fall back to an empty layout and emit a warn log so
    /// the rest of the DAG can still proceed (e.g. UKI dry-run paths where
    /// the env file is never written).
    ///
    /// Strong dep on `rootfs-hook` matches the Go original — the rootfs
    /// cloud-init stage is what writes the env file in the first place.
    pub fn load_env_layout_op(state: Arc<Mutex<Self>>) -> OpSpec {
        OpSpec::new(OP_LOAD_CONFIG, move || {
            let env_path = {
                let st = state.lock().expect("state mutex poisoned");
                st.env_layout_path.clone()
            };

            let layout = match EnvLayout::from_path(&env_path) {
                Ok(l) => l,
                Err(Error::Io { source, .. }) if source.kind() == std::io::ErrorKind::NotFound => {
                    warn!(
                        path = %env_path.display(),
                        "cos-layout.env not found, using empty layout"
                    );
                    EnvLayout::empty()
                }
                Err(e) => return Err(Box::new(e) as Box<dyn std::error::Error + Send + Sync>),
            };

            debug!(
                path = %env_path.display(),
                rw_paths = layout.rw_paths.len(),
                bind_paths = layout.persistent_state_paths.len() + layout.custom_bind_paths.len(),
                custom_mounts = layout.custom_mounts.len(),
                "loaded env layout"
            );

            let mut st = state.lock().expect("state mutex poisoned");
            st.apply_env_layout(&layout);
            Ok(())
        })
        .with_deps([crate::constants::OP_ROOTFS_HOOK])
    }

    /// Build the `write-fstab` op.
    ///
    /// Renders the accumulated `state.fstabs` to `<rootdir>/etc/fstab`. The
    /// parent directory is created if missing — for real boots `/sysroot/etc`
    /// is already there courtesy of the rootfs image, but `--dry-run`-style
    /// callers and tests may not have it.
    pub fn write_fstab_op(state: Arc<Mutex<Self>>) -> OpSpec {
        OpSpec::new(OP_WRITE_FSTAB, move || {
            let st = state.lock().expect("state mutex poisoned");
            let target = st.path("/etc/fstab");
            let entries = st.fstabs.clone();
            drop(st);

            if let Some(parent) = target.parent() {
                std::fs::create_dir_all(parent).map_err(|e| -> Box<dyn std::error::Error + Send + Sync> {
                    Box::new(Error::io_at(parent.to_path_buf(), e))
                })?;
            }

            info!(path = %target.display(), n = entries.len(), "writing fstab");
            write_fstab(&target, &entries)
                .map_err(|e| -> Box<dyn std::error::Error + Send + Sync> { Box::new(e) })?;
            Ok(())
        })
    }
}

/// Convenience wrapper: build all three I/O ops in one go.
///
/// Not used by the production registrar (which wires steps with custom
/// deps), but handy for tests that want to register the whole I/O block
/// against a stub DAG. Returns the three ops in registration order.
#[allow(dead_code)]
pub fn io_ops(state: Arc<Mutex<State>>) -> [OpSpec; 3] {
    [
        State::write_sentinel_op(Arc::clone(&state)),
        State::load_env_layout_op(Arc::clone(&state)),
        State::write_fstab_op(state),
    ]
}

// ---------------------------------------------------------------------------
// Helper for tests: invoke an OpSpec's callback synchronously.
// ---------------------------------------------------------------------------

#[cfg(test)]
fn run_op(op: OpSpec) -> std::result::Result<(), Box<dyn std::error::Error + Send + Sync>> {
    (op.callback)()
}

// ---------------------------------------------------------------------------
// Tests
// ---------------------------------------------------------------------------

#[cfg(test)]
mod tests {
    use super::*;
    use crate::utils::fstab::FstabEntry;
    use std::path::PathBuf;
    use tempfile::tempdir;

    /// Build a `State` whose `rootdir` and `env_layout_path` point inside a
    /// tempdir. Returns the state (in an `Arc<Mutex<_>>`) and the
    /// `TempDir` guard so callers can keep it alive for the lifetime of the
    /// test.
    fn state_in_tempdir(mode: MountMode) -> (Arc<Mutex<State>>, tempfile::TempDir) {
        let dir = tempdir().unwrap();
        let mut st = State::new(false, mode);
        st.rootdir = dir.path().to_path_buf();
        st.env_layout_path = dir.path().join("cos-layout.env");
        (Arc::new(Mutex::new(st)), dir)
    }

    #[test]
    fn boot_mode_str_maps_all_variants() {
        assert_eq!(boot_mode_str(MountMode::Active), "active");
        assert_eq!(boot_mode_str(MountMode::Passive), "passive");
        assert_eq!(boot_mode_str(MountMode::Recovery), "recovery");
        assert_eq!(boot_mode_str(MountMode::LiveCD), "live");
        assert_eq!(boot_mode_str(MountMode::Uki), "uki");
        assert_eq!(boot_mode_str(MountMode::AutoReset), "autoreset");
    }

    #[test]
    fn write_sentinel_writes_active_mode_file() {
        let (state, dir) = state_in_tempdir(MountMode::Active);

        let op = State::write_sentinel_op(Arc::clone(&state));
        assert_eq!(op.name, OP_SENTINEL);
        run_op(op).expect("sentinel write should succeed");

        let expected = dir.path().join("run/cos/active_mode");
        let body = std::fs::read_to_string(&expected).expect("sentinel file should exist");
        assert_eq!(body, "1");
    }

    #[test]
    fn write_sentinel_uses_recovery_for_recovery_mode() {
        let (state, dir) = state_in_tempdir(MountMode::Recovery);
        run_op(State::write_sentinel_op(Arc::clone(&state)))
            .expect("sentinel write should succeed");
        assert!(dir.path().join("run/cos/recovery_mode").exists());
    }

    #[test]
    fn write_sentinel_uses_live_for_livecd() {
        let (state, dir) = state_in_tempdir(MountMode::LiveCD);
        run_op(State::write_sentinel_op(Arc::clone(&state))).unwrap();
        assert!(dir.path().join("run/cos/live_mode").exists());
    }

    #[test]
    fn write_sentinel_uses_autoreset_for_auto_reset() {
        let (state, dir) = state_in_tempdir(MountMode::AutoReset);
        run_op(State::write_sentinel_op(Arc::clone(&state))).unwrap();
        assert!(dir.path().join("run/cos/autoreset_mode").exists());
    }

    #[test]
    fn write_sentinel_creates_parent_dir() {
        let (state, dir) = state_in_tempdir(MountMode::Passive);
        // Make sure run/cos doesn't pre-exist.
        assert!(!dir.path().join("run/cos").exists());
        run_op(State::write_sentinel_op(Arc::clone(&state))).unwrap();
        assert!(dir.path().join("run/cos").is_dir());
        assert!(dir.path().join("run/cos/passive_mode").is_file());
    }

    #[test]
    fn load_env_layout_populates_overlay_dirs() {
        let (state, dir) = state_in_tempdir(MountMode::Active);
        let env = r#"
RW_PATHS="/var /etc /srv"
PERSISTENT_STATE_PATHS="/home /opt"
VOLUMES="LABEL=COS_OEM:/oem"
OVERLAY="tmpfs:25%"
"#;
        std::fs::write(dir.path().join("cos-layout.env"), env).unwrap();

        let op = State::load_env_layout_op(Arc::clone(&state));
        assert_eq!(op.name, OP_LOAD_CONFIG);
        // Verifies the dep wiring matches Go (depends on rootfs-hook).
        assert_eq!(op.deps, vec![crate::constants::OP_ROOTFS_HOOK.to_string()]);
        run_op(op).expect("load env layout should succeed");

        let st = state.lock().unwrap();
        assert_eq!(
            st.overlay_dirs,
            vec!["/var".to_string(), "/etc".to_string(), "/srv".to_string()]
        );
        // persistent_state_paths populates bind_mounts as (path, path) pairs.
        assert!(st
            .bind_mounts
            .iter()
            .any(|(s, t)| s == &PathBuf::from("/home") && t == &PathBuf::from("/home")));
        assert!(st
            .bind_mounts
            .iter()
            .any(|(s, t)| s == &PathBuf::from("/opt") && t == &PathBuf::from("/opt")));
        assert_eq!(st.custom_mounts.len(), 1);
        assert_eq!(st.custom_mounts[0].source, "LABEL=COS_OEM");
        assert_eq!(st.custom_mounts[0].target, "/oem");
        assert!(st.overlay.is_some());
    }

    #[test]
    fn load_env_layout_missing_file_is_non_fatal() {
        let (state, _dir) = state_in_tempdir(MountMode::Active);
        // Do NOT create the env file — should fall back to empty layout.
        run_op(State::load_env_layout_op(Arc::clone(&state)))
            .expect("missing env file should be tolerated");

        let st = state.lock().unwrap();
        assert!(st.overlay_dirs.is_empty());
        assert!(st.bind_mounts.is_empty());
        assert!(st.custom_mounts.is_empty());
        assert!(st.overlay.is_none());
    }

    #[test]
    fn load_env_layout_propagates_parse_errors() {
        let (state, dir) = state_in_tempdir(MountMode::Active);
        // Malformed: a line without `=` triggers `Error::Parse`.
        std::fs::write(dir.path().join("cos-layout.env"), "NO_EQUALS_HERE\n").unwrap();
        let err = run_op(State::load_env_layout_op(Arc::clone(&state)))
            .expect_err("parse error should bubble up");
        assert!(
            err.to_string().to_lowercase().contains("parse"),
            "expected parse error, got {err}"
        );
    }

    #[test]
    fn write_fstab_renders_entries_under_rootdir() {
        let (state, dir) = state_in_tempdir(MountMode::Active);
        {
            let mut st = state.lock().unwrap();
            st.fstabs.push(FstabEntry {
                source: "LABEL=COS_STATE".into(),
                target: "/run/initramfs/cos-state".into(),
                fstype: "ext4".into(),
                options: vec!["ro".into()],
                dump: 0,
                fsck: 0,
            });
            st.fstabs.push(FstabEntry {
                source: "/dev/sda3".into(),
                target: "/oem".into(),
                fstype: "ext4".into(),
                options: vec!["rw".into(), "suid".into()],
                dump: 0,
                fsck: 0,
            });
        }

        let op = State::write_fstab_op(Arc::clone(&state));
        assert_eq!(op.name, OP_WRITE_FSTAB);
        run_op(op).expect("write_fstab should succeed");

        let body = std::fs::read_to_string(dir.path().join("etc/fstab")).unwrap();
        assert_eq!(
            body,
            "LABEL=COS_STATE /run/initramfs/cos-state ext4 ro 0 0\n\
             /dev/sda3 /oem ext4 rw,suid 0 0\n"
        );
    }

    #[test]
    fn write_fstab_creates_etc_dir() {
        let (state, dir) = state_in_tempdir(MountMode::Active);
        assert!(!dir.path().join("etc").exists());
        run_op(State::write_fstab_op(Arc::clone(&state))).unwrap();
        assert!(dir.path().join("etc").is_dir());
        // Empty fstabs => empty file (matches write_fstab behaviour).
        let body = std::fs::read_to_string(dir.path().join("etc/fstab")).unwrap();
        assert_eq!(body, "");
    }

    #[test]
    fn write_fstab_op_uses_correct_name_and_no_deps() {
        let (state, _dir) = state_in_tempdir(MountMode::Active);
        let op = State::write_fstab_op(Arc::clone(&state));
        assert_eq!(op.name, OP_WRITE_FSTAB);
        // Go original: WriteFstabDagStep takes opts but adds no built-in deps.
        // Strong/weak deps are caller-supplied at registration time.
        assert!(op.deps.is_empty());
        assert!(op.weak_deps.is_empty());
    }

    #[test]
    fn io_ops_returns_all_three_in_order() {
        let (state, _dir) = state_in_tempdir(MountMode::Active);
        let ops = io_ops(state);
        assert_eq!(ops[0].name, OP_SENTINEL);
        assert_eq!(ops[1].name, OP_LOAD_CONFIG);
        assert_eq!(ops[2].name, OP_WRITE_FSTAB);
    }
}
