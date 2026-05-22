//! Hardware discovery: block devices and partitions.
//!
//! Ports the parts of `github.com/kairos-io/kairos-sdk/ghw` that immucore
//! actually uses. The Go side is a lightweight reimplementation of
//! `github.com/jaypipes/ghw` that only walks sysfs and the udev runtime
//! database — no D-Bus, no libudev, no syscalls beyond reads. We mirror
//! that here so this module stays usable inside the initramfs (no extra
//! shared libs, no udev daemon required).
//!
//! ## Layout sources
//!
//! - `<root>/sys/block/<name>/size` — 512-byte sector count, multiplied by
//!   [`SECTOR_SIZE`] for bytes. Same for partitions at
//!   `<root>/sys/block/<disk>/<part>/size`.
//! - `<root>/sys/block/<disk>/<name>/dev` — `MAJOR:MINOR` for the udev lookup.
//! - `<root>/run/udev/data/b<MAJOR>:<MINOR>` — udev runtime DB, one record
//!   per device. Lines starting with `E:` are KEY=VALUE properties; we read
//!   `ID_FS_LABEL`, `ID_FS_UUID`, `ID_FS_TYPE`.
//! - `<root>/proc/self/mounts` — fall-back for mount point + fs type when
//!   udev has nothing (e.g. for partitions mounted before udev settled).
//!
//! ## Mockability
//!
//! The Go side honours a `GHW_CHROOT` env var that prefixes every sysfs /
//! udev path. We expose the same via [`Paths::with_root`] so tests can
//! build a fake tree under `tempfile::tempdir()` and exercise discovery
//! without root or a real /sys. The env-var path is intentionally *not*
//! consulted here — tests construct `Paths` explicitly, and production
//! callers in the DAG pass `Paths::new()` (empty root). If we ever need
//! the env-var shortcut we can layer it on top in a small helper.
//!
//! ## What we deliberately drop vs. the Go source
//!
//! - Multipath / device-mapper handling (`isMultipathDevice`,
//!   `MultipathPartitionHandler`). Immucore's only real consumer is
//!   `oemEncrypted()`, which walks plain block devices. Multipath OEM
//!   partitions aren't a supported config and adding the handler would
//!   pull in a fair amount of dm-name parsing for no current caller.
//! - Disk-level `UUID` (`ID_PART_TABLE_UUID`) — unused by the immucore Rust
//!   side at time of writing. Add it back if a caller appears.

use std::collections::HashMap;
use std::fs;
use std::path::{Path, PathBuf};

use tracing::{debug, trace, warn};

use crate::error::{Error, Result};
use crate::utils::exec;

/// Linux sector size used by `/sys/block/*/size`. Always 512 regardless of
/// the underlying device's logical/physical block size — `size` is fixed
/// per the kernel ABI.
pub const SECTOR_SIZE: u64 = 512;

/// Standard Kairos OEM partition label. Matches the constant the Go side
/// derives from `internalUtils.GetOemLabel()` in the common case. Callers
/// that need a non-default label can use [`find_partition_by_label`] directly.
pub const OEM_LABEL_DEFAULT: &str = "COS_OEM";

/// Filesystem type reported by udev / blkid for a LUKS-encrypted partition.
pub const FS_TYPE_LUKS: &str = "crypto_LUKS";

// ---------------------------------------------------------------------------
// Paths
// ---------------------------------------------------------------------------

/// Roots the sysfs/udev/proc lookups under a prefix directory.
///
/// Production code uses [`Paths::new`] (empty prefix → real `/sys`,
/// `/run/udev/data`, `/proc/self/mounts`). Tests use [`Paths::with_root`]
/// to point at a `tempfile::tempdir()` containing a fake tree.
///
/// Mirrors the Go `ghw.Paths` struct + `NewPaths(prefix)` constructor; the
/// `GHW_CHROOT` env-var shortcut is intentionally not replicated here —
/// callers pass a `Paths` explicitly.
#[derive(Debug, Clone, Default)]
pub struct Paths {
    /// Prefix prepended to every path. Empty (`""`) means "use the real
    /// system paths" — the conventional production value.
    pub root: PathBuf,
}

impl Paths {
    /// Real system paths. Equivalent to `ghw.NewPaths("")`.
    pub fn new() -> Self {
        Self::default()
    }

    /// Re-root every lookup under `root`. The path is stored verbatim and
    /// joined with the well-known sysfs/udev/proc suffixes via the
    /// accessors below — no normalisation, no trailing-slash stripping
    /// (PathBuf handles that). Pass an absolute path.
    pub fn with_root(root: impl Into<PathBuf>) -> Self {
        Self { root: root.into() }
    }

    /// `<root>/sys/block` — directory whose immediate children are block
    /// devices (sda, nvme0n1, dm-0, …).
    pub fn sys_block(&self) -> PathBuf {
        self.join("sys/block")
    }

    /// `<root>/run/udev/data` — udev runtime DB. Per-device files are named
    /// `b<MAJOR>:<MINOR>` (block) or `c<MAJOR>:<MINOR>` (character). We
    /// only read the `b*` entries.
    pub fn udev_data(&self) -> PathBuf {
        self.join("run/udev/data")
    }

    /// `<root>/proc/self/mounts` — kernel-maintained mount table. Used as a
    /// fallback for `(mount_point, fs_type)` when udev has no data for a
    /// partition (typical early-boot situation).
    pub fn proc_mounts(&self) -> PathBuf {
        self.join("proc/self/mounts")
    }

    /// Joins `suffix` onto the configured root, handling both the empty-root
    /// (production) and tempdir-root (test) cases. Returned path is rooted
    /// at `/` when `self.root` is empty; otherwise rooted under it.
    fn join(&self, suffix: &str) -> PathBuf {
        if self.root.as_os_str().is_empty() {
            PathBuf::from("/").join(suffix)
        } else {
            self.root.join(suffix)
        }
    }
}

// ---------------------------------------------------------------------------
// Data types
// ---------------------------------------------------------------------------

/// A whole-disk block device. `partitions` is empty for disks with no
/// recognised partition table (rare on Kairos hosts but possible on USB
/// install media before partitioning).
#[derive(Debug, Clone)]
pub struct Disk {
    /// Kernel device name without `/dev/` prefix, e.g. `"sda"`, `"nvme0n1"`.
    pub name: String,
    /// Conventional device-node path, e.g. `/dev/sda`. We construct this
    /// rather than reading it from sysfs (sysfs has no symlink for the
    /// node itself, just for udev tags).
    pub path: PathBuf,
    /// Size in bytes (`size` sectors × [`SECTOR_SIZE`]). Zero if the size
    /// file is unreadable or unparseable — matches the Go side, which also
    /// returns 0 on error rather than dropping the disk.
    pub size_bytes: u64,
    /// Partitions hosted on this disk, in the order sysfs lists them
    /// (typically `<name>1`, `<name>2`, …). Empty `Vec` is valid.
    pub partitions: Vec<Partition>,
}

/// A single partition entry. Optional fields are `None` when udev hasn't
/// populated them *and* the `/proc/mounts` fallback didn't fill them in.
/// Callers that need a hard-fallback (e.g. running `blkid` directly) should
/// do so themselves — we keep this struct purely informational.
#[derive(Debug, Clone)]
pub struct Partition {
    /// Kernel device name, e.g. `"sda1"`, `"nvme0n1p3"`.
    pub name: String,
    /// `/dev/<name>` — constructed, not read from sysfs.
    pub path: PathBuf,
    /// Parent disk's `name` (not full path), e.g. `"sda"`. Convenient for
    /// callers that want to look the disk back up without re-parsing the
    /// partition name.
    pub disk: String,
    /// Size in bytes; same conventions as [`Disk::size_bytes`].
    pub size_bytes: u64,
    /// `ID_FS_LABEL` from udev. `None` if udev hasn't tagged it.
    pub filesystem_label: Option<String>,
    /// `ID_FS_UUID` from udev. `None` if udev hasn't tagged it.
    pub filesystem_uuid: Option<String>,
    /// `ID_FS_TYPE` from udev, falling back to the fstype field in
    /// `/proc/mounts` if the partition is currently mounted. `None` if
    /// neither source knows.
    pub filesystem_type: Option<String>,
    /// Mountpoint from `/proc/mounts`, or `None` if not currently mounted.
    pub mount_point: Option<PathBuf>,
}

// ---------------------------------------------------------------------------
// Public API
// ---------------------------------------------------------------------------

/// Enumerate every block-disk under `<root>/sys/block` and the partitions
/// hosted on each.
///
/// Returns `Ok(vec![])` if `sys_block` exists but is empty (no disks
/// attached). Returns `Err(Error::Io)` if `sys_block` itself is missing or
/// unreadable — this is fatal because every Linux system has at least
/// `/sys/block` (even if it's empty).
///
/// Filtering rules (matched to the Go source):
/// - `loop*` entries with `size == 0` are skipped (unused loop devices).
/// - Other entries are kept regardless of name. The Go side has additional
///   multipath / device-mapper filtering; see the module docs for why we
///   don't replicate it.
pub fn get_disks(paths: &Paths) -> Result<Vec<Disk>> {
    let sys_block = paths.sys_block();
    trace!(path = %sys_block.display(), "scanning sys_block for disks");

    let entries = fs::read_dir(&sys_block)
        .map_err(|e| Error::io_at(sys_block.clone(), e))?;

    // Pre-load /proc/mounts once — partition discovery hits it for every
    // partition on every disk, and re-reading would be wasteful. Failure
    // here is non-fatal: an empty map just means "no mount info available".
    let mount_table = read_mount_table(&paths.proc_mounts()).unwrap_or_default();

    let mut disks = Vec::new();
    for entry in entries {
        let entry = match entry {
            Ok(e) => e,
            Err(e) => {
                warn!(error = %e, "skipping unreadable sys_block entry");
                continue;
            }
        };

        let name = match entry.file_name().into_string() {
            Ok(n) => n,
            Err(raw) => {
                warn!(?raw, "skipping non-utf8 sys_block entry");
                continue;
            }
        };

        let disk_dir = sys_block.join(&name);
        let size_bytes = read_size_bytes(&disk_dir);

        // Match the Go filter: drop unused loop devices but keep populated
        // ones (used by live media, install ISOs, snap mounts).
        if name.starts_with("loop") && size_bytes == 0 {
            trace!(disk = %name, "skipping empty loop device");
            continue;
        }

        let partitions = read_partitions(paths, &name, &disk_dir, &mount_table);

        disks.push(Disk {
            path: PathBuf::from("/dev").join(&name),
            name,
            size_bytes,
            partitions,
        });
    }

    Ok(disks)
}

/// Convenience: return the first partition whose `filesystem_label`
/// matches `label` (case-sensitive — udev preserves label casing, and the
/// Go callers compare verbatim).
///
/// Returns `Ok(None)` if no disk has a partition with that label. Errors
/// only when [`get_disks`] itself errors.
pub fn find_partition_by_label(paths: &Paths, label: &str) -> Result<Option<Partition>> {
    let disks = get_disks(paths)?;
    for disk in disks {
        for part in disk.partitions {
            if part.filesystem_label.as_deref() == Some(label) {
                return Ok(Some(part));
            }
        }
    }
    Ok(None)
}

/// Mirror of immucore's `oemEncrypted()` (see `pkg/dag/dag_normal_boot.go`).
///
/// Returns `Ok(true)` iff the partition labeled `COS_OEM` reports its
/// filesystem type as `crypto_LUKS`. Resolution order:
/// 1. `ID_FS_TYPE` from udev (cheap, no shell-out).
/// 2. If udev has no FS type *and* the partition has a known device path,
///    invoke `blkid -p <path> -s TYPE -o value` and use its stdout.
/// 3. Otherwise return `false` ("assume not encrypted") and log — matching
///    the Go fallback that biases toward continuing the boot when we
///    cannot tell.
///
/// Returns `Ok(false)` if no COS_OEM partition exists at all (some
/// installs co-locate OEM with state). The Go side does the same.
pub fn oem_encrypted(paths: &Paths) -> Result<bool> {
    let part = match find_partition_by_label(paths, OEM_LABEL_DEFAULT)? {
        Some(p) => p,
        None => {
            debug!("no COS_OEM partition found, assuming not encrypted");
            return Ok(false);
        }
    };

    if let Some(fs_type) = part.filesystem_type.as_deref() {
        let encrypted = fs_type == FS_TYPE_LUKS;
        debug!(
            label = OEM_LABEL_DEFAULT,
            device = %part.path.display(),
            fs_type = fs_type,
            encrypted,
            "OEM encryption status from udev"
        );
        return Ok(encrypted);
    }

    // udev had nothing — shell out to blkid as last resort. We use
    // `run_quiet` so a missing OEM partition during scans doesn't spam the
    // initramfs log.
    let dev_str = match part.path.to_str() {
        Some(s) => s,
        None => {
            warn!(path = ?part.path, "OEM partition path is not UTF-8");
            return Ok(false);
        }
    };

    match exec::run_quiet("blkid", &["-p", dev_str, "-s", "TYPE", "-o", "value"]) {
        Ok(out) => {
            let t = out.stdout.trim();
            let encrypted = t == FS_TYPE_LUKS;
            debug!(
                label = OEM_LABEL_DEFAULT,
                device = dev_str,
                fs_type = t,
                encrypted,
                "OEM encryption status from blkid"
            );
            Ok(encrypted)
        }
        Err(e) => {
            debug!(
                label = OEM_LABEL_DEFAULT,
                device = dev_str,
                error = %e,
                "blkid probe failed, assuming OEM not encrypted"
            );
            Ok(false)
        }
    }
}

// ---------------------------------------------------------------------------
// Internals
// ---------------------------------------------------------------------------

/// Read `<dir>/size` and return `<sectors> * SECTOR_SIZE`. Returns 0 on any
/// error (missing file, parse failure, …) — same forgiveness the Go side
/// has, so a single broken disk doesn't tank discovery.
fn read_size_bytes(dir: &Path) -> u64 {
    let path = dir.join("size");
    let raw = match fs::read_to_string(&path) {
        Ok(s) => s,
        Err(e) => {
            trace!(path = %path.display(), error = %e, "failed to read size, returning 0");
            return 0;
        }
    };
    match raw.trim().parse::<u64>() {
        Ok(sectors) => sectors.saturating_mul(SECTOR_SIZE),
        Err(e) => {
            trace!(path = %path.display(), content = %raw.trim(), error = %e, "failed to parse size");
            0
        }
    }
}

/// Walk `<disk_dir>` for partition subdirectories (directory name starts
/// with the disk name) and return one [`Partition`] per match.
///
/// Errors reading the disk directory are logged and converted to "no
/// partitions" — the caller still gets the disk, just without partition
/// detail, matching the Go behaviour.
fn read_partitions(
    paths: &Paths,
    disk_name: &str,
    disk_dir: &Path,
    mount_table: &HashMap<String, MountInfo>,
) -> Vec<Partition> {
    let entries = match fs::read_dir(disk_dir) {
        Ok(e) => e,
        Err(e) => {
            warn!(disk = disk_name, error = %e, "failed to read partitions");
            return Vec::new();
        }
    };

    let mut out = Vec::new();
    for entry in entries.flatten() {
        let pname = match entry.file_name().into_string() {
            Ok(n) => n,
            Err(_) => continue,
        };
        // Partition dirs always start with the parent disk's name.
        // Everything else (queue/, holders/, stat, …) is filtered out by
        // this prefix check, same as the Go side.
        if !pname.starts_with(disk_name) || pname == disk_name {
            continue;
        }
        let pdir = disk_dir.join(&pname);
        if !pdir.is_dir() {
            continue;
        }

        let size_bytes = read_size_bytes(&pdir);
        let udev = read_udev_info(paths, &pdir).unwrap_or_default();

        let part_path = PathBuf::from("/dev").join(&pname);
        let dev_key = part_path.to_string_lossy().into_owned();
        let mnt = mount_table.get(&dev_key);

        // FS type precedence: udev `ID_FS_TYPE` first, then the type field
        // from `/proc/mounts` if the partition is currently mounted.
        let filesystem_type = udev
            .get("ID_FS_TYPE")
            .cloned()
            .or_else(|| mnt.map(|m| m.fs_type.clone()));

        out.push(Partition {
            path: part_path,
            disk: disk_name.to_string(),
            size_bytes,
            filesystem_label: udev.get("ID_FS_LABEL").cloned(),
            filesystem_uuid: udev.get("ID_FS_UUID").cloned(),
            filesystem_type,
            mount_point: mnt.map(|m| m.mount_point.clone()),
            name: pname,
        });
    }
    out
}

/// Look up the udev record for the device whose `dev` file lives at
/// `<dev_dir>/dev`. Returns the parsed `KEY=VALUE` map (only the `E:`
/// property lines; other udev record line types are ignored).
///
/// Errors are returned to the caller, which typically defaults the map to
/// empty. We do *not* log here because every partition has its own call
/// and a missing udev record is normal on systems where udev hasn't run
/// yet (the entire point of immucore is to mount things before udev is
/// fully populated).
fn read_udev_info(paths: &Paths, dev_dir: &Path) -> Result<HashMap<String, String>> {
    let dev_file = dev_dir.join("dev");
    let dev_no = fs::read_to_string(&dev_file)
        .map_err(|e| Error::io_at(dev_file.clone(), e))?;
    let dev_no = dev_no.trim();
    if dev_no.is_empty() {
        return Err(Error::Parse(format!(
            "empty dev file: {}",
            dev_file.display()
        )));
    }

    let udev_path = paths.udev_data().join(format!("b{dev_no}"));
    let raw = fs::read_to_string(&udev_path)
        .map_err(|e| Error::io_at(udev_path.clone(), e))?;

    Ok(parse_udev_record(&raw))
}

/// Parse a udev runtime record. Lines of the form `E:KEY=VALUE` are
/// returned; everything else (S:, N:, L:, W:, I:, G:, comments, blanks)
/// is silently dropped — same as `ghw.UdevInfo` in the Go source.
fn parse_udev_record(raw: &str) -> HashMap<String, String> {
    let mut out = HashMap::new();
    for line in raw.lines() {
        let Some(rest) = line.strip_prefix("E:") else {
            continue;
        };
        if let Some((k, v)) = rest.split_once('=') {
            out.insert(k.to_string(), v.to_string());
        }
    }
    out
}

/// Subset of a `/proc/mounts` line we actually care about. `device` is the
/// first field (mount source), `mount_point` the second (with octal
/// escapes decoded), `fs_type` the third.
#[derive(Debug, Clone)]
struct MountInfo {
    mount_point: PathBuf,
    fs_type: String,
}

/// Read and parse `/proc/mounts`, returning a `device -> MountInfo` map.
/// Missing or unreadable file → `None`. Lines that don't start with `/`
/// (e.g. tmpfs, proc, sysfs) are skipped because none of immucore's
/// callers care about non-device mounts.
fn read_mount_table(path: &Path) -> Option<HashMap<String, MountInfo>> {
    let raw = fs::read_to_string(path).ok()?;
    let mut out = HashMap::new();
    for line in raw.lines() {
        if !line.starts_with('/') {
            continue;
        }
        let mut fields = line.split_whitespace();
        let dev = fields.next()?;
        let mnt = fields.next()?;
        let fstype = fields.next()?;

        out.insert(
            dev.to_string(),
            MountInfo {
                mount_point: PathBuf::from(decode_mount_path(mnt)),
                fs_type: fstype.to_string(),
            },
        );
    }
    Some(out)
}

/// Decode the octal escapes that `/proc/mounts` uses for spaces, tabs,
/// newlines, and backslashes in mount paths. Matches the Go
/// `parseMountEntry` replacer exactly so any value present in the Go
/// implementation also round-trips here.
fn decode_mount_path(s: &str) -> String {
    s.replace("\\040", " ")
        .replace("\\011", "\t")
        .replace("\\012", "\n")
        .replace("\\134", "\\")
}

// ---------------------------------------------------------------------------
// Tests
// ---------------------------------------------------------------------------

#[cfg(test)]
mod tests {
    use super::*;
    use std::fs;
    use std::os::unix::fs::PermissionsExt;
    use tempfile::TempDir;

    /// Build a minimal fake `/sys/block` + `/run/udev/data` + `/proc/self/mounts`
    /// layout under a tempdir. Returns the tempdir handle (so the caller
    /// keeps it alive) and a `Paths` rooted at it.
    ///
    /// The fixture sets up:
    /// - `sda` disk, 1 GiB (2_097_152 sectors), with two partitions:
    ///   - `sda1`: 256 MiB, ext4, label `COS_OEM`, mounted at `/oem`.
    ///   - `sda2`: empty (no udev data, not mounted), tests the
    ///     all-`None` partition path.
    /// - `loop0`: zero-sized loop device, must be skipped by `get_disks`.
    fn fixture() -> (TempDir, Paths) {
        let td = tempfile::tempdir().expect("tempdir");
        let root = td.path();

        // sda
        let sda = root.join("sys/block/sda");
        fs::create_dir_all(&sda).unwrap();
        fs::write(sda.join("size"), "2097152\n").unwrap(); // 1 GiB
        fs::write(sda.join("dev"), "8:0\n").unwrap();

        // sda1
        let sda1 = sda.join("sda1");
        fs::create_dir_all(&sda1).unwrap();
        fs::write(sda1.join("size"), "524288\n").unwrap(); // 256 MiB
        fs::write(sda1.join("dev"), "8:1\n").unwrap();

        // sda2 (no udev, no mount)
        let sda2 = sda.join("sda2");
        fs::create_dir_all(&sda2).unwrap();
        fs::write(sda2.join("size"), "1048576\n").unwrap(); // 512 MiB
        fs::write(sda2.join("dev"), "8:2\n").unwrap();

        // loop0 (zero size → must be skipped)
        let loop0 = root.join("sys/block/loop0");
        fs::create_dir_all(&loop0).unwrap();
        fs::write(loop0.join("size"), "0\n").unwrap();
        fs::write(loop0.join("dev"), "7:0\n").unwrap();

        // udev DB
        let udev = root.join("run/udev/data");
        fs::create_dir_all(&udev).unwrap();
        // sda1: ext4, COS_OEM
        fs::write(
            udev.join("b8:1"),
            "S:disk/by-label/COS_OEM\n\
             E:ID_FS_LABEL=COS_OEM\n\
             E:ID_FS_TYPE=ext4\n\
             E:ID_FS_UUID=11111111-2222-3333-4444-555555555555\n\
             # comment line\n\
             not_a_property_line\n",
        )
        .unwrap();

        // /proc/self/mounts
        let proc = root.join("proc");
        fs::create_dir_all(proc.join("self")).unwrap();
        fs::write(
            proc.join("self/mounts"),
            "/dev/sda1 /oem ext4 rw,relatime 0 0\n\
             tmpfs /run tmpfs rw 0 0\n\
             /dev/with\\040space /mnt/spacey ext4 rw 0 0\n",
        )
        .unwrap();

        // Make sure the tempdir is traversable (some umasks would block it).
        fs::set_permissions(root, fs::Permissions::from_mode(0o755)).unwrap();

        let paths = Paths::with_root(root.to_path_buf());
        (td, paths)
    }

    #[test]
    fn paths_new_is_empty_root() {
        let p = Paths::new();
        assert!(p.root.as_os_str().is_empty());
        assert_eq!(p.sys_block(), PathBuf::from("/sys/block"));
        assert_eq!(p.udev_data(), PathBuf::from("/run/udev/data"));
        assert_eq!(p.proc_mounts(), PathBuf::from("/proc/self/mounts"));
    }

    #[test]
    fn paths_with_root_prefixes_everything() {
        let p = Paths::with_root("/fake");
        assert_eq!(p.sys_block(), PathBuf::from("/fake/sys/block"));
        assert_eq!(p.udev_data(), PathBuf::from("/fake/run/udev/data"));
        assert_eq!(p.proc_mounts(), PathBuf::from("/fake/proc/self/mounts"));
    }

    #[test]
    fn get_disks_discovers_sda_and_skips_empty_loop() {
        let (_td, paths) = fixture();
        let disks = get_disks(&paths).expect("get_disks");
        assert_eq!(disks.len(), 1, "loop0 must be filtered out");
        let sda = &disks[0];
        assert_eq!(sda.name, "sda");
        assert_eq!(sda.path, PathBuf::from("/dev/sda"));
        assert_eq!(sda.size_bytes, 2_097_152 * SECTOR_SIZE);
        assert_eq!(sda.partitions.len(), 2, "expected sda1 + sda2");
    }

    #[test]
    fn partition_metadata_pulls_from_udev_and_proc_mounts() {
        let (_td, paths) = fixture();
        let disks = get_disks(&paths).unwrap();
        let parts = &disks[0].partitions;
        let sda1 = parts.iter().find(|p| p.name == "sda1").expect("sda1");

        assert_eq!(sda1.disk, "sda");
        assert_eq!(sda1.path, PathBuf::from("/dev/sda1"));
        assert_eq!(sda1.size_bytes, 524_288 * SECTOR_SIZE);
        assert_eq!(sda1.filesystem_label.as_deref(), Some("COS_OEM"));
        assert_eq!(sda1.filesystem_type.as_deref(), Some("ext4"));
        assert_eq!(
            sda1.filesystem_uuid.as_deref(),
            Some("11111111-2222-3333-4444-555555555555")
        );
        assert_eq!(sda1.mount_point.as_deref(), Some(Path::new("/oem")));
    }

    #[test]
    fn partition_without_udev_or_mount_has_all_none() {
        let (_td, paths) = fixture();
        let disks = get_disks(&paths).unwrap();
        let sda2 = disks[0]
            .partitions
            .iter()
            .find(|p| p.name == "sda2")
            .expect("sda2");

        assert!(sda2.filesystem_label.is_none());
        assert!(sda2.filesystem_type.is_none());
        assert!(sda2.filesystem_uuid.is_none());
        assert!(sda2.mount_point.is_none());
        assert_eq!(sda2.size_bytes, 1_048_576 * SECTOR_SIZE);
    }

    #[test]
    fn find_partition_by_label_returns_match() {
        let (_td, paths) = fixture();
        let oem = find_partition_by_label(&paths, "COS_OEM")
            .expect("ok")
            .expect("some");
        assert_eq!(oem.name, "sda1");
    }

    #[test]
    fn find_partition_by_label_returns_none_when_absent() {
        let (_td, paths) = fixture();
        let res = find_partition_by_label(&paths, "DOES_NOT_EXIST").unwrap();
        assert!(res.is_none());
    }

    #[test]
    fn oem_encrypted_returns_false_for_ext4() {
        let (_td, paths) = fixture();
        let encrypted = oem_encrypted(&paths).expect("ok");
        assert!(!encrypted, "ext4 OEM must not be reported as encrypted");
    }

    #[test]
    fn oem_encrypted_returns_true_for_crypto_luks() {
        let (td, paths) = fixture();
        // Overwrite the sda1 udev record to mark it as LUKS.
        let udev = td.path().join("run/udev/data/b8:1");
        fs::write(
            &udev,
            "E:ID_FS_LABEL=COS_OEM\n\
             E:ID_FS_TYPE=crypto_LUKS\n",
        )
        .unwrap();
        assert!(oem_encrypted(&paths).expect("ok"));
    }

    #[test]
    fn oem_encrypted_false_when_no_oem_partition() {
        // Build a fixture with *only* loop0 and no COS_OEM label anywhere.
        let td = tempfile::tempdir().unwrap();
        let root = td.path();
        let sda = root.join("sys/block/sda");
        fs::create_dir_all(&sda).unwrap();
        fs::write(sda.join("size"), "100\n").unwrap();
        fs::write(sda.join("dev"), "8:0\n").unwrap();
        let paths = Paths::with_root(root);
        assert!(!oem_encrypted(&paths).unwrap());
    }

    #[test]
    fn parse_udev_record_extracts_only_e_lines() {
        let raw = "S:disk/by-label/foo\n\
                   E:ID_FS_LABEL=foo\n\
                   E:ID_FS_TYPE=ext4\n\
                   # comment\n\
                   N:sda1\n\
                   E:MALFORMED_NO_EQUALS\n\
                   E:WITH=equals=sign\n";
        let m = parse_udev_record(raw);
        assert_eq!(m.get("ID_FS_LABEL").map(String::as_str), Some("foo"));
        assert_eq!(m.get("ID_FS_TYPE").map(String::as_str), Some("ext4"));
        // Malformed entry (no '=') must be ignored, not panic.
        assert!(m.get("MALFORMED_NO_EQUALS").is_none());
        // split_once keeps everything after the first '=' as the value.
        assert_eq!(m.get("WITH").map(String::as_str), Some("equals=sign"));
    }

    #[test]
    fn decode_mount_path_handles_octal_escapes() {
        assert_eq!(decode_mount_path("/no/escapes"), "/no/escapes");
        assert_eq!(decode_mount_path("/with\\040space"), "/with space");
        assert_eq!(decode_mount_path("/tab\\011here"), "/tab\there");
        assert_eq!(decode_mount_path("/back\\134slash"), "/back\\slash");
    }

    #[test]
    fn read_mount_table_decodes_space_escape() {
        let (_td, paths) = fixture();
        let table = read_mount_table(&paths.proc_mounts()).expect("some");
        // The escaped device path must be decoded so callers can match it.
        let m = table.get("/dev/with\\040space").expect("entry stays keyed by raw device string");
        assert_eq!(m.mount_point, PathBuf::from("/mnt/spacey"));
    }

    #[test]
    fn get_disks_errors_when_sys_block_missing() {
        let td = tempfile::tempdir().unwrap();
        // No sys/block at all.
        let paths = Paths::with_root(td.path());
        let err = get_disks(&paths).expect_err("should error");
        assert!(matches!(err, Error::Io { .. }));
    }

    #[test]
    fn read_size_bytes_returns_zero_on_missing_file() {
        let td = tempfile::tempdir().unwrap();
        assert_eq!(read_size_bytes(td.path()), 0);
    }

    #[test]
    fn read_size_bytes_returns_zero_on_garbage() {
        let td = tempfile::tempdir().unwrap();
        fs::write(td.path().join("size"), "not-a-number\n").unwrap();
        assert_eq!(read_size_bytes(td.path()), 0);
    }
}
