//! fstab(5) rendering and writing.
//!
//! Ports the parts of `internal/utils/mounts.go` that deal with `fstab.Mount`
//! plus the `WriteFstab` DAG step in `pkg/state/state.go`. The Go side uses
//! the `github.com/deniswernert/go-fstab` library, whose `Mount.String()`
//! renders one line as:
//!
//! ```text
//! <spec> <file> <vfstype> <opts> <freq> <passno>
//! ```
//!
//! Fields are separated by a single space and options by commas. We replicate
//! that format exactly so /etc/fstab written by either implementation is
//! byte-for-byte identical (important: the test in `utils_test.go` at line
//! 234 pins the format as `/dev/fake /mnt/fake fakefs (opt1|opt=2),(...) 0 0`).
//!
//! If `options` is empty we emit `defaults`, matching common fstab convention.

use std::fs::OpenOptions;
use std::io::Write;
use std::path::Path;

use tracing::debug;

use crate::error::{Error, Result};

/// One line of `/etc/fstab`. Field names mirror fstab(5):
/// - `source` is the `fs_spec` (device path, UUID=…, LABEL=…, tmpfs, …).
/// - `target` is the mount point.
/// - `fstype` is the filesystem type.
/// - `options` is the comma-joined mount options (rendered as `defaults`
///   when the slice is empty).
/// - `dump` is the fs_freq field used by `dump(8)`; almost always 0.
/// - `fsck` is the fs_passno used by `fsck(8)`; 0 = skip, 1 = root, 2 = other.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct FstabEntry {
    pub source: String,
    pub target: String,
    pub fstype: String,
    pub options: Vec<String>,
    pub dump: u32,
    pub fsck: u32,
}

impl FstabEntry {
    /// Render a single line *without* a trailing newline.
    /// Matches `deniswernert/go-fstab.Mount.String()` output exactly.
    pub fn render(&self) -> String {
        let opts = if self.options.is_empty() {
            "defaults".to_string()
        } else {
            self.options.join(",")
        };
        format!(
            "{} {} {} {} {} {}",
            self.source, self.target, self.fstype, opts, self.dump, self.fsck
        )
    }
}

/// Truncate-and-write `path` with every entry on its own line. Writes one
/// trailing newline after the last entry (matches `fstab` library output).
///
/// Used by the `write-fstab` DAG step at boot finalization. After the agent
/// owning syscalls has mounted everything, this dumps the accumulated
/// entries from `State::fstabs` to `/etc/fstab` for the real init to read
/// post-switch_root.
pub fn write_fstab(path: &Path, entries: &[FstabEntry]) -> Result<()> {
    debug!(path = %path.display(), n = entries.len(), "write fstab");
    let body = render_all(entries);
    std::fs::write(path, body).map_err(|e| Error::io_at(path.to_path_buf(), e))?;
    Ok(())
}

/// Append entries to `path`, creating it if missing. Each entry is
/// newline-terminated. Used when an existing fstab on the target rootfs
/// already has entries we want to preserve (rare — most paths use
/// [`write_fstab`] from a fresh state).
pub fn append_fstab(path: &Path, entries: &[FstabEntry]) -> Result<()> {
    debug!(path = %path.display(), n = entries.len(), "append fstab");
    let body = render_all(entries);
    let mut f = OpenOptions::new()
        .create(true)
        .append(true)
        .open(path)
        .map_err(|e| Error::io_at(path.to_path_buf(), e))?;
    f.write_all(body.as_bytes())
        .map_err(|e| Error::io_at(path.to_path_buf(), e))?;
    Ok(())
}

fn render_all(entries: &[FstabEntry]) -> String {
    let mut out = String::new();
    for e in entries {
        out.push_str(&e.render());
        out.push('\n');
    }
    out
}

// ---------------------------------------------------------------------------
// tests
// ---------------------------------------------------------------------------

#[cfg(test)]
mod tests {
    use super::*;
    use std::fs;

    fn sample() -> FstabEntry {
        FstabEntry {
            source: "/dev/fake".into(),
            target: "/mnt/fake".into(),
            fstype: "fakefs".into(),
            options: vec!["option1".into(), "option=2".into()],
            dump: 0,
            fsck: 0,
        }
    }

    /// Direct port of `utils_test.go:225` "Generates the proper fstab config".
    /// The Go test allowed either ordering of the comma-separated options
    /// (because Go maps don't preserve order); our `Vec` keeps insertion
    /// order so we can assert one canonical line.
    #[test]
    fn render_matches_go_fstab_format() {
        let line = sample().render();
        assert_eq!(line, "/dev/fake /mnt/fake fakefs option1,option=2 0 0");
    }

    /// Empty options must render as `defaults`, matching fstab(5) convention
    /// and what the deniswernert library emits for a `nil` MntOps map.
    #[test]
    fn empty_options_renders_as_defaults() {
        let e = FstabEntry {
            source: "tmpfs".into(),
            target: "/run".into(),
            fstype: "tmpfs".into(),
            options: vec![],
            dump: 0,
            fsck: 0,
        };
        assert_eq!(e.render(), "tmpfs /run tmpfs defaults 0 0");
    }

    /// Non-zero dump/fsck fields are rendered verbatim.
    #[test]
    fn render_dump_fsck_fields() {
        let e = FstabEntry {
            source: "UUID=abc".into(),
            target: "/".into(),
            fstype: "ext4".into(),
            options: vec!["rw".into(), "relatime".into()],
            dump: 1,
            fsck: 2,
        };
        assert_eq!(e.render(), "UUID=abc / ext4 rw,relatime 1 2");
    }

    #[test]
    fn write_fstab_truncates_and_writes_all_entries() {
        let tmp = tempfile::NamedTempFile::new().unwrap();
        let path = tmp.path();

        // Pre-populate with garbage to prove we truncate.
        fs::write(path, "old garbage that must be wiped\n").unwrap();

        let entries = vec![sample(), {
            let mut e = sample();
            e.source = "/dev/other".into();
            e.target = "/mnt/other".into();
            e
        }];
        write_fstab(path, &entries).expect("write should succeed");

        let got = fs::read_to_string(path).unwrap();
        let want = "/dev/fake /mnt/fake fakefs option1,option=2 0 0\n\
                    /dev/other /mnt/other fakefs option1,option=2 0 0\n";
        assert_eq!(got, want);
    }

    #[test]
    fn append_fstab_preserves_existing_contents() {
        let tmp = tempfile::NamedTempFile::new().unwrap();
        let path = tmp.path();
        fs::write(path, "# existing comment\n").unwrap();

        append_fstab(path, &[sample()]).expect("append should succeed");

        let got = fs::read_to_string(path).unwrap();
        assert_eq!(
            got,
            "# existing comment\n/dev/fake /mnt/fake fakefs option1,option=2 0 0\n"
        );
    }

    #[test]
    fn append_fstab_creates_file_when_missing() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("nonexistent-fstab");
        assert!(!path.exists());

        append_fstab(&path, &[sample()]).expect("append should create file");

        let got = fs::read_to_string(&path).unwrap();
        assert_eq!(got, "/dev/fake /mnt/fake fakefs option1,option=2 0 0\n");
    }

    #[test]
    fn write_fstab_with_no_entries_yields_empty_file() {
        let tmp = tempfile::NamedTempFile::new().unwrap();
        write_fstab(tmp.path(), &[]).expect("write empty should succeed");
        let got = fs::read_to_string(tmp.path()).unwrap();
        assert_eq!(got, "");
    }
}
