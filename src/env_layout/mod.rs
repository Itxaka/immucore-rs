//! Parser for `/run/cos/cos-layout.env`.
//!
//! That file is written by the kairos-agent / yip `rootfs` cloud-init stage and
//! consumed in the Go original by `LoadEnvLayoutDagStep`
//! (`pkg/state/steps_shared.go`). It is a shell-style `KEY=value` /
//! `KEY="space separated list"` file with `#` comments. The set of keys we
//! understand mirrors what the Go side reads — anything else lands in
//! [`EnvLayout::raw`] so callers can still inspect it.
//!
//! Key mapping (Go → Rust struct field):
//!
//! | env key                       | field                  | meaning                                   |
//! | ----------------------------- | ---------------------- | ----------------------------------------- |
//! | `RW_PATHS`                    | `rw_paths`             | overlay (tmpfs-backed) directories        |
//! | `PERSISTENT_STATE_PATHS`      | `persistent_state_paths` | bind-mounted persistent state paths     |
//! | `PERSISTENT_STATE_BIND`       | `persistent_state_bind`| flag(s) controlling persistent state bind |
//! | `BIND_PATHS`                  | `bind_paths`           | extra bind paths (not present in Go yet)  |
//! | `CUSTOM_BIND_PATHS` / `CUSTOM_BIND_MOUNTS` | `custom_bind_paths` | user-supplied bind mounts        |
//! | `VOLUMES` / `CUSTOM_MOUNTS`   | `custom_mounts`        | `src:tgt` device→mountpoint pairs         |
//! | `OVERLAY`                     | `overlay`              | tmpfs size *or* backing block device      |
//!
//! ### `OVERLAY` syntax
//!
//! From `pkg/op/fs.go::BaseOverlay`:
//!
//! * `tmpfs:<size>` — backed by tmpfs (e.g. `tmpfs:25%`, `tmpfs:512M`).
//! * `LABEL=<name>` / `UUID=<name>` — backed by a block device, resolved later
//!   via `/dev/disk/by-label/...` or `/dev/disk/by-uuid/...`.
//! * `/dev/<something>` — raw device path (handled by the same "Block" arm).
//!
//! ### `VOLUMES` / `CUSTOM_MOUNTS` syntax
//!
//! From `pkg/state/steps_shared.go` (`addLine`) the format is **`src:tgt`**
//! pairs, space-separated. `src` is either `LABEL=<name>`, `UUID=<name>` or a
//! direct device path. Only the first colon counts (we split once) so target
//! paths with subsequent colons survive. There is **no** fstype / options
//! suffix in the Go format; the [`CustomMount`] struct exposes optional
//! `fstype` / `options` for future use and they are always populated as
//! `None` / empty by this parser.

use std::collections::HashMap;
use std::fs;
use std::path::Path;

use crate::error::{Error, Result};

/// Fully-parsed view of `/run/cos/cos-layout.env`.
#[derive(Debug, Default, Clone, PartialEq, Eq)]
pub struct EnvLayout {
    /// `OVERLAY=...`. `None` when the key is missing or empty.
    pub overlay: Option<OverlaySpec>,
    /// `RW_PATHS="..."` — directories to overlay-mount RW on top of the
    /// read-only root.
    pub rw_paths: Vec<String>,
    /// `BIND_PATHS="..."` — forward-compat alias; the upstream Go code does
    /// not currently emit this key but the schema reserves it.
    pub bind_paths: Vec<String>,
    /// `CUSTOM_BIND_PATHS="..."` or `CUSTOM_BIND_MOUNTS="..."` (legacy spelling
    /// used by the Go side). User-supplied bind mounts appended to the
    /// in-memory `BindMounts` list.
    pub custom_bind_paths: Vec<String>,
    /// `VOLUMES="..."` (legacy) or `CUSTOM_MOUNTS="..."`. Each entry is a
    /// `src:tgt` pair, see module docs.
    pub custom_mounts: Vec<CustomMount>,
    /// `PERSISTENT_STATE_PATHS="..."` — paths that bind-mount into the
    /// persistent state partition.
    pub persistent_state_paths: Vec<String>,
    /// `PERSISTENT_STATE_BIND="..."` — flag(s) controlling whether
    /// persistent state is bind-mounted (Go reads as a single string, e.g.
    /// `"true"`; we keep the space-split list for symmetry with the other
    /// fields).
    pub persistent_state_bind: Vec<String>,
    /// All key/value pairs as parsed, including the structured ones above —
    /// escape hatch for keys we have not modelled (e.g.
    /// `PERSISTENT_STATE_TARGET`).
    pub raw: HashMap<String, String>,
}

/// Variants of the `OVERLAY` value.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum OverlaySpec {
    /// `tmpfs:<size>` — the size string is forwarded verbatim to the `size=`
    /// mount option (e.g. `25%`, `512M`).
    Tmpfs { size: String },
    /// Backing block device — either `LABEL=foo`, `UUID=foo` or a raw
    /// `/dev/...` path. We preserve the raw spec; resolution to a
    /// `/dev/disk/by-label/...` path happens later in the mount layer.
    Block { device: String },
}

/// One entry in `VOLUMES` / `CUSTOM_MOUNTS`. The current on-disk format is
/// just `src:tgt`; `fstype` / `options` are reserved for future formats.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct CustomMount {
    pub source: String,
    pub target: String,
    pub fstype: Option<String>,
    pub options: Vec<String>,
}

impl EnvLayout {
    /// Build an empty layout — used as the fallback when
    /// `/run/cos/cos-layout.env` is missing (e.g. UKI dry-run, livecd).
    pub fn empty() -> Self {
        Self::default()
    }

    /// Load and parse the env file from `path`.
    pub fn from_path(path: impl AsRef<Path>) -> Result<Self> {
        let path = path.as_ref();
        let raw =
            fs::read_to_string(path).map_err(|e| Error::io_at(path.to_path_buf(), e))?;
        Self::from_str(&raw)
    }

    /// Parse the env content from a string (used by tests and by callers that
    /// already hold the file bytes in memory).
    pub fn from_str(raw: &str) -> Result<Self> {
        let map = parse_env(raw)?;

        let overlay = map.get("OVERLAY").and_then(|v| parse_overlay(v));

        let rw_paths = split_list(map.get("RW_PATHS"));
        let bind_paths = split_list(map.get("BIND_PATHS"));

        // CUSTOM_BIND_PATHS is the spec-level name; CUSTOM_BIND_MOUNTS is the
        // legacy spelling used by the Go side. If both are present we
        // concatenate so neither is silently dropped.
        let mut custom_bind_paths = split_list(map.get("CUSTOM_BIND_PATHS"));
        custom_bind_paths.extend(split_list(map.get("CUSTOM_BIND_MOUNTS")));

        // Same idea for VOLUMES (Go) vs CUSTOM_MOUNTS (spec).
        let mut custom_mount_specs = split_list(map.get("VOLUMES"));
        custom_mount_specs.extend(split_list(map.get("CUSTOM_MOUNTS")));
        let custom_mounts = custom_mount_specs
            .iter()
            .filter_map(|s| parse_custom_mount(s))
            .collect();

        let persistent_state_paths = split_list(map.get("PERSISTENT_STATE_PATHS"));
        let persistent_state_bind = split_list(map.get("PERSISTENT_STATE_BIND"));

        Ok(EnvLayout {
            overlay,
            rw_paths,
            bind_paths,
            custom_bind_paths,
            custom_mounts,
            persistent_state_paths,
            persistent_state_bind,
            raw: map,
        })
    }
}

// ---------------------------------------------------------------------------
// Low-level parsing
// ---------------------------------------------------------------------------

/// Parse the dot-env style content into a flat key→value map.
///
/// Rules (matching the godotenv subset used by the Go side):
/// * Blank lines and lines whose first non-whitespace char is `#` are ignored.
/// * `KEY=value` — value runs to end-of-line, trailing whitespace trimmed.
/// * `KEY="value"` / `KEY='value'` — quoted, may contain spaces; the closing
///   quote terminates the value. We accept an inline `#` comment after a
///   closing quote, but `#` *inside* a quoted value is literal.
/// * Unquoted values may contain `#`; everything from the first unescaped
///   `#` to end-of-line is treated as a comment. (Matches the common shell
///   convention.)
fn parse_env(raw: &str) -> Result<HashMap<String, String>> {
    let mut out = HashMap::new();

    for (lineno, line) in raw.lines().enumerate() {
        let trimmed = line.trim_start();
        if trimmed.is_empty() || trimmed.starts_with('#') {
            continue;
        }

        // Some env files use `export KEY=value`; accept it.
        let trimmed = trimmed.strip_prefix("export ").unwrap_or(trimmed);

        let Some(eq) = trimmed.find('=') else {
            return Err(Error::Parse(format!(
                "cos-layout.env line {}: missing `=`: {trimmed:?}",
                lineno + 1
            )));
        };

        let key = trimmed[..eq].trim().to_string();
        if key.is_empty() {
            return Err(Error::Parse(format!(
                "cos-layout.env line {}: empty key",
                lineno + 1
            )));
        }

        let value_raw = &trimmed[eq + 1..];
        let value = parse_value(value_raw);
        out.insert(key, value);
    }

    Ok(out)
}

/// Unquote and strip trailing comments from a single value.
fn parse_value(raw: &str) -> String {
    let raw = raw.trim_start();
    if raw.is_empty() {
        return String::new();
    }

    let first = raw.as_bytes()[0];
    if first == b'"' || first == b'\'' {
        let quote = first as char;
        // Find the matching closing quote. We don't try to honour escape
        // sequences — the upstream Go file format doesn't use them.
        if let Some(end) = raw[1..].find(quote) {
            return raw[1..1 + end].to_string();
        }
        // Unterminated quote — fall through and take the rest of the line
        // (lenient: matches godotenv's behaviour of best-effort parsing).
        return raw[1..].to_string();
    }

    // Unquoted: strip inline `#` comments and trailing whitespace.
    let cut = raw.find('#').unwrap_or(raw.len());
    raw[..cut].trim_end().to_string()
}

/// Split a space-separated list value, dropping empty entries (the Go
/// equivalent is `CleanupSlice(strings.Split(v, " "))`). Returns an empty
/// `Vec` when the input is `None` or empty/whitespace-only.
fn split_list(value: Option<&String>) -> Vec<String> {
    let Some(v) = value else {
        return Vec::new();
    };
    v.split_whitespace().map(str::to_string).collect()
}

/// Parse the value of `OVERLAY=`. Mirrors the dispatch in
/// `pkg/op/fs.go::BaseOverlay`: a `tmpfs:` prefix means tmpfs+size, anything
/// else is treated as a backing device (LABEL=/UUID=/raw path).
fn parse_overlay(raw: &str) -> Option<OverlaySpec> {
    let raw = raw.trim();
    if raw.is_empty() {
        return None;
    }
    if let Some(size) = raw.strip_prefix("tmpfs:") {
        return Some(OverlaySpec::Tmpfs {
            size: size.to_string(),
        });
    }
    Some(OverlaySpec::Block {
        device: raw.to_string(),
    })
}

/// Parse one `VOLUMES` / `CUSTOM_MOUNTS` entry.
///
/// The Go side (`steps_shared.go::addLine`) does `strings.Split(d, ":")` and
/// keeps the result only when `len == 2` — so anything that is not exactly
/// `src:tgt` is dropped. We implement the same rule but split on the *first*
/// colon so that `LABEL=FOO:/mount/with:colon` works (rare, but free).
fn parse_custom_mount(spec: &str) -> Option<CustomMount> {
    let spec = spec.trim();
    if spec.is_empty() {
        return None;
    }
    let (src, tgt) = spec.split_once(':')?;
    if src.is_empty() || tgt.is_empty() {
        return None;
    }
    Some(CustomMount {
        source: src.to_string(),
        target: tgt.to_string(),
        fstype: None,
        options: Vec::new(),
    })
}

// ---------------------------------------------------------------------------
// Tests
// ---------------------------------------------------------------------------

#[cfg(test)]
mod tests {
    use super::*;

    /// Hand-crafted env file mimicking what the yip `rootfs` stage writes —
    /// exact bytes copied from `internal/utils/utils_test.go` in the Go repo
    /// then extended with the keys not covered by that test.
    const FULL_ENV: &str = r#"
# comment line
OVERLAY="tmpfs:25%"
PERSISTENT_STATE_BIND="true"
PERSISTENT_STATE_PATHS="/home /opt /root"
RW_PATHS="/var /etc /srv"
VOLUMES="LABEL=COS_OEM:/oem LABEL=COS_PERSISTENT:/usr/local"
CUSTOM_BIND_MOUNTS="/etc/foo /etc/bar"
PERSISTENT_STATE_TARGET=/usr/local/.state
UNKNOWN_KEY=hello
"#;

    #[test]
    fn parses_full_env() {
        let layout = EnvLayout::from_str(FULL_ENV).expect("parse ok");

        assert_eq!(
            layout.overlay,
            Some(OverlaySpec::Tmpfs {
                size: "25%".to_string()
            })
        );
        assert_eq!(layout.rw_paths, vec!["/var", "/etc", "/srv"]);
        assert_eq!(
            layout.persistent_state_paths,
            vec!["/home", "/opt", "/root"]
        );
        assert_eq!(layout.persistent_state_bind, vec!["true"]);
        assert_eq!(layout.custom_bind_paths, vec!["/etc/foo", "/etc/bar"]);
        assert_eq!(
            layout.custom_mounts,
            vec![
                CustomMount {
                    source: "LABEL=COS_OEM".to_string(),
                    target: "/oem".to_string(),
                    fstype: None,
                    options: vec![],
                },
                CustomMount {
                    source: "LABEL=COS_PERSISTENT".to_string(),
                    target: "/usr/local".to_string(),
                    fstype: None,
                    options: vec![],
                },
            ]
        );

        // Escape hatch must surface unknown keys.
        assert_eq!(
            layout.raw.get("PERSISTENT_STATE_TARGET").map(String::as_str),
            Some("/usr/local/.state")
        );
        assert_eq!(
            layout.raw.get("UNKNOWN_KEY").map(String::as_str),
            Some("hello")
        );
    }

    #[test]
    fn overlay_tmpfs_variants() {
        let l = EnvLayout::from_str(r#"OVERLAY="tmpfs:512M""#).unwrap();
        assert_eq!(
            l.overlay,
            Some(OverlaySpec::Tmpfs {
                size: "512M".into()
            })
        );

        // Unquoted is also accepted.
        let l = EnvLayout::from_str("OVERLAY=tmpfs:20%").unwrap();
        assert_eq!(
            l.overlay,
            Some(OverlaySpec::Tmpfs { size: "20%".into() })
        );
    }

    #[test]
    fn overlay_block_variants() {
        for raw in [
            "OVERLAY=LABEL=COS_PERSISTENT",
            r#"OVERLAY="LABEL=COS_PERSISTENT""#,
            "OVERLAY=UUID=abcd-1234",
            "OVERLAY=/dev/sda3",
        ] {
            let l = EnvLayout::from_str(raw).unwrap();
            match l.overlay {
                Some(OverlaySpec::Block { device }) => {
                    assert!(!device.is_empty(), "device empty for {raw:?}");
                }
                other => panic!("expected Block for {raw:?}, got {other:?}"),
            }
        }
    }

    #[test]
    fn missing_overlay_is_none() {
        let l = EnvLayout::from_str("RW_PATHS=\"/var\"").unwrap();
        assert!(l.overlay.is_none());
        assert_eq!(l.rw_paths, vec!["/var"]);
    }

    #[test]
    fn empty_overlay_value_is_none() {
        let l = EnvLayout::from_str("OVERLAY=\"\"").unwrap();
        assert!(l.overlay.is_none());
    }

    #[test]
    fn custom_mounts_alt_key_and_skips_malformed() {
        let l = EnvLayout::from_str(
            r#"CUSTOM_MOUNTS="LABEL=A:/a /dev/sdb1:/b malformed-no-colon :/no-source LABEL=C:""#,
        )
        .unwrap();
        assert_eq!(
            l.custom_mounts,
            vec![
                CustomMount {
                    source: "LABEL=A".into(),
                    target: "/a".into(),
                    fstype: None,
                    options: vec![],
                },
                CustomMount {
                    source: "/dev/sdb1".into(),
                    target: "/b".into(),
                    fstype: None,
                    options: vec![],
                },
            ]
        );
    }

    #[test]
    fn comments_and_blank_lines_ignored() {
        let env = "
# top
   # indented comment

RW_PATHS=\"/var /etc\"
# trailing comment
";
        let l = EnvLayout::from_str(env).unwrap();
        assert_eq!(l.rw_paths, vec!["/var", "/etc"]);
        assert_eq!(l.raw.len(), 1);
    }

    #[test]
    fn inline_comment_on_unquoted_value() {
        let l = EnvLayout::from_str("RW_PATHS=/var # only-var").unwrap();
        assert_eq!(l.rw_paths, vec!["/var"]);
    }

    #[test]
    fn quoted_value_keeps_hash() {
        let l = EnvLayout::from_str(r#"RW_PATHS="/var /etc # not-a-comment""#).unwrap();
        assert_eq!(l.rw_paths, vec!["/var", "/etc", "#", "not-a-comment"]);
    }

    #[test]
    fn export_prefix_accepted() {
        let l = EnvLayout::from_str(r#"export RW_PATHS="/var""#).unwrap();
        assert_eq!(l.rw_paths, vec!["/var"]);
    }

    #[test]
    fn empty_yields_defaults() {
        let l = EnvLayout::empty();
        assert!(l.overlay.is_none());
        assert!(l.rw_paths.is_empty());
        assert!(l.bind_paths.is_empty());
        assert!(l.custom_bind_paths.is_empty());
        assert!(l.custom_mounts.is_empty());
        assert!(l.persistent_state_paths.is_empty());
        assert!(l.persistent_state_bind.is_empty());
        assert!(l.raw.is_empty());
    }

    #[test]
    fn missing_equals_is_error() {
        let err = EnvLayout::from_str("THIS_IS_NOT_AN_ASSIGNMENT\n").unwrap_err();
        assert!(matches!(err, Error::Parse(_)), "got {err:?}");
    }

    #[test]
    fn from_path_propagates_io_error() {
        let err =
            EnvLayout::from_path("/definitely/does/not/exist/cos-layout.env").unwrap_err();
        assert!(matches!(err, Error::Io { .. }), "got {err:?}");
    }

    #[test]
    fn from_path_reads_real_file() {
        let dir = tempfile::tempdir().unwrap();
        let p = dir.path().join("cos-layout.env");
        std::fs::write(&p, FULL_ENV).unwrap();
        let l = EnvLayout::from_path(&p).unwrap();
        assert_eq!(l.rw_paths, vec!["/var", "/etc", "/srv"]);
    }

    #[test]
    fn legacy_and_new_keys_concatenate() {
        let env = r#"
CUSTOM_BIND_PATHS="/a /b"
CUSTOM_BIND_MOUNTS="/c"
VOLUMES="LABEL=X:/x"
CUSTOM_MOUNTS="LABEL=Y:/y"
"#;
        let l = EnvLayout::from_str(env).unwrap();
        assert_eq!(l.custom_bind_paths, vec!["/a", "/b", "/c"]);
        assert_eq!(
            l.custom_mounts
                .iter()
                .map(|m| (m.source.as_str(), m.target.as_str()))
                .collect::<Vec<_>>(),
            vec![("LABEL=X", "/x"), ("LABEL=Y", "/y")]
        );
    }
}
