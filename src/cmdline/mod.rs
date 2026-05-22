//! `/proc/cmdline` parser with `rd.immucore.*` / `rd.cos.*` aliasing.
//!
//! Ports the Go helpers in `internal/utils/common.go` and
//! `internal/utils/mounts.go` (`ReadCMDLineArg`, `GetHostProcCmdline`,
//! `DisableImmucore`, `IsUKI`, `RootRW`, `GetOemTimeout`, `GetOverlayBase`,
//! `GetOemLabel`, `GetTarget`, `RebootOrWait`, etc.) into a single typed
//! `Cmdline` struct.
//!
//! Behaviour notes carried over from the Go original:
//!
//! * Splits on whitespace (`strings.Fields`), preserving order (we keep a
//!   `Vec<(String, String)>` rather than a `HashMap` because the Go code
//!   uses `ReadCMDLineArg` which returns *all* matches for a key in order
//!   — most callers grab the first, but `rd.cos.mount=` / `rd.immucore.mount=`
//!   legitimately accumulate multiple values).
//! * A bare flag (no `=`) gets stored as `(key, "")`.
//! * A trailing `=` with no value gets stored as `(key, "")` — the Go
//!   `ReadCMDLineArg` collapsed empty values into a slice of one empty
//!   string; callers then ran `CleanupSlice` to filter them out. We expose
//!   `get()` returning `Some("")` for empty values; the alias-aware
//!   accessors below ignore empty strings and fall through to the legacy
//!   stanza, matching `GetOemTimeout` / `GetOverlayBase` / `GetOemLabel`
//!   precedence rules (`rd.immucore.*` wins when both are present *and
//!   non-empty*).
//! * `HOST_PROC_CMDLINE` env var overrides `/proc/cmdline`, used by the
//!   Go Ginkgo tests and ported here.

use std::env;
use std::fs;
use std::path::Path;

use crate::error::{Error, Result};

/// Environment variable that overrides the path read by [`Cmdline::from_proc`].
///
/// Matches the Go helper `internal/utils/common.go::GetHostProcCmdline`.
pub const HOST_PROC_CMDLINE_ENV: &str = "HOST_PROC_CMDLINE";

/// Default cmdline path when `HOST_PROC_CMDLINE` is unset.
pub const DEFAULT_PROC_CMDLINE: &str = "/proc/cmdline";

/// Parsed kernel cmdline with typed accessors.
#[derive(Debug, Clone, Default)]
pub struct Cmdline {
    entries: Vec<(String, String)>,
    /// Raw verbatim cmdline content; needed for substring checks like
    /// `live:LABEL`, `live:CDLABEL`, `netboot`, `COS_ACTIVE`, etc.,
    /// which the Go code does via `strings.Contains` on the full string.
    raw: String,
}

impl Cmdline {
    /// Read the kernel cmdline from `HOST_PROC_CMDLINE` (if set) or
    /// `/proc/cmdline`.
    pub fn from_proc() -> Result<Self> {
        let path = env::var(HOST_PROC_CMDLINE_ENV).unwrap_or_else(|_| DEFAULT_PROC_CMDLINE.to_string());
        Self::from_path(path)
    }

    /// Read the kernel cmdline from an arbitrary file path.
    pub fn from_path(path: impl AsRef<Path>) -> Result<Self> {
        let p = path.as_ref();
        let raw = fs::read_to_string(p).map_err(|e| Error::io_at(p.to_path_buf(), e))?;
        Ok(Self::from_str(&raw))
    }

    /// Parse a raw cmdline string (whitespace-separated key[=value] tokens).
    ///
    /// This is `pub fn` rather than `impl FromStr` because (a) it is
    /// infallible and (b) the trait name would clash with prelude
    /// `std::str::FromStr` for callers using `parse()`.
    #[allow(clippy::should_implement_trait)]
    pub fn from_str(raw: &str) -> Self {
        let mut entries = Vec::new();
        for token in raw.split_whitespace() {
            if let Some((k, v)) = token.split_once('=') {
                entries.push((k.to_string(), v.to_string()));
            } else {
                entries.push((token.to_string(), String::new()));
            }
        }
        Self {
            entries,
            raw: raw.to_string(),
        }
    }

    /// Borrow the raw cmdline string as parsed.
    pub fn raw(&self) -> &str {
        &self.raw
    }

    /// All entries in cmdline order.
    pub fn entries(&self) -> &[(String, String)] {
        &self.entries
    }

    // ---------------------------------------------------------------------
    // Generic lookup
    // ---------------------------------------------------------------------

    /// Looks up a key, automatically aliasing `rd.cos.X` <-> `rd.immucore.X`.
    ///
    /// `rd.immucore.*` is canonical: if both legacy `rd.cos.*` and the
    /// canonical `rd.immucore.*` are present and *non-empty*, the
    /// canonical one wins (mirrors `GetOemTimeout` / `GetOverlayBase` /
    /// `GetOemLabel` precedence). An empty value (e.g. `rd.cos.oemlabel=`
    /// with nothing after `=`) is treated as absent for alias resolution
    /// purposes.
    pub fn get(&self, key: &str) -> Option<&str> {
        let canonical = canonicalise_key(key);
        let legacy = legacy_key(key);

        // Try canonical first.
        let canon_val = canonical
            .as_deref()
            .and_then(|k| self.first_nonempty(k));
        if let Some(v) = canon_val {
            return Some(v);
        }

        // Fall back to the legacy alias.
        if let Some(legacy_key_str) = legacy.as_deref() {
            if let Some(v) = self.first_nonempty(legacy_key_str) {
                return Some(v);
            }
        }

        // No alias hit: return the raw lookup (which may still be Some("")).
        self.get_raw(key)
    }

    /// Lookup without alias resolution; returns the first value present
    /// (which may be the empty string for bare flags or `key=` stanzas).
    pub fn get_raw(&self, key: &str) -> Option<&str> {
        self.entries
            .iter()
            .find(|(k, _)| k == key)
            .map(|(_, v)| v.as_str())
    }

    /// All values for a given key in cmdline order, without alias
    /// resolution. Used by accessors that legitimately need every
    /// occurrence (e.g. `rd.cos.mount=` / `rd.immucore.mount=` can repeat).
    pub fn get_all_raw(&self, key: &str) -> Vec<&str> {
        self.entries
            .iter()
            .filter(|(k, _)| k == key)
            .map(|(_, v)| v.as_str())
            .collect()
    }

    /// All values for a key plus its alias, in cmdline order, with empty
    /// values filtered out. The canonical (`rd.immucore.*`) values are
    /// returned first, then the legacy (`rd.cos.*`) values.
    pub fn get_all_aliased(&self, key: &str) -> Vec<&str> {
        let canonical = canonicalise_key(key);
        let legacy = legacy_key(key);

        let mut out = Vec::new();
        if let Some(c_key) = canonical.as_deref() {
            for v in self.get_all_raw(c_key) {
                if !v.is_empty() {
                    out.push(v);
                }
            }
            if let Some(l_key) = legacy.as_deref() {
                if l_key != c_key {
                    for v in self.get_all_raw(l_key) {
                        if !v.is_empty() {
                            out.push(v);
                        }
                    }
                }
            }
        } else {
            // Neither canonical nor legacy mapping — just return raw matches.
            for v in self.get_all_raw(key) {
                if !v.is_empty() {
                    out.push(v);
                }
            }
        }
        out
    }

    /// True iff `key` (or its alias) is present, regardless of value.
    /// Mirrors `len(ReadCMDLineArg(key)) > 0` checks in the Go code.
    pub fn has(&self, key: &str) -> bool {
        if let Some(canonical) = canonicalise_key(key) {
            if self.entries.iter().any(|(k, _)| k == &canonical) {
                return true;
            }
        }
        if let Some(legacy_key_str) = legacy_key(key) {
            if self.entries.iter().any(|(k, _)| k == &legacy_key_str) {
                return true;
            }
        }
        self.entries.iter().any(|(k, _)| k == key)
    }

    /// True iff the literal substring appears anywhere in the raw cmdline.
    /// The Go `DisableImmucore` and the kairos-sdk `getNonUKIBootState`
    /// use `strings.Contains` directly on the raw cmdline for stanzas
    /// like `live:LABEL` and `COS_ACTIVE` that aren't proper `key=value`
    /// pairs.
    pub fn contains(&self, needle: &str) -> bool {
        self.raw.contains(needle)
    }

    // ---------------------------------------------------------------------
    // Boot-mode predicates
    // ---------------------------------------------------------------------

    /// True for UKI boot (`rd.immucore.uki` is canonical; no `rd.cos.uki`
    /// alias exists in the Go source — UKI was added after the rename).
    ///
    /// Mirrors `state.DetectUKIboot` + `internal/utils/common.go::IsUKI`.
    pub fn is_uki(&self) -> bool {
        self.contains("rd.immucore.uki")
    }

    /// True when immucore should be disabled (livecd, netboot, recovery
    /// squashfs, or explicit `rd.{cos,immucore}.disable`).
    ///
    /// Mirrors `internal/utils/common.go::DisableImmucore`.
    pub fn is_disabled(&self) -> bool {
        self.contains("live:LABEL")
            || self.contains("live:CDLABEL")
            || self.contains("netboot")
            || self.contains("rd.cos.disable")
            || self.contains("rd.immucore.disable")
    }

    /// True if the cmdline contains the `netboot` stanza.
    pub fn is_netboot(&self) -> bool {
        self.contains("netboot")
    }

    /// True if the cmdline indicates LiveCD boot (`live:LABEL` /
    /// `live:CDLABEL`).
    pub fn is_livecd(&self) -> bool {
        self.contains("live:LABEL") || self.contains("live:CDLABEL")
    }

    /// True if `rd.immucore.debug` is present. Intentionally no legacy
    /// `rd.cos.debug` alias — the Go side only ever consumed the canonical
    /// spelling for this flag (see `internal/utils/log.go::SetLogger`).
    pub fn is_debug(&self) -> bool {
        self.entries.iter().any(|(k, _)| k == "rd.immucore.debug")
    }

    /// True if root should be mounted read-write (`rd.cos.debugrw` or
    /// `rd.immucore.debugrw`).
    pub fn is_debug_rw(&self) -> bool {
        self.has("rd.immucore.debugrw") || self.has("rd.cos.debugrw")
    }

    /// True if `rd.immucore.rebootonfailure` is set.
    pub fn reboot_on_failure(&self) -> bool {
        self.has("rd.immucore.rebootonfailure")
    }

    /// True if `rd.immucore.securebootdisabled` is set (UKI mode only).
    pub fn secure_boot_disabled(&self) -> bool {
        self.has("rd.immucore.securebootdisabled")
    }

    // ---------------------------------------------------------------------
    // Typed value accessors
    // ---------------------------------------------------------------------

    /// Path to the root image file, from `cos-img/filename=`.
    ///
    /// Mirrors the `imgs := CleanupSlice(ReadCMDLineArg("cos-img/filename="))`
    /// dance in `internal/utils/common.go::GetTarget`.
    pub fn root_image(&self) -> Option<&str> {
        self.get_raw("cos-img/filename").filter(|s| !s.is_empty())
    }

    /// OEM partition label override (`rd.{cos,immucore}.oemlabel=`).
    pub fn oem_label(&self) -> Option<&str> {
        self.get("rd.immucore.oemlabel").filter(|s| !s.is_empty())
    }

    /// OEM mount timeout in seconds (`rd.{cos,immucore}.oemtimeout=`).
    /// Returns the raw string; callers parse it as an integer.
    /// Default in the Go code is 5 (see `GetOemTimeout`).
    pub fn oem_timeout(&self) -> Option<&str> {
        self.get("rd.immucore.oemtimeout").filter(|s| !s.is_empty())
    }

    /// OEM mount timeout, parsed as `u64`. Returns `None` on missing or
    /// unparseable value so the caller can fall back to the default 5s.
    pub fn oem_timeout_secs(&self) -> Option<u64> {
        self.oem_timeout().and_then(|s| s.parse::<u64>().ok())
    }

    /// Overlay backing config (`rd.{cos,immucore}.overlay=`), e.g.
    /// `tmpfs:20%` or `LABEL=COS_PERSISTENT`.
    pub fn overlay(&self) -> Option<&str> {
        self.get("rd.immucore.overlay").filter(|s| !s.is_empty())
    }

    /// Sysroot wait timeout (`rd.immucore.sysrootwait=`).
    pub fn sysroot_wait(&self) -> Option<&str> {
        self.get("rd.immucore.sysrootwait").filter(|s| !s.is_empty())
    }

    /// All extra custom mounts from `rd.cos.mount=` and `rd.immucore.mount=`,
    /// in cmdline order.
    pub fn custom_mounts(&self) -> Vec<&str> {
        let mut out = Vec::new();
        for v in self.get_all_raw("rd.immucore.mount") {
            if !v.is_empty() {
                out.push(v);
            }
        }
        for v in self.get_all_raw("rd.cos.mount") {
            if !v.is_empty() {
                out.push(v);
            }
        }
        out
    }

    /// Deprecated `cos.setup=` stanza. The Go code reads `cosSetup[1]`
    /// which is the second occurrence — we expose both halves here for
    /// parity but most callers should use the single-arg form.
    pub fn cos_setup(&self) -> Vec<&str> {
        self.get_all_raw("cos.setup")
    }

    /// `fsck.mode=` (default in Go is `"auto"`).
    pub fn fsck_mode(&self) -> Option<&str> {
        self.get_raw("fsck.mode").filter(|s| !s.is_empty())
    }

    /// `fsck.repair=` (default in Go is `"preen"`).
    pub fn fsck_repair(&self) -> Option<&str> {
        self.get_raw("fsck.repair").filter(|s| !s.is_empty())
    }

    // ---------------------------------------------------------------------
    // Partition-label conventions
    //
    // These are not strictly cmdline-parsed — the Go code hardcodes them
    // in `BootStateToLabelDevice` / `GetState`, but they live on the same
    // boundary (cmdline-derived boot state -> on-disk label) so we expose
    // them here for callers that want a single source of truth.
    // ---------------------------------------------------------------------

    /// Disk label for the currently-active root image device
    /// (`COS_ACTIVE` / `COS_PASSIVE` / `COS_SYSTEM`).
    pub fn state_label(&self) -> Option<&str> {
        match self.boot_state() {
            "active" => Some("COS_ACTIVE"),
            "passive" => Some("COS_PASSIVE"),
            "recovery" => Some("COS_SYSTEM"),
            _ => None,
        }
    }

    /// Disk label of the state partition (`COS_STATE` for active/passive,
    /// `COS_RECOVERY` when booting from recovery).
    pub fn persistent_label(&self) -> Option<&str> {
        match self.boot_state() {
            "active" | "passive" => Some("COS_STATE"),
            "recovery" => Some("COS_RECOVERY"),
            _ => None,
        }
    }

    /// Recovery state label (`COS_RECOVERY`).
    pub fn recovery_label(&self) -> Option<&str> {
        Some("COS_RECOVERY")
    }

    /// Boot state derived from cmdline tokens. Mirrors
    /// `kairos-sdk::state::getNonUKIBootState`:
    ///
    /// * cmdline contains `COS_ACTIVE` -> `"active"`
    /// * cmdline contains `COS_PASSIVE` -> `"passive"`
    /// * cmdline contains `COS_RECOVERY` / `COS_SYSTEM` / `recovery-mode`
    ///   -> `"recovery"`
    /// * cmdline contains `live:LABEL` / `live:CDLABEL` / `netboot`
    ///   -> `"livecd"`
    /// * otherwise `"unknown"`
    pub fn boot_state(&self) -> &'static str {
        if self.contains("COS_ACTIVE") {
            "active"
        } else if self.contains("COS_PASSIVE") {
            "passive"
        } else if self.contains("COS_RECOVERY")
            || self.contains("COS_SYSTEM")
            || self.contains("recovery-mode")
        {
            "recovery"
        } else if self.is_livecd() || self.is_netboot() {
            "livecd"
        } else {
            "unknown"
        }
    }
}

// ---------------------------------------------------------------------------
// Alias helpers
// ---------------------------------------------------------------------------

/// Returns the canonical `rd.immucore.*` form of a key, if one exists.
///
/// * `rd.immucore.X` -> `Some("rd.immucore.X")`
/// * `rd.cos.X`      -> `Some("rd.immucore.X")`
/// * anything else   -> `None`
fn canonicalise_key(key: &str) -> Option<String> {
    if key.starts_with("rd.immucore.") {
        Some(key.to_string())
    } else {
        key.strip_prefix("rd.cos.")
            .map(|rest| format!("rd.immucore.{}", rest))
    }
}

/// Returns the legacy `rd.cos.*` form of a key, if one exists.
///
/// * `rd.immucore.X` -> `Some("rd.cos.X")`
/// * `rd.cos.X`      -> `Some("rd.cos.X")` (identity — useful when the
///   caller looped over keys and doesn't know which form it has)
/// * anything else   -> `None`
fn legacy_key(key: &str) -> Option<String> {
    if let Some(rest) = key.strip_prefix("rd.immucore.") {
        Some(format!("rd.cos.{}", rest))
    } else if key.starts_with("rd.cos.") {
        Some(key.to_string())
    } else {
        None
    }
}

impl Cmdline {
    /// Looks up `key` and returns the first non-empty value, if any.
    fn first_nonempty(&self, key: &str) -> Option<&str> {
        self.entries
            .iter()
            .find(|(k, v)| k == key && !v.is_empty())
            .map(|(_, v)| v.as_str())
    }
}

// ===========================================================================
// Tests
// ===========================================================================

#[cfg(test)]
mod tests {
    use super::*;
    use std::io::Write;

    fn cmdline(s: &str) -> Cmdline {
        Cmdline::from_str(s)
    }

    #[test]
    fn parses_bare_flag_and_key_value() {
        let c = cmdline("rd.immucore.uki rd.cos.oemlabel=FAKE_LABEL empty=");
        assert!(c.has("rd.immucore.uki"));
        assert_eq!(c.get_raw("rd.cos.oemlabel"), Some("FAKE_LABEL"));
        assert_eq!(c.get_raw("empty"), Some(""));
        assert_eq!(c.get_raw("rd.immucore.uki"), Some(""));
    }

    #[test]
    fn splits_on_arbitrary_whitespace() {
        let c = cmdline("a=1\tb=2 \n c=3\r\n");
        assert_eq!(c.get_raw("a"), Some("1"));
        assert_eq!(c.get_raw("b"), Some("2"));
        assert_eq!(c.get_raw("c"), Some("3"));
        assert_eq!(c.entries().len(), 3);
    }

    #[test]
    fn preserves_order_for_repeated_keys() {
        let c = cmdline("rd.immucore.mount=LABEL=A:/a rd.immucore.mount=LABEL=B:/b");
        let all = c.get_all_raw("rd.immucore.mount");
        assert_eq!(all, vec!["LABEL=A:/a", "LABEL=B:/b"]);
    }

    #[test]
    fn alias_resolves_rd_cos_to_rd_immucore() {
        // Only the legacy form is set; canonical lookup must find it.
        let c = cmdline("rd.cos.oemlabel=COS_LABEL");
        assert_eq!(c.get("rd.immucore.oemlabel"), Some("COS_LABEL"));
        // And the high-level accessor:
        assert_eq!(c.oem_label(), Some("COS_LABEL"));
    }

    #[test]
    fn alias_resolves_rd_immucore_when_legacy_lookup() {
        // Only the canonical form is set; legacy lookup must find it via alias.
        let c = cmdline("rd.immucore.oemlabel=IMMUCORE_LABEL");
        assert_eq!(c.get("rd.cos.oemlabel"), Some("IMMUCORE_LABEL"));
    }

    #[test]
    fn alias_precedence_immucore_wins() {
        // Both present and non-empty: rd.immucore.* wins.
        let c = cmdline("rd.cos.oemlabel=COS rd.immucore.oemlabel=IMMU");
        assert_eq!(c.get("rd.immucore.oemlabel"), Some("IMMU"));
        assert_eq!(c.get("rd.cos.oemlabel"), Some("IMMU"));
        assert_eq!(c.oem_label(), Some("IMMU"));
    }

    #[test]
    fn alias_empty_value_falls_back_to_legacy() {
        // Empty canonical falls back to non-empty legacy.
        let c = cmdline("rd.immucore.oemlabel= rd.cos.oemlabel=COS_FALLBACK");
        assert_eq!(c.oem_label(), Some("COS_FALLBACK"));
    }

    #[test]
    fn is_uki_detects_canonical_only() {
        assert!(cmdline("rd.immucore.uki").is_uki());
        assert!(cmdline("foo rd.immucore.uki bar").is_uki());
        // No rd.cos.uki alias in the Go source — UKI was added after rename.
        assert!(!cmdline("rd.cos.uki").is_uki());
        assert!(!cmdline("rd.immucore.debug").is_uki());
    }

    #[test]
    fn is_disabled_matches_all_go_branches() {
        assert!(cmdline("root=live:LABEL=COS_LIVE").is_disabled());
        assert!(cmdline("root=live:CDLABEL=COS_LIVE").is_disabled());
        assert!(cmdline("netboot").is_disabled());
        assert!(cmdline("rd.cos.disable").is_disabled());
        assert!(cmdline("rd.immucore.disable").is_disabled());
        assert!(!cmdline("rd.immucore.debug").is_disabled());
    }

    #[test]
    fn is_netboot_and_livecd() {
        assert!(cmdline("netboot extra=1").is_netboot());
        assert!(!cmdline("rd.immucore.uki").is_netboot());
        assert!(cmdline("root=live:LABEL=X").is_livecd());
        assert!(cmdline("root=live:CDLABEL=X").is_livecd());
        assert!(!cmdline("netboot").is_livecd());
    }

    #[test]
    fn debug_and_rw_flags() {
        assert!(cmdline("rd.immucore.debug").is_debug());
        assert!(!cmdline("rd.cos.debug").is_debug()); // No legacy alias for debug.
        assert!(cmdline("rd.cos.debugrw").is_debug_rw());
        assert!(cmdline("rd.immucore.debugrw").is_debug_rw());
        assert!(cmdline("rd.cos.debugrw rd.immucore.debugrw").is_debug_rw());
        assert!(!cmdline("rd.immucore.debug").is_debug_rw());
    }

    #[test]
    fn reboot_on_failure_and_secure_boot_disabled() {
        assert!(cmdline("rd.immucore.rebootonfailure").reboot_on_failure());
        assert!(cmdline("rd.immucore.securebootdisabled").secure_boot_disabled());
        assert!(!cmdline("").reboot_on_failure());
    }

    #[test]
    fn root_image_extracts_filename() {
        let c = cmdline("cos-img/filename=/cOS/active.img extra=x");
        assert_eq!(c.root_image(), Some("/cOS/active.img"));
        // Empty value -> None.
        let c = cmdline("cos-img/filename=");
        assert_eq!(c.root_image(), None);
    }

    #[test]
    fn oem_timeout_parsing() {
        let c = cmdline("rd.cos.oemtimeout=100");
        assert_eq!(c.oem_timeout(), Some("100"));
        assert_eq!(c.oem_timeout_secs(), Some(100));

        let c = cmdline("rd.immucore.oemtimeout=200");
        assert_eq!(c.oem_timeout_secs(), Some(200));

        // Both present: immucore wins.
        let c = cmdline("rd.cos.oemtimeout=100 rd.immucore.oemtimeout=200");
        assert_eq!(c.oem_timeout_secs(), Some(200));

        // Unparseable -> None (caller falls back to 5).
        let c = cmdline("rd.immucore.oemtimeout=really");
        assert_eq!(c.oem_timeout_secs(), None);

        // Missing -> None.
        let c = cmdline("");
        assert_eq!(c.oem_timeout_secs(), None);
    }

    #[test]
    fn overlay_lookup() {
        assert_eq!(
            cmdline("rd.cos.overlay=tmpfs:100%").overlay(),
            Some("tmpfs:100%")
        );
        assert_eq!(
            cmdline("rd.immucore.overlay=tmpfs:200%").overlay(),
            Some("tmpfs:200%")
        );
        assert_eq!(
            cmdline("rd.cos.overlay=tmpfs:100% rd.immucore.overlay=tmpfs:200%").overlay(),
            Some("tmpfs:200%"),
        );
        assert_eq!(cmdline("rd.immucore.overlay=").overlay(), None);
        assert_eq!(cmdline("").overlay(), None);
    }

    #[test]
    fn custom_mounts_collected_from_both_aliases() {
        let c = cmdline(
            "rd.cos.mount=LABEL=A:/a rd.immucore.mount=LABEL=B:/b rd.cos.mount=LABEL=C:/c",
        );
        let mounts = c.custom_mounts();
        // rd.immucore.* listed first then rd.cos.* — both forms accepted.
        assert!(mounts.contains(&"LABEL=B:/b"));
        assert!(mounts.contains(&"LABEL=A:/a"));
        assert!(mounts.contains(&"LABEL=C:/c"));
        assert_eq!(mounts.len(), 3);
    }

    #[test]
    fn fsck_lookups() {
        let c = cmdline("fsck.mode=force fsck.repair=yes");
        assert_eq!(c.fsck_mode(), Some("force"));
        assert_eq!(c.fsck_repair(), Some("yes"));
        let c = cmdline("");
        assert_eq!(c.fsck_mode(), None);
        assert_eq!(c.fsck_repair(), None);
    }

    #[test]
    fn sysroot_wait_lookup() {
        let c = cmdline("rd.immucore.sysrootwait=30");
        assert_eq!(c.sysroot_wait(), Some("30"));
    }

    #[test]
    fn boot_state_dispatch() {
        assert_eq!(
            cmdline("root=LABEL=COS_ACTIVE foo").boot_state(),
            "active"
        );
        assert_eq!(
            cmdline("root=LABEL=COS_PASSIVE foo").boot_state(),
            "passive"
        );
        assert_eq!(
            cmdline("root=LABEL=COS_RECOVERY").boot_state(),
            "recovery"
        );
        assert_eq!(cmdline("root=LABEL=COS_SYSTEM").boot_state(), "recovery");
        assert_eq!(cmdline("recovery-mode").boot_state(), "recovery");
        assert_eq!(cmdline("netboot").boot_state(), "livecd");
        assert_eq!(cmdline("root=live:LABEL=X").boot_state(), "livecd");
        assert_eq!(cmdline("").boot_state(), "unknown");
    }

    #[test]
    fn label_helpers_track_boot_state() {
        let c = cmdline("root=LABEL=COS_ACTIVE");
        assert_eq!(c.state_label(), Some("COS_ACTIVE"));
        assert_eq!(c.persistent_label(), Some("COS_STATE"));

        let c = cmdline("root=LABEL=COS_PASSIVE");
        assert_eq!(c.state_label(), Some("COS_PASSIVE"));
        assert_eq!(c.persistent_label(), Some("COS_STATE"));

        let c = cmdline("root=LABEL=COS_RECOVERY");
        assert_eq!(c.state_label(), Some("COS_SYSTEM"));
        assert_eq!(c.persistent_label(), Some("COS_RECOVERY"));

        let c = cmdline("");
        assert_eq!(c.state_label(), None);
        assert_eq!(c.persistent_label(), None);
    }

    #[test]
    fn recovery_label_is_constant() {
        assert_eq!(cmdline("").recovery_label(), Some("COS_RECOVERY"));
    }

    #[test]
    fn from_path_reads_file() {
        let mut tf = tempfile::NamedTempFile::new().unwrap();
        writeln!(
            tf,
            "rd.immucore.uki rd.immucore.oemlabel=MY_OEM cos-img/filename=/cOS/active.img"
        )
        .unwrap();
        let c = Cmdline::from_path(tf.path()).unwrap();
        assert!(c.is_uki());
        assert_eq!(c.oem_label(), Some("MY_OEM"));
        assert_eq!(c.root_image(), Some("/cOS/active.img"));
    }

    #[test]
    fn from_path_missing_file_errors() {
        let err = Cmdline::from_path("/definitely/does/not/exist/cmdline").unwrap_err();
        assert!(matches!(err, Error::Io { .. }));
    }

    #[test]
    fn from_proc_honours_env_override() {
        let mut tf = tempfile::NamedTempFile::new().unwrap();
        writeln!(tf, "rd.immucore.uki rd.immucore.debugrw").unwrap();
        // env::set_var is process-wide; cargo's test harness runs tests on
        // a thread pool. We capture-and-restore so this test doesn't leak
        // state into siblings. If you add tests in this module that read
        // HOST_PROC_CMDLINE without setting it explicitly, make them
        // tolerant of the override or serialise them with a Mutex.
        let prev = env::var(HOST_PROC_CMDLINE_ENV).ok();
        env::set_var(HOST_PROC_CMDLINE_ENV, tf.path());
        let c = Cmdline::from_proc().unwrap();
        match prev {
            Some(v) => env::set_var(HOST_PROC_CMDLINE_ENV, v),
            None => env::remove_var(HOST_PROC_CMDLINE_ENV),
        }
        assert!(c.is_uki());
        assert!(c.is_debug_rw());
    }

    #[test]
    fn raw_and_entries_accessors() {
        let c = cmdline("a=1 b c=3");
        assert_eq!(c.raw(), "a=1 b c=3");
        assert_eq!(c.entries().len(), 3);
        assert_eq!(c.entries()[1], ("b".to_string(), String::new()));
    }

    #[test]
    fn contains_substring_check() {
        let c = cmdline("foo bar live:LABEL=COS baz");
        assert!(c.contains("live:LABEL"));
        assert!(!c.contains("live:CDLABEL"));
    }

    #[test]
    fn has_with_alias() {
        let c = cmdline("rd.cos.debugrw");
        // has() should find rd.immucore.debugrw via the alias mapping.
        assert!(c.has("rd.immucore.debugrw"));
        assert!(c.has("rd.cos.debugrw"));
    }

    #[test]
    fn canonicalise_and_legacy_helpers() {
        assert_eq!(
            canonicalise_key("rd.cos.oemlabel"),
            Some("rd.immucore.oemlabel".to_string())
        );
        assert_eq!(
            canonicalise_key("rd.immucore.oemlabel"),
            Some("rd.immucore.oemlabel".to_string())
        );
        assert_eq!(canonicalise_key("cos-img/filename"), None);

        assert_eq!(
            legacy_key("rd.immucore.oemlabel"),
            Some("rd.cos.oemlabel".to_string())
        );
        assert_eq!(
            legacy_key("rd.cos.oemlabel"),
            Some("rd.cos.oemlabel".to_string())
        );
        assert_eq!(legacy_key("cos-img/filename"), None);
    }
}
