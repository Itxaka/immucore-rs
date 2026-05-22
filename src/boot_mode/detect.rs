//! Boot-mode detection.
//!
//! Direct port of the dispatch logic at the top of the Go `main.go`, plus the
//! helpers in `internal/utils/common.go` (`DisableImmucore`, `IsUKI`) and the
//! `BootState` enum from `kairos-io/kairos-sdk/state/state.go`
//! (`detectBoot` / `DetectUKIboot` / `getNonUKIBootState`).
//!
//! The Go side is pure substring matching over the raw `/proc/cmdline` —
//! no key/value parsing, no quoting awareness. We mirror that exactly so the
//! Rust and Go binaries make the same dispatch decision for any given
//! cmdline.
//!
//! ## Decision rules (pseudo-truth-table)
//!
//! Cmdline contains any of:                                  → BootMode
//! ----------------------------------------------------------------------
//! `rd.immucore.disable`                                     → LiveMedia
//! `rd.cos.disable`                                          → LiveMedia
//! `netboot`                                                 → LiveMedia
//! `live:LABEL`                                              → LiveMedia
//! `live:CDLABEL`                                            → LiveMedia
//! (none of the above) AND `rd.immucore.uki`                 → Uki
//! (none of the above) AND `COS_ACTIVE`                      → Normal(Active)
//! (none of the above) AND `COS_PASSIVE`                     → Normal(Passive)
//! (none of the above) AND
//!   (`COS_RECOVERY` | `COS_SYSTEM` | `recovery-mode`)       → Normal(Recovery)
//! (none of the above)                                       → Normal(Unknown)
//!
//! `AutoReset` is reachable only via the UEFI `LoaderEntrySelected` efivar
//! inspection in the Go SDK (`getUKIBootState`); pure-cmdline detection
//! cannot produce it, so `detect()` never returns `Normal(AutoReset)`.
//! We keep the variant for parity with the SDK's `Boot` enum so callers
//! that read the efivar themselves can construct it.
//!
//! Precedence note: LiveMedia is checked first, matching the Go `main.go`
//! `if utils.DisableImmucore() { … } else if utils.IsUKI() { … } else { … }`
//! ladder. A cmdline containing both `rd.cos.disable` and `rd.immucore.uki`
//! resolves to LiveMedia.

use crate::cmdline::Cmdline;
use crate::error::Result;

/// Top-level boot mode selected by the dispatch in `main.go`.
///
/// Each variant maps to one DAG registrar:
/// - `LiveMedia` → `RegisterLiveMedia`
/// - `Uki`       → `RegisterUKI`
/// - `Normal`    → `RegisterNormalBoot`
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum BootMode {
    /// `rd.cos.disable` / `rd.immucore.disable` / netboot / livecd — minimal DAG.
    LiveMedia,
    /// `rd.immucore.uki` — UKI binary boot.
    Uki,
    /// Standard A/B boot (active/passive/recovery).
    Normal(NormalSubmode),
}

/// Sub-mode within `BootMode::Normal`, mirroring `kairos-sdk/state.Boot`.
///
/// `Unknown` is the default when nothing in the cmdline picks a slot — the
/// Go SDK returns it from `getNonUKIBootState` and `detectBoot` whenever the
/// cmdline lacks `COS_*` labels. The dispatch in `main.go` doesn't care about
/// the sub-mode (it just calls `RegisterNormalBoot`), but downstream DAG
/// steps consult `Runtime.BootState` to pick mount labels.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum NormalSubmode {
    Active,
    Passive,
    Recovery,
    /// Only reachable via UEFI `LoaderEntrySelected` (UKI mode in the Go SDK).
    /// Kept for parity with `kairos-sdk/state`; `detect()` never returns it.
    AutoReset,
    Unknown,
}

/// Minimal trait we need from `Cmdline`. The `cmdline` module is still a
/// stub (wave-1 hasn't filled it in yet) — this trait pins down the only
/// surface boot-mode detection actually uses, so wave-1 can implement it on
/// whatever struct it ends up with without touching this file.
///
/// The Go detection is pure substring search, so this is too.
pub trait CmdlineRaw {
    /// Return the raw `/proc/cmdline` content as parsed.
    fn raw(&self) -> &str;
}

// Auto-impl for any type with a `raw_str()` or `as_str()` accessor would be
// nice, but Rust forbids blanket impls without a marker. Instead we provide
// a concrete impl on the canonical `Cmdline` struct via an inherent helper
// `raw()`. If wave-1's `Cmdline` ends up shaped differently the impl below
// is the only spot that needs adjusting.
impl CmdlineRaw for Cmdline {
    fn raw(&self) -> &str {
        // `Cmdline` is currently a stub. Wave-1 must expose either a
        // `raw: String` field or a `raw(&self) -> &str` method. We forward to
        // the method form here; if wave-1 picks a different name, update
        // this single line.
        Cmdline::raw(self)
    }
}

/// Top-level entry point. Mirrors the `if DisableImmucore { … } else if
/// IsUKI { … } else { … }` ladder in `main.go`.
pub fn detect(cmdline: &Cmdline) -> BootMode {
    if is_live_media(cmdline) {
        return BootMode::LiveMedia;
    }
    if is_uki_from_cmdline(cmdline) {
        return BootMode::Uki;
    }
    BootMode::Normal(normal_submode(cmdline))
}

/// Convenience: read `/proc/cmdline` (honouring `HOST_PROC_CMDLINE` for
/// tests, mirroring `GetHostProcCmdline` in the Go side) and detect.
pub fn detect_from_proc() -> Result<BootMode> {
    let cmdline = Cmdline::from_proc()?;
    Ok(detect(&cmdline))
}

/// `IsUKI()` from `internal/utils/common.go`, which delegates to
/// `state.DetectUKIboot` in kairos-sdk:
///
/// ```go
/// func DetectUKIboot(cmdline string) bool {
///     return strings.Contains(cmdline, "rd.immucore.uki")
/// }
/// ```
pub fn is_uki_from_cmdline(cmdline: &Cmdline) -> bool {
    cmdline.raw().contains("rd.immucore.uki")
}

/// `DisableImmucore()` from `internal/utils/common.go`:
///
/// ```go
/// return strings.Contains(cmdlineS, "live:LABEL") ||
///     strings.Contains(cmdlineS, "live:CDLABEL") ||
///     strings.Contains(cmdlineS, "netboot") ||
///     strings.Contains(cmdlineS, "rd.cos.disable") ||
///     strings.Contains(cmdlineS, "rd.immucore.disable")
/// ```
pub fn is_live_media(cmdline: &Cmdline) -> bool {
    let raw = cmdline.raw();
    raw.contains("live:LABEL")
        || raw.contains("live:CDLABEL")
        || raw.contains("netboot")
        || raw.contains("rd.cos.disable")
        || raw.contains("rd.immucore.disable")
}

/// Convenience alias matching the Go helper name. `rd.cos.disable` and
/// `rd.immucore.disable` are equivalent — both flag the immucore-disable
/// path. Distinct from `is_live_media` only in intent; same predicate.
pub fn is_immucore_disabled(cmdline: &Cmdline) -> bool {
    is_live_media(cmdline)
}

/// Cmdline-only sub-mode classification, mirroring
/// `getNonUKIBootState` in kairos-sdk (`state/state.go`):
///
/// ```go
/// switch {
/// case strings.Contains(cmdline, "COS_ACTIVE"):   return Active
/// case strings.Contains(cmdline, "COS_PASSIVE"):  return Passive
/// case strings.Contains(cmdline, "COS_RECOVERY"),
///      strings.Contains(cmdline, "COS_SYSTEM"),
///      strings.Contains(cmdline, "recovery-mode"): return Recovery
/// case strings.Contains(cmdline, "live:LABEL"),
///      strings.Contains(cmdline, "live:CDLABEL"),
///      strings.Contains(cmdline, "netboot"):       return LiveCD
/// default: return Unknown
/// }
/// ```
///
/// The `LiveCD` branch is unreachable here — `detect()` short-circuits
/// to `BootMode::LiveMedia` before we get called — but we preserve the
/// ordering for diff-clarity against the Go original.
fn normal_submode(cmdline: &Cmdline) -> NormalSubmode {
    let raw = cmdline.raw();
    if raw.contains("COS_ACTIVE") {
        NormalSubmode::Active
    } else if raw.contains("COS_PASSIVE") {
        NormalSubmode::Passive
    } else if raw.contains("COS_RECOVERY")
        || raw.contains("COS_SYSTEM")
        || raw.contains("recovery-mode")
    {
        NormalSubmode::Recovery
    } else {
        // Go default → `Unknown`. `getNonUKIBootState` also returns LiveCD on
        // live:LABEL / netboot, but those flags are intercepted by
        // `is_live_media` earlier in `detect()` so we never reach them.
        NormalSubmode::Unknown
    }
}

/// Default path to the `LoaderDevicePartUUID` EFI variable.
///
/// This variable is set by the boot loader (typically systemd-boot) when
/// the boot was performed from a DISK (i.e. an installed system). It is
/// absent or empty when booting from a CD, netboot, or other volatile
/// media. The variable is also volatile so it disappears across reboots.
///
/// GUID `4a67b082-0a4c-41cf-b6c7-440b29bb8c4f` is the systemd boot loader
/// interface vendor GUID.
pub const LOADER_DEVICE_PARTUUID_PATH: &str =
    "/sys/firmware/efi/efivars/LoaderDevicePartUUID-4a67b082-0a4c-41cf-b6c7-440b29bb8c4f";

/// True if we booted from an installed system rather than removable media.
///
/// Mirrors `kairos-sdk/state.EfiBootFromInstall`. Returns `false` (rather
/// than `Err`) on read errors so callers can use the result directly to
/// gate optional behavior without `?`-handling — matches Go semantics.
pub fn efi_boot_from_install() -> bool {
    efi_boot_from_install_at(LOADER_DEVICE_PARTUUID_PATH.as_ref())
}

/// Same as [`efi_boot_from_install`] but reads from an explicit path —
/// used by tests with a fake efivars tree.
pub fn efi_boot_from_install_at(path: &std::path::Path) -> bool {
    match std::fs::read(path) {
        Ok(b) => {
            // EFI variable files have a 4-byte attribute prefix; the
            // "is it present and non-empty" check is whether there is any
            // payload after the prefix. Go reads the entire file and
            // checks non-empty — we mirror that behavior (the 4-byte
            // prefix counts as "non-empty" content too, but in practice
            // a successfully-written variable will have body bytes too).
            !b.is_empty()
        }
        Err(_) => false,
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn cmdline(s: &str) -> Cmdline {
        Cmdline::from_str(s)
    }

    // ---------- LiveMedia ----------

    #[test]
    fn live_media_rd_cos_disable() {
        assert_eq!(detect(&cmdline("rd.cos.disable")), BootMode::LiveMedia);
    }

    #[test]
    fn live_media_rd_immucore_disable() {
        assert_eq!(
            detect(&cmdline("foo rd.immucore.disable bar")),
            BootMode::LiveMedia
        );
    }

    #[test]
    fn live_media_netboot() {
        assert_eq!(detect(&cmdline("netboot")), BootMode::LiveMedia);
    }

    #[test]
    fn live_media_live_label() {
        assert_eq!(
            detect(&cmdline("root=live:LABEL=COS_LIVE")),
            BootMode::LiveMedia
        );
    }

    #[test]
    fn live_media_live_cdlabel() {
        assert_eq!(
            detect(&cmdline("root=live:CDLABEL=COS_LIVE")),
            BootMode::LiveMedia
        );
    }

    #[test]
    fn live_media_alias_equivalence() {
        // `rd.cos.disable` and `rd.immucore.disable` must both → LiveMedia
        // (and `is_immucore_disabled` must match `is_live_media`).
        let cos = cmdline("rd.cos.disable");
        let imm = cmdline("rd.immucore.disable");
        assert_eq!(detect(&cos), BootMode::LiveMedia);
        assert_eq!(detect(&imm), BootMode::LiveMedia);
        assert!(is_immucore_disabled(&cos));
        assert!(is_immucore_disabled(&imm));
    }

    // ---------- UKI ----------

    #[test]
    fn uki_basic() {
        assert_eq!(detect(&cmdline("rd.immucore.uki")), BootMode::Uki);
    }

    #[test]
    fn uki_with_value() {
        // The Go side uses `strings.Contains(cmdline, "rd.immucore.uki")`,
        // so `rd.immucore.uki=1` also matches.
        assert_eq!(detect(&cmdline("rd.immucore.uki=1")), BootMode::Uki);
    }

    #[test]
    fn uki_helper_alone() {
        assert!(is_uki_from_cmdline(&cmdline("rd.immucore.uki")));
        assert!(!is_uki_from_cmdline(&cmdline("root=/dev/sda1")));
    }

    // ---------- LiveMedia precedence over UKI ----------

    #[test]
    fn live_media_wins_over_uki() {
        // Mirrors the `if … else if …` ladder in main.go.
        let c = cmdline("rd.immucore.uki rd.cos.disable");
        assert_eq!(detect(&c), BootMode::LiveMedia);
    }

    // ---------- Normal sub-modes ----------

    #[test]
    fn normal_active() {
        assert_eq!(
            detect(&cmdline("root=LABEL=COS_ACTIVE cos-img/filename=/cOS/active.img")),
            BootMode::Normal(NormalSubmode::Active)
        );
    }

    #[test]
    fn normal_passive() {
        assert_eq!(
            detect(&cmdline("root=LABEL=COS_PASSIVE cos-img/filename=/cOS/passive.img")),
            BootMode::Normal(NormalSubmode::Passive)
        );
    }

    #[test]
    fn normal_recovery_by_label() {
        assert_eq!(
            detect(&cmdline("root=LABEL=COS_RECOVERY")),
            BootMode::Normal(NormalSubmode::Recovery)
        );
    }

    #[test]
    fn normal_recovery_by_cos_system() {
        assert_eq!(
            detect(&cmdline("root=LABEL=COS_SYSTEM")),
            BootMode::Normal(NormalSubmode::Recovery)
        );
    }

    #[test]
    fn normal_recovery_by_keyword() {
        assert_eq!(
            detect(&cmdline("recovery-mode")),
            BootMode::Normal(NormalSubmode::Recovery)
        );
    }

    #[test]
    fn normal_default_unknown() {
        // No COS_*/recovery hint, no disable/uki → Normal(Unknown).
        // This matches the Go SDK's `getNonUKIBootState` default.
        assert_eq!(
            detect(&cmdline("quiet splash")),
            BootMode::Normal(NormalSubmode::Unknown)
        );
    }

    #[test]
    fn normal_empty_cmdline() {
        assert_eq!(
            detect(&cmdline("")),
            BootMode::Normal(NormalSubmode::Unknown)
        );
    }

    // ---------- Precedence within Normal sub-modes ----------

    #[test]
    fn normal_active_wins_over_recovery() {
        // Matches the switch-case ordering in `getNonUKIBootState`:
        // Active is checked before Recovery, so both substrings → Active.
        assert_eq!(
            detect(&cmdline("COS_ACTIVE COS_RECOVERY")),
            BootMode::Normal(NormalSubmode::Active)
        );
    }

    // ---------- EfiBootFromInstall ----------

    #[test]
    fn efi_boot_from_install_returns_false_on_missing_file() {
        let p = std::path::PathBuf::from(format!(
            "/tmp/nonexistent-efivar-{}",
            std::process::id()
        ));
        // Just to be safe in case a previous test left the file around.
        let _ = std::fs::remove_file(&p);
        assert!(!efi_boot_from_install_at(&p));
    }

    #[test]
    fn efi_boot_from_install_returns_true_on_non_empty_file() {
        use std::io::Write;
        let mut tf = tempfile::NamedTempFile::new().expect("create tempfile");
        tf.write_all(b"\x07\x00\x00\x00some-partuuid-bytes")
            .expect("write tempfile");
        tf.flush().expect("flush tempfile");
        assert!(efi_boot_from_install_at(tf.path()));
    }

    #[test]
    fn efi_boot_from_install_returns_false_on_empty_file() {
        let tf = tempfile::NamedTempFile::new().expect("create tempfile");
        // File exists but is zero bytes.
        assert!(!efi_boot_from_install_at(tf.path()));
    }
}
