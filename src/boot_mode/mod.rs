//! Boot-mode detection.
//!
//! Port of the dispatch logic in the Go `main.go` (top-level
//! `if DisableImmucore() { … } else if IsUKI() { … } else { … }` ladder) plus
//! the underlying helpers in `internal/utils/common.go` and
//! `kairos-sdk/state/state.go`. See `detect.rs` for the decision-rule
//! truth-table.
//!
//! ```ignore
//! use immucore::boot_mode::{detect_from_proc, BootMode};
//!
//! match detect_from_proc()? {
//!     BootMode::LiveMedia => dag::register_live_media(...),
//!     BootMode::Uki       => dag::register_uki(...),
//!     BootMode::Normal(_) => dag::register_normal_boot(...),
//! }
//! ```

pub mod detect;

pub use detect::{detect, detect_from_proc, BootMode, NormalSubmode};
pub use detect::efi_boot_from_install;
