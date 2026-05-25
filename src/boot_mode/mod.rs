//! Boot-mode detection.
//!
//! Top-level dispatch:
//! `if is_live_media { … } else if is_uki { … } else { Normal(...) }`.
//! See `detect.rs` for the decision-rule truth-table.
//!
//! ```ignore
//! use immucore::boot_mode::{detect_from_proc, BootMode};
//!
//! match detect_from_proc()? {
//!     BootMode::LiveMedia => dag::register_live_media(...),
//!     BootMode::Uki       => dag::register_uki_boot(...),
//!     BootMode::Normal(_) => dag::register_normal_boot(...),
//! }
//! ```

pub mod detect;

pub use detect::{detect, detect_from_proc, BootMode, NormalSubmode};
pub use detect::efi_boot_from_install;
