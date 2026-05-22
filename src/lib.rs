//! immucore — Kairos initramfs immutable root mounter.
//!
//! Library surface re-exports the public modules so that integration tests
//! and the binary in `src/main.rs` can share the same code path.

pub mod boot_mode;
pub mod cli;
pub mod cmdline;
pub mod constants;
pub mod dag;
pub mod env_layout;
pub mod error;
pub mod logging;
pub mod op;
pub mod state;
pub mod utils;

pub const VERSION: &str = env!("IMMUCORE_VERSION");
pub const COMMIT: &str = env!("IMMUCORE_COMMIT");
