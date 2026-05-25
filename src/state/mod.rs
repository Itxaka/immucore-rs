//! Runtime state shared across DAG steps.
//!
//! The struct itself lives in [`state`]; DAG step methods are added as
//! sub-modules implementing `impl State`.

pub mod state;
pub mod steps;

pub use state::{MountMode, State};
