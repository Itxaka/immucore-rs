//! Runtime state shared across DAG steps.
//!
//! Ports `pkg/state/` from the Go original. The struct itself lives in
//! [`state`]; DAG step methods (`*DagStep` in Go) will be added by the
//! wave-3 agent as additional sub-modules (`steps`, `steps_uki`,
//! `steps_shared`) implementing `impl State`.

pub mod state;
pub mod steps;

pub use state::{MountMode, State};
