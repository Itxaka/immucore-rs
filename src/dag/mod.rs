//! Custom DAG executor replacing `spectrocloud-labs/herd`.
//!
//! Three submodules:
//!  - `op`       — `OpSpec`, `OpStatus`, `OpResult`, `Callback` types.
//!  - `graph`    — `DagBuilder` (mutable) and `Dag` (frozen + analyzable).
//!  - `executor` — layered parallel runner (`std::thread::scope` per layer).
//!
//! Wire flow mirrors the Go original: register ops with deps, call
//! `build()` to validate, `analyze()` / `render_text()` for `--dry-run`,
//! `Executor::new(dag).run()` to execute.

pub mod executor;
pub mod graph;
pub mod op;
pub mod registrar;

pub use executor::Executor;
pub use graph::{Dag, DagBuilder, EdgeKind, GraphError};
pub use op::{Callback, OpResult, OpSpec, OpStatus};
