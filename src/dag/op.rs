//! Operation primitives for the immucore DAG executor.
//!
//! Mirrors the surface of the Go `spectrocloud-labs/herd` `OpState` /
//! `GraphEntry` pair, slimmed down to what immucore actually uses. Each op
//! has a unique name, a set of strong and weak dependencies, an optional
//! background flag and a single FnOnce callback.
//!
//! Strong vs weak deps:
//!  - strong: the op is skipped if any strong dep failed.
//!  - weak  : the dep only constrains ordering, never gates execution.
//!
//! These semantics match the Go side: `WithDeps` adds strong deps,
//! `WithWeakDeps` adds weak deps (which also imply ordering).

use std::time::Duration;

/// Boxed FnOnce callback that runs an op's work.
///
/// We use `FnOnce` (not `Fn`) because each op fires exactly once per DAG run,
/// and `Send + 'static` so we can hand the closure to a `std::thread::scope`
/// worker.
pub type Callback = Box<
    dyn FnOnce() -> std::result::Result<(), Box<dyn std::error::Error + Send + Sync>>
        + Send
        + 'static,
>;

/// Declarative spec for a DAG op. Built by the caller, consumed by
/// `DagBuilder::add`.
pub struct OpSpec {
    /// Unique op name. Must match the constants in `crate::constants::ops`.
    pub name: String,
    /// Strong dependencies — failure of any of these skips this op.
    pub deps: Vec<String>,
    /// Weak dependencies — ordering only, never gate execution.
    pub weak_deps: Vec<String>,
    /// Work to execute when the layer runs.
    pub callback: Callback,
    /// Fire-and-forget within its layer (we still wait for it, but failure
    /// does not propagate). Matches Go `herd.Background`.
    pub background: bool,
}

impl OpSpec {
    /// Convenience constructor for tests and ad-hoc wiring.
    pub fn new<S, F>(name: S, callback: F) -> Self
    where
        S: Into<String>,
        F: FnOnce() -> std::result::Result<(), Box<dyn std::error::Error + Send + Sync>>
            + Send
            + 'static,
    {
        Self {
            name: name.into(),
            deps: Vec::new(),
            weak_deps: Vec::new(),
            callback: Box::new(callback),
            background: false,
        }
    }

    pub fn with_deps<I, S>(mut self, deps: I) -> Self
    where
        I: IntoIterator<Item = S>,
        S: Into<String>,
    {
        self.deps.extend(deps.into_iter().map(Into::into));
        self
    }

    pub fn with_weak_deps<I, S>(mut self, deps: I) -> Self
    where
        I: IntoIterator<Item = S>,
        S: Into<String>,
    {
        self.weak_deps.extend(deps.into_iter().map(Into::into));
        self
    }

    pub fn background(mut self, background: bool) -> Self {
        self.background = background;
        self
    }
}

impl std::fmt::Debug for OpSpec {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("OpSpec")
            .field("name", &self.name)
            .field("deps", &self.deps)
            .field("weak_deps", &self.weak_deps)
            .field("background", &self.background)
            .finish_non_exhaustive()
    }
}

/// Lifecycle of an op during a DAG run.
#[derive(Debug, Clone)]
pub enum OpStatus {
    /// Not yet scheduled.
    Pending,
    /// Layer started, callback in flight.
    Running,
    /// Callback returned `Ok(())`.
    Succeeded,
    /// Callback returned `Err`; payload is the rendered error string.
    Failed(String),
    /// A strong dep failed, so this op never ran.
    Skipped,
}

impl OpStatus {
    pub fn is_failure(&self) -> bool {
        matches!(self, OpStatus::Failed(_))
    }

    pub fn is_terminal(&self) -> bool {
        matches!(
            self,
            OpStatus::Succeeded | OpStatus::Failed(_) | OpStatus::Skipped
        )
    }
}

/// Final per-op result captured by the executor.
#[derive(Debug, Clone)]
pub struct OpResult {
    pub name: String,
    pub status: OpStatus,
    pub duration: Duration,
}
