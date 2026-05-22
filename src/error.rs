//! Top-level error type for immucore.
//!
//! Mirrors the Go pattern of `LogIfError` / `LogIfErrorAndReturn` /
//! `LogIfErrorAndPanic` from the original immucore: most DAG steps log and
//! continue, the DAG itself decides via weak/strong deps whether to keep going.
//!
//! Specific subsystems define their own narrower error enums; this is the
//! catch-all surfaced to callers and the DAG executor.

use std::io;
use std::path::PathBuf;

use thiserror::Error;

/// Sentinel returned by `MountOperation::run` when the target is already
/// mounted and we are *not* in UKI mode. UKI mode intentionally re-mounts on
/// top to swap ephemeral tmpfs for the persistent backing — see
/// `op::MountOperation::run` and the Go original `pkg/op/operation.go`.
pub const ERR_ALREADY_MOUNTED: &str = "already mounted";

#[derive(Debug, Error)]
pub enum Error {
    #[error("io error at {path:?}: {source}")]
    Io {
        path: Option<PathBuf>,
        #[source]
        source: io::Error,
    },

    #[error("nix syscall failed: {0}")]
    Nix(#[from] nix::errno::Errno),

    #[error("command `{cmd}` failed: exit {status:?}: stderr={stderr} stdout={stdout}")]
    Cmd {
        cmd: String,
        status: Option<i32>,
        stderr: String,
        stdout: String,
    },

    #[error("parse error: {0}")]
    Parse(String),

    #[error("dag step `{step}` failed: {source}")]
    DagStep {
        step: String,
        #[source]
        source: Box<Error>,
    },

    #[error("dag wiring error: {0}")]
    DagWiring(String),

    #[error("already mounted: {0}")]
    AlreadyMounted(String),

    #[error("missing cmdline value: {0}")]
    MissingCmdline(String),

    #[error("unsupported boot mode: {0}")]
    UnsupportedBootMode(String),

    #[error("{0}")]
    Other(String),
}

impl Error {
    pub fn io(err: io::Error) -> Self {
        Self::Io {
            path: None,
            source: err,
        }
    }

    pub fn io_at<P: Into<PathBuf>>(path: P, err: io::Error) -> Self {
        Self::Io {
            path: Some(path.into()),
            source: err,
        }
    }

    pub fn other<S: Into<String>>(msg: S) -> Self {
        Self::Other(msg.into())
    }
}

impl From<io::Error> for Error {
    fn from(e: io::Error) -> Self {
        Self::io(e)
    }
}

impl From<String> for Error {
    fn from(s: String) -> Self {
        Self::Other(s)
    }
}

impl From<&str> for Error {
    fn from(s: &str) -> Self {
        Self::Other(s.to_string())
    }
}

pub type Result<T> = std::result::Result<T, Error>;
