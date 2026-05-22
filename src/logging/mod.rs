//! Logging setup for immucore-rs.
//!
//! Port of `internal/utils/log.go` from the Go original, which used zerolog
//! with a `KairosLogger` writing to both stderr and `/run/immucore`. Here we
//! use the `tracing` ecosystem:
//!
//! - `tracing_subscriber::EnvFilter` honours `RUST_LOG`, defaulting to INFO.
//! - Output goes to **stderr** (initramfs dracut hooks tee from stderr).
//! - Optionally tees to a log file when `log_file` is set.
//! - Format is either pretty (human readable, default) or JSON (closest parity
//!   with zerolog's structured output).
//!
//! Idempotency: a global `OnceLock` guards the global subscriber install so
//! repeated calls are safe (a second call returns `Ok(())` without panicking).
//! `tracing::subscriber::set_global_default` itself only succeeds once; we
//! short-circuit before reaching it on subsequent calls.

use std::fs::{File, OpenOptions};
use std::io::{self, Write};
use std::path::PathBuf;
use std::sync::{Mutex, OnceLock};

use tracing_subscriber::layer::SubscriberExt;
use tracing_subscriber::{EnvFilter, Layer, Registry};

use crate::error::{Error, Result};

/// Forwards every tracing event to the kernel ring buffer via `/dev/kmsg`.
///
/// The kernel echoes its log buffer to *every* console named on the kernel
/// cmdline (e.g. `console=ttyS0 console=tty1`), so this is the only
/// reliable way for an initramfs userspace process to land its output on a
/// serial console regardless of which `console=` line is last — systemd's
/// `StandardOutput=journal+console` only writes to `/dev/console`, which
/// userspace resolves to the LAST `console=` entry on the cmdline.
///
/// Implementation details:
/// - `tracing_subscriber::fmt::layer` writes each event in *multiple*
///   `write()` calls (level/target metadata → message → field set → newline).
///   If we forwarded each call straight to `/dev/kmsg`, every event would
///   become several separate kernel-log records — ugly and interleaved.
/// - Instead, `MakeKmsgWriter::make_writer()` returns a fresh per-event
///   `KmsgEventBuf` that accumulates the bytes in memory; on `Drop` it
///   emits exactly **one** kmsg record prefixed with `<6>immucore: ` so
///   the line shows up as a single, attributed info-level entry.
/// - If `/dev/kmsg` is missing or unwritable (e.g. running as non-root on
///   a dev host) the layer is omitted entirely — logging itself must
///   never be the thing that aborts boot.
struct KmsgWriter {
    file: Mutex<File>,
}

impl KmsgWriter {
    fn open() -> Option<Self> {
        OpenOptions::new()
            .write(true)
            .open("/dev/kmsg")
            .ok()
            .map(|f| Self { file: Mutex::new(f) })
    }

    fn emit_record(&self, payload: &[u8]) {
        // Trim trailing newlines — kmsg adds its own record boundary.
        let mut end = payload.len();
        while end > 0 && (payload[end - 1] == b'\n' || payload[end - 1] == b'\r') {
            end -= 1;
        }
        let trimmed = &payload[..end];
        if trimmed.is_empty() {
            return;
        }
        let mut f = match self.file.lock() {
            Ok(g) => g,
            Err(p) => p.into_inner(),
        };
        let mut buf = Vec::with_capacity(trimmed.len() + 16);
        buf.extend_from_slice(b"<6>immucore: ");
        buf.extend_from_slice(trimmed);
        buf.push(b'\n');
        let _ = f.write_all(&buf);
    }
}

/// Per-event accumulating buffer. Created once per `make_writer()` call;
/// flushed as a single kmsg record on `Drop`.
struct KmsgEventBuf {
    sink: &'static KmsgWriter,
    buf: Vec<u8>,
}

impl Write for KmsgEventBuf {
    fn write(&mut self, data: &[u8]) -> io::Result<usize> {
        self.buf.extend_from_slice(data);
        Ok(data.len())
    }
    fn flush(&mut self) -> io::Result<()> {
        Ok(())
    }
}

impl Drop for KmsgEventBuf {
    fn drop(&mut self) {
        if !self.buf.is_empty() {
            self.sink.emit_record(&self.buf);
        }
    }
}

/// `MakeWriter` impl that hands out one fresh `KmsgEventBuf` per event.
struct MakeKmsgWriter(&'static KmsgWriter);

impl<'a> tracing_subscriber::fmt::MakeWriter<'a> for MakeKmsgWriter {
    type Writer = KmsgEventBuf;
    fn make_writer(&'a self) -> Self::Writer {
        KmsgEventBuf {
            sink: self.0,
            buf: Vec::with_capacity(256),
        }
    }
}

// We keep the open `/dev/kmsg` handle in a `OnceLock`. None means we tried
// and the device wasn't writable; we'll just skip the layer.
static KMSG: OnceLock<Option<KmsgWriter>> = OnceLock::new();

fn kmsg_writer() -> Option<&'static KmsgWriter> {
    KMSG.get_or_init(KmsgWriter::open).as_ref()
}

/// Output format for the tracing subscriber.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum LogFormat {
    /// Human readable pretty output. Default.
    Pretty,
    /// Structured JSON output (rough parity with zerolog).
    Json,
}

impl Default for LogFormat {
    fn default() -> Self {
        Self::Pretty
    }
}

impl LogFormat {
    /// Parse a `LogFormat` from a string. Accepts `pretty` / `json`
    /// case-insensitively. Returns `None` for anything else so callers can
    /// fall back to the default.
    pub fn parse(s: &str) -> Option<Self> {
        match s.trim().to_ascii_lowercase().as_str() {
            "pretty" | "text" | "" => Some(Self::Pretty),
            "json" => Some(Self::Json),
            _ => None,
        }
    }
}

/// Configuration knobs for `init`.
#[derive(Debug, Clone)]
pub struct LoggerConfig {
    /// Output format. Defaults to `Pretty`.
    pub format: LogFormat,
    /// Default log level used when `RUST_LOG` is unset. Defaults to `INFO`.
    pub level: tracing::Level,
    /// Optional file to tee logs to in addition to stderr.
    pub log_file: Option<PathBuf>,
}

impl Default for LoggerConfig {
    fn default() -> Self {
        Self {
            format: LogFormat::Pretty,
            level: tracing::Level::INFO,
            log_file: None,
        }
    }
}

/// Guards against double-initialisation. The contained `()` is meaningless;
/// presence of the cell is the signal that init has already run.
static INIT: OnceLock<()> = OnceLock::new();

/// Initialise the global tracing subscriber with the given config.
///
/// Calling this more than once is a no-op (returns `Ok(())`) — `tracing` only
/// allows one global default subscriber per process and we never want to
/// panic in the initramfs.
pub fn init(cfg: LoggerConfig) -> Result<()> {
    if INIT.get().is_some() {
        return Ok(());
    }

    // EnvFilter from RUST_LOG, falling back to the configured default level.
    let env_filter = EnvFilter::try_from_default_env()
        .unwrap_or_else(|_| EnvFilter::new(cfg.level.to_string()));

    // Open the optional log file up front so we can surface I/O errors
    // before we install the subscriber.
    let file_writer = match cfg.log_file.as_ref() {
        Some(path) => {
            if let Some(parent) = path.parent() {
                if !parent.as_os_str().is_empty() {
                    std::fs::create_dir_all(parent)
                        .map_err(|e| Error::io_at(parent.to_path_buf(), e))?;
                }
            }
            let f = OpenOptions::new()
                .create(true)
                .append(true)
                .open(path)
                .map_err(|e| Error::io_at(path.clone(), e))?;
            Some(f)
        }
        None => None,
    };

    // Build the registry by layering: stderr layer (+ optional file layer),
    // each formatted per `cfg.format`. The format flavours differ enough in
    // their concrete types that we keep two top-level branches.
    let registry = Registry::default().with(env_filter);

    // Optional /dev/kmsg layer. In an initramfs we want every log line to
    // hit the kernel ring buffer so it gets echoed to every `console=...`
    // tty the kernel knows about (typically including the serial console
    // qemu/virsh users care about). Outside an initramfs the open will fail
    // (no perms, no kmsg on macOS, etc.) and we just skip the layer.
    let kmsg_layer = kmsg_writer().map(|w| {
        tracing_subscriber::fmt::layer()
            .with_writer(MakeKmsgWriter(w))
            .with_ansi(false)
            .with_target(true)
            .without_time()
            .boxed()
    });

    let install_result: std::result::Result<(), tracing::subscriber::SetGlobalDefaultError> =
        match cfg.format {
            LogFormat::Pretty => {
                let stderr_layer = tracing_subscriber::fmt::layer()
                    .with_writer(std::io::stderr)
                    .with_target(true)
                    .with_ansi(true)
                    .boxed();

                let file_layer = file_writer.map(|f| {
                    tracing_subscriber::fmt::layer()
                        .with_writer(std::sync::Mutex::new(f))
                        .with_target(true)
                        .with_ansi(false)
                        .boxed()
                });

                let subscriber = registry
                    .with(stderr_layer)
                    .with(file_layer)
                    .with(kmsg_layer);
                tracing::subscriber::set_global_default(subscriber)
            }
            LogFormat::Json => {
                let stderr_layer = tracing_subscriber::fmt::layer()
                    .json()
                    .with_writer(std::io::stderr)
                    .with_target(true)
                    .boxed();

                let file_layer = file_writer.map(|f| {
                    tracing_subscriber::fmt::layer()
                        .json()
                        .with_writer(std::sync::Mutex::new(f))
                        .with_target(true)
                        .boxed()
                });

                let subscriber = registry
                    .with(stderr_layer)
                    .with(file_layer)
                    .with(kmsg_layer);
                tracing::subscriber::set_global_default(subscriber)
            }
        };

    match install_result {
        Ok(()) => {
            // Mark as initialised so a future call is a cheap no-op.
            let _ = INIT.set(());
            Ok(())
        }
        Err(_) => {
            // Some other code in this process beat us to installing a
            // subscriber. Treat that as success and remember it so we won't
            // try again.
            let _ = INIT.set(());
            Ok(())
        }
    }
}

/// Initialise from environment variables.
///
/// - `RUST_LOG`: standard env-filter directive (honoured automatically).
/// - `IMMUCORE_LOG_FORMAT`: `pretty` (default) or `json`.
/// - `IMMUCORE_LOG_FILE`: optional path to tee logs to.
pub fn init_from_env() -> Result<()> {
    let format = std::env::var("IMMUCORE_LOG_FORMAT")
        .ok()
        .and_then(|s| LogFormat::parse(&s))
        .unwrap_or_default();

    let log_file = std::env::var("IMMUCORE_LOG_FILE")
        .ok()
        .filter(|s| !s.is_empty())
        .map(PathBuf::from);

    init(LoggerConfig {
        format,
        level: tracing::Level::INFO,
        log_file,
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn init_succeeds_and_is_idempotent() {
        // First call: should install successfully (or quietly succeed if some
        // other test in this binary already installed a subscriber).
        init(LoggerConfig::default()).expect("first init should succeed");

        // Second call: must not panic and must return Ok.
        init(LoggerConfig::default()).expect("second init should be a no-op");

        // Third call with a different config: still must not panic.
        init(LoggerConfig {
            format: LogFormat::Json,
            level: tracing::Level::DEBUG,
            log_file: None,
        })
        .expect("third init with different config should be a no-op");
    }

    #[test]
    fn log_format_parse() {
        assert_eq!(LogFormat::parse("pretty"), Some(LogFormat::Pretty));
        assert_eq!(LogFormat::parse("PRETTY"), Some(LogFormat::Pretty));
        assert_eq!(LogFormat::parse("json"), Some(LogFormat::Json));
        assert_eq!(LogFormat::parse("JSON"), Some(LogFormat::Json));
        assert_eq!(LogFormat::parse(""), Some(LogFormat::Pretty));
        assert_eq!(LogFormat::parse("bogus"), None);
    }

    #[test]
    fn default_config_is_info_pretty_no_file() {
        let cfg = LoggerConfig::default();
        assert_eq!(cfg.format, LogFormat::Pretty);
        assert_eq!(cfg.level, tracing::Level::INFO);
        assert!(cfg.log_file.is_none());
    }
}
