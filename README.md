# immucore-rs

Rust port of [immucore](https://github.com/kairos-io/immucore) — the Kairos initramfs/dracut module that mounts the immutable root filesystem early in boot.

Status: **early bootstrap**. Not production-ready. The Go binary at `kairos-io/immucore` is still the canonical implementation.

## What it does

Runs from inside the initramfs (after `systemd-udev-settle`, before `dracut-initqueue`). Parses `/proc/cmdline` and `/run/cos/cos-layout.env`, then mounts state / oem / persistent / overlay layers and hands off to `switch_root` — or, in UKI mode, chroots into `/sysroot`.

Single binary, no daemon, no long-running process.

## Build

```bash
cargo build --release
```

Statically-linked musl build:

```bash
cargo build --release --target x86_64-unknown-linux-musl
```

## Inspect the DAG

```bash
./immucore --dry-run
```

Prints the layered operation graph it would execute, then exits.

## Layout

```
src/
├── main.rs              # entry point + boot-mode dispatch
├── lib.rs               # library root re-exports
├── cli.rs               # clap definitions
├── constants/           # op names, default RW paths, kernel drivers list
├── cmdline/             # /proc/cmdline parser (rd.immucore.*, rd.cos.* aliases)
├── env_layout/          # /run/cos/cos-layout.env parser
├── dag/                 # DAG executor (replaces spectrocloud-labs/herd)
├── state/               # State struct + DAG step methods
├── op/                  # mount/overlay/bind operations
├── boot_mode/           # live / UKI / normal detection
├── logging/             # tracing setup
├── error.rs             # error types
└── utils/               # exec wrapper, chroot, kernel modules, fstab, ghw
```

## Mapping back to Go

The Rust module names parallel the Go package layout. Op-name constants in `src/constants/` match the strings in `internal/constants/constants.go` of the Go repo so the DAG topology is identical and `--dry-run` outputs can be diff'd against the Go binary.

## License

Apache-2.0. See `LICENSE`.
