//! Integration tests for `immucore --dry-run`.
//!
//! These tests build the `immucore` binary (via `assert_cmd::cargo_bin`) and
//! invoke it with different `HOST_PROC_CMDLINE` fixtures, comparing stdout
//! against golden files under `tests/fixtures/`.
//!
//! Golden files start as placeholders. When the DAG registrar wiring is
//! complete, regenerate them with:
//!
//! ```sh
//! UPDATE_GOLDEN=1 cargo test --test dry_run
//! ```
//!
//! The tests are `#[ignore]`d until the registrar is wired up. Flip the
//! attribute (or run `cargo test -- --ignored`) once goldens are real.

use assert_cmd::Command;
use std::path::PathBuf;

fn binary() -> Command {
    Command::cargo_bin("immucore").expect("immucore binary not built")
}

fn fixture(name: &str) -> PathBuf {
    let mut p = PathBuf::from(env!("CARGO_MANIFEST_DIR"));
    p.push("tests/fixtures");
    p.push(name);
    p
}

/// Compare `actual` against the contents of `tests/fixtures/<golden_path>`.
///
/// If the `UPDATE_GOLDEN` env var is set, overwrite the golden file with
/// `actual` instead of comparing. This is the escape hatch for regenerating
/// goldens after intentional DAG changes.
fn check_golden(golden_path: &str, actual: &str) {
    let p = fixture(golden_path);
    if std::env::var("UPDATE_GOLDEN").is_ok() {
        std::fs::write(&p, actual)
            .unwrap_or_else(|e| panic!("failed to write golden {:?}: {e}", p));
        return;
    }
    let expected = std::fs::read_to_string(&p)
        .unwrap_or_else(|_| panic!("missing golden file {:?} — re-run with UPDATE_GOLDEN=1", p));
    if expected != actual {
        panic!(
            "dry-run output drifted from {:?}.\n--- expected ---\n{expected}\n--- actual ---\n{actual}",
            p
        );
    }
}

#[test]
#[ignore = "enable once dag::registrar is wired and goldens are regenerated"]
fn dry_run_live_media() {
    let assert = binary()
        .arg("--dry-run")
        .env("HOST_PROC_CMDLINE", fixture("cmdline_livecd.txt"))
        .assert()
        .success();
    let stdout = String::from_utf8_lossy(&assert.get_output().stdout).into_owned();
    check_golden("golden_live_media.txt", &stdout);
}

#[test]
#[ignore = "enable once dag::registrar is wired and goldens are regenerated"]
fn dry_run_normal_active() {
    let assert = binary()
        .arg("--dry-run")
        .env("HOST_PROC_CMDLINE", fixture("cmdline_normal.txt"))
        .assert()
        .success();
    let stdout = String::from_utf8_lossy(&assert.get_output().stdout).into_owned();
    check_golden("golden_normal_active.txt", &stdout);
}

#[test]
#[ignore = "enable once dag::registrar is wired and goldens are regenerated"]
fn dry_run_uki() {
    let assert = binary()
        .arg("--dry-run")
        .env("HOST_PROC_CMDLINE", fixture("cmdline_uki.txt"))
        .assert()
        .success();
    let stdout = String::from_utf8_lossy(&assert.get_output().stdout).into_owned();
    check_golden("golden_uki.txt", &stdout);
}

#[test]
#[ignore = "enable once cli::run / version wiring is finalized"]
fn version_subcommand_emits_version() {
    let assert = binary().arg("--version").assert().success();
    let stdout = String::from_utf8_lossy(&assert.get_output().stdout).into_owned();
    assert!(
        !stdout.trim().is_empty(),
        "--version produced empty output: {stdout:?}"
    );
    // clap's default --version prints "<bin> <version>"; the version token
    // must be present and non-empty.
    let has_version_token = stdout
        .split_whitespace()
        .any(|tok| tok.chars().any(|c| c.is_ascii_digit()));
    assert!(
        has_version_token,
        "--version output lacks a version-looking token: {stdout:?}"
    );
}
