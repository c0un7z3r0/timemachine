// SPDX-License-Identifier: BSD-2-Clause

//! Exercise the public CLI and check that output preserves safe text semantics.

use std::process::{Command, Output};

/// Run on the checked-in C++ fixture via the real compiled CLI.
fn fixture(command: &str, options: &[&str]) -> Output {
    Command::new(env!("CARGO_BIN_EXE_timemachine"))
        .arg(command)
        .arg(concat!(env!("CARGO_MANIFEST_DIR"), "/tests/fixtures/cpp-v1.bin"))
        .args(options)
        .output()
        .unwrap()
}

/// Streaming commands agree about the record count and integrity.
#[test]
fn verify_and_info() {
    let verify = fixture("verify", &[]);
    assert!(verify.status.success());
    assert!(String::from_utf8(verify.stdout).unwrap().starts_with("OK events=4 bytes=432 "));
    let info = fixture("info", &[]);
    assert!(info.status.success());
    let info = String::from_utf8(info.stdout).unwrap();
    assert!(info.contains("pre_events=2\npost_events=2"));
    assert!(info.contains("complete_kernel_history=unknown"));
}

/// Filters operate in ingestion order; a negative post delta is legitimate.
#[test]
fn timeline_filters_and_escaping() {
    let output = fixture("timeline", &["--segment", "post", "--tid", "42", "--limit", "1"]);
    assert!(output.status.success());
    let text = String::from_utf8(output.stdout).unwrap();
    assert_eq!(text.lines().count(), 2);
    assert!(text.contains("4098 post -200 800"));
    let unknown = fixture("timeline", &["--type", "unknown", "--all"]);
    assert!(unknown.status.success());
    let text = String::from_utf8(unknown.stdout).unwrap();
    assert!(text.contains("unknown(4660)"));
    assert!(text.contains("\\x1b\\xff"));
    assert!(!text.contains('\u{1b}'));
}

/// Validate argument errors and reject temporary files before opening them.
#[test]
fn invalid_arguments_and_temporary_path() {
    assert_eq!(fixture("timeline", &["--limit", "1", "--all"]).status.code(), Some(2));
    let output = Command::new(env!("CARGO_BIN_EXE_timemachine"))
        .args(["verify", "not-a-published-file.tmi.part"])
        .output()
        .unwrap();
    assert_eq!(output.status.code(), Some(1));
    assert!(String::from_utf8(output.stderr).unwrap().contains("temporary .part"));
}
