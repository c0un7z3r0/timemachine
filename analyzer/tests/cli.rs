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

/// Run reconstruction commands against the production writer's second fixture.
fn reconstruction_fixture(command: &str, options: &[&str]) -> Output {
    Command::new(env!("CARGO_BIN_EXE_timemachine"))
        .arg(command)
        .arg(concat!(
            env!("CARGO_MANIFEST_DIR"),
            "/tests/fixtures/reconstruction-v1.bin"
        ))
        .args(options)
        .output()
        .unwrap()
}

/// Filters do not change graph membership or IDs; limits constrain printing.
#[test]
fn tasks_filters_and_tree() {
    let result = reconstruction_fixture("tasks", &["--tid", "200", "--limit", "2"]);
    assert!(result.status.success());
    let text = String::from_utf8(result.stdout).unwrap();
    assert!(text.contains("epochs=6 assigned=9 unknown=1 invalid=0 timestamp_regressions=2"));
    assert!(text.contains("id=2 tid=200 tgid=200 start_ns=190 state=exit-observed"));
    assert!(text.contains("id=5 tid=200 tgid=200 start_ns=190 state=exit-observed"));
    assert!(text.contains("matching_epochs=3 shown=2"));
    assert!(!text.contains("id=6 tid=200"));

    let result = reconstruction_fixture("tree", &["--all"]);
    assert!(result.status.success());
    let text = String::from_utf8(result.stdout).unwrap();
    assert!(text.contains("depth=0 id=1"));
    assert!(text.contains("depth=2 id=3"));
    assert!(text.contains("depth=2 id=4"));
    assert!(text.contains("depth=1 id=6"));
    assert!(text.contains("depth=0 id=5"));
    assert!(text.contains("tree=observed-creator-candidates"));
}

/// Both leader epochs are returned; neither a reused PID nor an unknown
/// identity is substituted for the exact victim tuple.
#[test]
fn victim_candidates() {
    let result = reconstruction_fixture("victim", &[]);
    assert!(result.status.success());
    let text = String::from_utf8(result.stdout).unwrap();
    assert!(text.contains("victim_tid=200 victim_tgid=200 victim_start_ns=190"));
    assert!(text.contains("trigger_position=after-boundary id=2"));
    assert!(text.contains("trigger_position=within-observations id=5"));
    assert!(text.contains("exact_tuple_candidates=2 shown=2"));
    assert!(!text.contains("id=6 tid=200"));

    let manual = fixture("victim", &[]);
    assert!(manual.status.success());
    assert!(String::from_utf8(manual.stdout).unwrap().contains("victim=not-oom"));
}

/// Reject incompatible arguments without opening/processing the capture.
#[test]
fn invalid_reconstruction_arguments() {
    assert_eq!(reconstruction_fixture("tree", &["--tid", "200"]).status.code(), Some(2));
    assert_eq!(reconstruction_fixture("victim", &["--all", "--limit", "1"]).status.code(), Some(2));
    let zero = reconstruction_fixture("tasks", &["--limit", "0"]);
    assert!(zero.status.success());
    assert!(String::from_utf8(zero.stdout).unwrap().contains("matching_epochs=6 shown=0"));
}
