// SPDX-License-Identifier: BSD-2-Clause

//! Compatibility test against bytes emitted by the production C++ writer.

use std::io::Cursor;
use std::path::Path;
use timemachine::{CaptureEndReason, EventKind, Incident, Segment, TriggerReason, inspect, inspect_reader};

/// Assert semantic compatibility, not just common agreement on CRC.
fn check(incident: &Incident) {
    let summary = incident.summary();
    let h = summary.header();
    assert_eq!(h.incident_id, 42);
    assert_eq!(h.trigger_reason, TriggerReason::Manual);
    assert_eq!(h.capture_end_reason, CaptureEndReason::Deadline);
    assert_eq!(h.trigger_timestamp_ns, 1000);
    assert_eq!(h.accepted_at_ns, 1000);
    assert_eq!(h.deadline_ns, 2000);
    assert_eq!(h.finalized_at_ns, 2000);
    assert_eq!(h.trigger_tid, 42);
    assert_eq!(h.trigger_tgid, 42);
    assert_eq!(h.trigger_task_start_time_ns, 123);
    assert_eq!((h.pre_event_count, h.post_event_count), (2, 2));
    assert_eq!((h.first_sequence, h.end_sequence), (4096, 4100));
    assert_eq!(summary.file_size(), 432);
    assert_eq!(summary.payload_bytes(), 256);

    let events: Vec<_> = incident.events().collect();
    assert_eq!(events.len(), 4);
    for (i, event) in events.iter().enumerate() {
        assert_eq!(event.sequence, 4096 + i as u64);
        assert_eq!(event.segment, if i < 2 { Segment::Pre } else { Segment::Post });
        assert_eq!(event.start_time_ns(), 123);
        assert_eq!(event.cgroup_id(), 99);
        assert_eq!(event.parent_tid(), 7);
        assert_eq!(event.tgid(), 42);
    }
    assert_eq!(events[0].kind(), EventKind::Fork);
    assert_eq!(events[0].relative_ns(1000), 100);
    assert_eq!(events[0].comm_name(), b"fork");
    assert_eq!(events[1].kind(), EventKind::Exec);
    assert_eq!(events[1].relative_ns(1000), -100);
    assert_eq!(events[1].data(), 41);
    assert_eq!(events[2].kind(), EventKind::Exit);
    assert_eq!(events[2].relative_ns(1000), -200);
    assert_eq!(events[2].data(), 256);
    assert_eq!(events[3].kind(), EventKind::Unknown(0x1234));
    assert_eq!(events[3].tid(), 43);
    assert_eq!(events[3].cpu(), 16);
    assert_eq!(events[3].flags(), 0x55aa);
    assert_eq!(events[3].data(), 0xdeadbeef);
    assert_eq!(events[3].comm_name().len(), 16);
    assert_eq!(&events[3].comm_raw()[..2], &[0x1b, 0xff]);
}

/// Checked-in binary permits Cargo-only tests without C++ or root privileges.
#[test]
fn golden_cpp_writer_fixture() {
    let bytes = include_bytes!("fixtures/cpp-v1.bin");
    let length = bytes.len() as u64;
    let incident = Incident::read_from(Cursor::new(bytes), length).unwrap();
    let streaming = inspect_reader(Cursor::new(bytes), length).unwrap();
    assert_eq!(&streaming, incident.summary());
    check(&incident);
}

/// Regenerate via the current C++ writer to catch future protocol drift.
#[test]
#[ignore = "requires a fresh incident_fixture output path"]
fn live_cpp_writer_fixture() {
    let path = std::env::var_os("TIMEMACHINE_CPP_FIXTURE").expect("fixture path");
    let path = Path::new(&path);
    let incident = Incident::open(path).unwrap();
    assert_eq!(&inspect(path).unwrap(), incident.summary());
    check(&incident);
}
