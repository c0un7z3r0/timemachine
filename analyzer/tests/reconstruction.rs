// SPDX-License-Identifier: BSD-2-Clause

//! Reconstruction tests using real C++ writer output and independent
//! wire-encoded edge cases. No kernel privileges or timing sleeps.

use std::io::Cursor;
use std::path::Path;
use timemachine::{
    EpochState, EventKind, Incident, Reconstruction, Segment, TaskKey, TriggerPosition,
    TriggerVictim,
};

/// Load the actual production-writer fixture or an independently encoded case.
fn load(bytes: &[u8]) -> Incident {
    Incident::read_from(Cursor::new(bytes), bytes.len() as u64).unwrap()
}

/// Observe the arena in deterministic creation order.
fn ids(graph: &Reconstruction<'_>) -> Vec<u32> {
    graph.epochs().map(|(id, _)| id.get()).collect()
}

/// A minimal independent CRC, deliberately different from the reader backend.
fn crc32c(bytes: &[u8]) -> u32 {
    let mut crc = u32::MAX;
    for &byte in bytes {
        crc ^= u32::from(byte);
        for _ in 0..8 {
            crc = (crc >> 1) ^ if crc & 1 != 0 { 0x82f6_3b78 } else { 0 };
        }
    }
    !crc
}

/// Test-only independent little-endian event encoding; not a native cast.
fn record(time: u64, start: u64, tid: u32, tgid: u32, parent: u32, kind: u16, data: u32)
    -> [u8; 64]
{
    let mut bytes = [0; 64];
    bytes[0..8].copy_from_slice(&time.to_le_bytes());
    bytes[8..16].copy_from_slice(&start.to_le_bytes());
    bytes[24..28].copy_from_slice(&tid.to_le_bytes());
    bytes[28..32].copy_from_slice(&tgid.to_le_bytes());
    bytes[32..36].copy_from_slice(&parent.to_le_bytes());
    bytes[40..42].copy_from_slice(&kind.to_le_bytes());
    bytes[44..48].copy_from_slice(&data.to_le_bytes());
    bytes
}

/// Borrow standard framing from the first fixture, then independently encode
/// counts, sequence interval, victim, timestamps, records and checksum.
fn incident(records: &[[u8; 64]], victim: Option<TaskKey>) -> Incident {
    let golden = include_bytes!("fixtures/cpp-v1.bin");
    let mut bytes = golden[..160].to_vec();
    let count = records.len() as u64;
    let first = if count == 0 { 0u64 } else { 10u64 };
    bytes[96..104].copy_from_slice(&count.to_le_bytes());
    bytes[104..112].copy_from_slice(&0u64.to_le_bytes());
    bytes[112..120].copy_from_slice(&first.to_le_bytes());
    bytes[120..128].copy_from_slice(&(first + count).to_le_bytes());
    bytes[64..72].copy_from_slice(&35u64.to_le_bytes());
    bytes[128..146].fill(0);
    if let Some(key) = victim {
        bytes[128..136].copy_from_slice(&key.start_time_ns.to_le_bytes());
        bytes[136..140].copy_from_slice(&key.tid.to_le_bytes());
        bytes[140..144].copy_from_slice(&key.tgid.to_le_bytes());
        bytes[144..146].copy_from_slice(&2u16.to_le_bytes());
    } else {
        bytes[144..146].copy_from_slice(&1u16.to_le_bytes());
    }

    for record in records {
        bytes.extend_from_slice(record);
    }
    let checksum = crc32c(&bytes);
    bytes.extend_from_slice(b"TMACHEND");
    bytes.extend_from_slice(&checksum.to_le_bytes());
    bytes.extend_from_slice(&[0; 4]);
    load(&bytes)
}

/// Compare semantic output from the actual C++ writer, including the original
/// ingestion sequence, separate epochs across de_thread, and victim ambiguity.
fn check_cpp_reconstruction(incident: &Incident) {
    let graph = Reconstruction::build(incident).unwrap();
    let stats = graph.stats();
    assert_eq!(stats.timestamp_regressions, 2);
    assert_eq!(stats.assigned, 9);
    assert_eq!(stats.invalid, 0);
    assert_eq!(stats.unknown, 1);
    assert_eq!(stats.exec_tid_changes, 1);
    assert_eq!(stats.linked_exec_sources, 1);
    assert_eq!(stats.linked_creators, 4);
    assert_eq!(stats.unresolved_creators, 1);
    assert_eq!(ids(&graph), vec![1, 2, 3, 4, 5, 6]);

    let nodes: Vec<_> = graph.epochs().collect();
    let (root, root_node) = nodes[0];
    let (leader, old_leader) = nodes[1];
    let (child, child_node) = nodes[2];
    let (thread, old_thread) = nodes[3];
    let (exec, new_leader) = nodes[4];
    let (reused, reused_node) = nodes[5];

    assert_eq!(root_node.state(), EpochState::Open);
    assert_eq!(old_leader.key(), new_leader.key());
    assert_eq!(old_leader.state(), EpochState::ExitObserved);
    assert_eq!(old_thread.state(), EpochState::ExecTransferred);
    assert_eq!(new_leader.state(), EpochState::ExitObserved);
    assert_eq!(new_leader.exec_from(), Some(thread));
    assert_ne!(old_thread.key().start_time_ns, new_leader.key().start_time_ns);
    assert_eq!(old_thread.leader_candidate(), Some(leader));
    assert_eq!(old_thread.creator(), Some(leader));
    assert_eq!(child_node.creator(), Some(leader));
    assert_eq!(child_node.state(), EpochState::ExitObserved);
    assert_eq!(reused_node.creator(), Some(root));
    assert_eq!(reused_node.key().tid, new_leader.key().tid);
    assert_ne!(reused_node.key().start_time_ns, new_leader.key().start_time_ns);
    assert_eq!(reused_node.state(), EpochState::Open);

    let tree: Vec<_> = graph.tree().map(|entry| (entry.id, entry.depth)).collect();
    assert_eq!(
        tree,
        vec![(root, 0), (leader, 1), (child, 2), (thread, 2), (reused, 1), (exec, 0)]
    );

    let matches: Vec<_> = graph.victim_matches().collect();
    assert_eq!(graph.victim(), TriggerVictim::Identity(new_leader.key()));
    assert_eq!(matches.len(), 2);
    assert_eq!((matches[0].id, matches[0].position), (leader, TriggerPosition::AfterBoundary));
    assert_eq!((matches[1].id, matches[1].position), (exec, TriggerPosition::WithinObservations));

    // The sort never mutated the byte buffer or the ingestion segments.
    assert_eq!(incident.event_at(2).unwrap().timestamp_ns(), 230);
    assert_eq!(incident.event_at(3).unwrap().timestamp_ns(), 220);
    assert_eq!(incident.event_at(5).unwrap().segment, Segment::Pre);
    assert_eq!(incident.event_at(6).unwrap().segment, Segment::Post);
    assert_eq!(incident.event_at(6).unwrap().kind(), EventKind::Exit);
    assert_eq!(incident.event_at(6).unwrap().data(), 9);
    assert!(incident.event_at(10).is_none());
    assert!(incident.event_at(usize::MAX).is_none());
}

/// Default Cargo runs need no C++ toolchain.
#[test]
fn golden_cpp_reconstruction() {
    check_cpp_reconstruction(&load(include_bytes!("fixtures/reconstruction-v1.bin")));
}

/// Optional cross-language run against the current local C++ writer.
#[test]
#[ignore = "requires freshly generated C++ reconstruction fixture"]
fn live_cpp_reconstruction() {
    let path = std::env::var_os("TIMEMACHINE_RECONSTRUCTION_FIXTURE").expect("fixture path");
    let incident = Incident::open(Path::new(&path)).unwrap();
    check_cpp_reconstruction(&incident);
}

/// No observed earlier creator or leader: do not invent a parent, process
/// generation, birth event or physical liveness from an exit-only observation.
#[test]
fn missing_history_and_reuse() {
    let incident = incident(
        &[
            record(10, 5, 42, 42, 7, 3, 256),
            record(20, 15, 42, 42, 8, 1, 0),
            record(30, 25, 42, 42, 9, 1, 0),
            record(31, 25, 42, 42, 9, 2, 42),
            record(40, 35, 44, 99, 99, 1, 0),
        ],
        None,
    );
    let graph = Reconstruction::build(&incident).unwrap();
    let nodes: Vec<_> = graph.epochs().collect();
    assert_eq!(graph.stats().timestamp_regressions, 0);
    assert_eq!(graph.stats().replaced, 1);
    assert_eq!(nodes.len(), 4);
    assert_eq!(nodes[0].1.state(), EpochState::ExitObserved);
    assert_eq!(nodes[1].1.state(), EpochState::Superseded);
    assert_eq!(nodes[2].1.state(), EpochState::Open);
    assert_eq!(nodes[2].1.observations(), 2);
    assert_eq!(nodes[3].1.leader_candidate(), None);
    assert!(nodes.iter().all(|(_, node)| node.creator().is_none()));
    assert_eq!(graph.tree().count(), 4);
    assert_eq!(graph.victim(), TriggerVictim::NotOom);
    assert_eq!(graph.victim_matches().count(), 0);
}

/// If the former leader exit was lost, close its epoch as replaced by exec,
/// not an observed exit. Do not close an unrelated old TID in a different TGID.
#[test]
fn exec_transfer_with_missing_exit_and_wrong_group() {
    let incident = incident(
        &[
            record(10, 5, 10, 10, 1, 1, 0),
            record(12, 11, 11, 10, 10, 1, 0),
            record(15, 5, 10, 10, 1, 2, 11),
            record(20, 18, 30, 30, 1, 1, 0),
            record(25, 5, 10, 10, 1, 2, 30),
        ],
        None,
    );
    let graph = Reconstruction::build(&incident).unwrap();
    let nodes: Vec<_> = graph.epochs().collect();
    assert_eq!(nodes.len(), 5);
    assert_eq!(nodes[0].1.state(), EpochState::ReplacedByExec);
    assert_eq!(nodes[1].1.state(), EpochState::ExecTransferred);
    assert_eq!(nodes[2].1.exec_from(), Some(nodes[1].0));
    assert_eq!(nodes[2].1.state(), EpochState::ReplacedByExec);
    assert_eq!(nodes[3].1.state(), EpochState::Open);
    assert_eq!(nodes[4].1.exec_from(), None);
    assert_eq!(graph.stats().exec_tid_changes, 2);
    assert_eq!(graph.stats().linked_exec_sources, 1);
}

/// Equal timestamps retain payload order. A later birth of the same tuple
/// is kept as a separate epoch; ambiguous input must not create self-edges.
#[test]
fn same_timestamp_and_duplicate_birth() {
    let incident = incident(
        &[
            record(20, 10, 1, 1, 1, 1, 0),
            record(20, 15, 2, 2, 1, 1, 0),
            record(20, 10, 1, 1, 2, 1, 0),
        ],
        None,
    );
    let graph = Reconstruction::build(&incident).unwrap();
    let nodes: Vec<_> = graph.epochs().collect();
    assert_eq!(graph.stats().timestamp_regressions, 0);
    assert_eq!(nodes[0].1.creator(), None);
    assert_eq!(nodes[1].1.creator(), Some(nodes[0].0));
    assert_eq!(nodes[2].1.creator(), Some(nodes[1].0));
    assert_eq!(nodes[0].1.state(), EpochState::Superseded);
    assert_eq!(nodes[0].1.key(), nodes[2].1.key());
    assert_eq!(
        graph.tree().map(|entry| entry.depth).collect::<Vec<_>>(),
        vec![0, 1, 2]
    );
}

/// Invalid reconstruction identities and impossible exec semantics are
/// skipped separately from unknown types, without rejecting the wire file.
#[test]
fn invalid_records_and_empty_incident() {
    let fixture = incident(
        &[
            record(1, 1, 0, 1, 0, 1, 0),
            record(2, 0, 1, 1, 0, 1, 0),
            record(3, 1, 1, 1, 0, 2, 0),
            record(4, 1, 2, 1, 0, 2, 2),
            record(5, 1, 3, 3, 0, 0xffff, 0),
        ],
        Some(TaskKey { tid: 4, tgid: 4, start_time_ns: 0 }),
    );
    let graph = Reconstruction::build(&fixture).unwrap();
    assert_eq!(graph.stats().invalid, 4);
    assert_eq!(graph.stats().unknown, 1);
    assert_eq!(graph.epochs().len(), 0);
    assert_eq!(graph.victim(), TriggerVictim::Incomplete);

    let empty = incident(&[], Some(TaskKey { tid: 4, tgid: 4, start_time_ns: 3 }));
    let graph = Reconstruction::build(&empty).unwrap();
    assert_eq!(graph.tree().count(), 0);
    assert_eq!(graph.victim_matches().count(), 0);
}

/// A tuple match is reported even if the trigger is outside its observations.
#[test]
fn victim_time_relations() {
    let key = TaskKey { tid: 42, tgid: 42, start_time_ns: 5 };
    for (records, expected) in [
        (vec![record(40, 5, 42, 42, 1, 1, 0)], TriggerPosition::BeforeFirst),
        (vec![record(30, 5, 42, 42, 1, 1, 0)], TriggerPosition::AfterLast),
        (vec![record(35, 5, 42, 42, 1, 3, 9)], TriggerPosition::AtBoundary),
        (vec![record(30, 5, 42, 42, 1, 3, 9)], TriggerPosition::AfterBoundary),
    ] {
        let fixture = incident(&records, Some(key));
        let graph = Reconstruction::build(&fixture).unwrap();
        let candidates: Vec<_> = graph.victim_matches().collect();
        assert_eq!(candidates.len(), 1);
        assert_eq!(candidates[0].position, expected);
    }
    let fixture = incident(&[record(30, 6, 42, 42, 1, 1, 0)], Some(key));
    let graph = Reconstruction::build(&fixture).unwrap();
    assert_eq!(graph.victim_matches().count(), 0, "do not fall back to PID alone");
}

/// A deep, adversarial chain must not require recursion or a per-node Vec.
#[test]
fn deep_creator_forest() {
    let records: Vec<_> = (1..=8192u32)
        .map(|tid| record(u64::from(tid), u64::from(tid), tid, tid, tid - 1, 1, 0))
        .collect();
    let fixture = incident(&records, None);
    let graph = Reconstruction::build(&fixture).unwrap();
    assert_eq!(graph.stats().timestamp_regressions, 0);
    assert_eq!(graph.epochs().len(), records.len());
    for (index, entry) in graph.tree().enumerate() {
        assert_eq!(entry.depth, index);
        assert_eq!(entry.id.get() as usize, index + 1);
    }
    assert_eq!(graph.tree().count(), records.len());
}
