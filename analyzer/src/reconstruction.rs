// SPDX-License-Identifier: BSD-2-Clause

//! Evidence-based task epochs and creator forest for one validated incident.
//!
//! The v1 stream is lossy and has no process-table snapshot. A candidate link
//! is never presented as proof of a physical task identity or live state.
//! Original bytes, sequence numbers and ingestion segments remain unchanged.

use crate::{EventKind, EventRef, Incident, TriggerReason};
use std::collections::{HashMap, TryReserveError};
use std::fmt;
use std::num::NonZeroU32;

/// The full observed identity tuple, scoped to this incident's boot.
///
/// A non-leader exec may inherit the leader's TID and start_time. Therefore
/// identical keys can belong to distinct observation epochs, not necessarily
/// the same physical task_struct. Zero identifiers/start time are not linked.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub struct TaskKey {
    /// Kernel task creation timestamp as observed at the hook.
    pub start_time_ns: u64,
    /// Kernel task ID (not namespace-translated).
    pub tid: u32,
    /// Kernel thread-group ID.
    pub tgid: u32,
}

impl TaskKey {
    /// Build an identity only if all three components are available.
    fn new(tid: u32, tgid: u32, start_time_ns: u64) -> Option<Self> {
        (tid != 0 && tgid != 0 && start_time_ns != 0).then_some(Self {
            start_time_ns,
            tid,
            tgid,
        })
    }

    /// A leader observation identifies a TGID slot, not the group lifetime.
    pub fn is_leader(self) -> bool {
        self.tid == self.tgid
    }
}

/// One-based, incident-local dense arena index.
///
/// NonZeroU32 permits Option<TaskId> to occupy four bytes without a sentinel
/// exposed to callers. At most one node per bounded input record is created.
#[repr(transparent)]
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub struct TaskId(NonZeroU32);

/// The arena links use the NonZeroU32 niche rather than a separate tag.
const _: () = assert!(std::mem::size_of::<Option<TaskId>>() == 4);

impl TaskId {
    /// Construct from an existing or next arena index, bounded by disk v1.
    fn from_index(index: usize) -> Self {
        let id = u32::try_from(index + 1).expect("v1 task count fits u32");
        Self(NonZeroU32::new(id).expect("one-based index"))
    }

    /// Numeric ID for diagnostics; never persistent across analyses.
    pub fn get(self) -> u32 {
        self.0.get()
    }

    /// Convert to a zero-based arena offset.
    fn index(self) -> usize {
        self.get() as usize - 1
    }
}

impl fmt::Display for TaskId {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "{}", self.get())
    }
}

/// Why an observation epoch stopped receiving records.
///
/// Open means only that no closing observation was assigned. None of the
/// inferred transitions constitutes an observed sched_process_exit.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum EpochState {
    /// No exit or replacement observed for this epoch.
    Open,
    /// Explicit exit record for this identity.
    ExitObserved,
    /// Another observed incarnation/birth took this TID.
    Superseded,
    /// An exec with a different old_tid took the leader's identity.
    ReplacedByExec,
    /// Candidate old TID of a non-leader exec; not an observed exit.
    ExecTransferred,
}

impl fmt::Display for EpochState {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(match self {
            Self::Open => "open",
            Self::ExitObserved => "exit-observed",
            Self::Superseded => "superseded",
            Self::ReplacedByExec => "replaced-by-exec",
            Self::ExecTransferred => "exec-transferred",
        })
    }
}

/// One observed epoch of a TID, backed by indices into the verified payload.
///
/// Fields are read-only to callers. No command strings, raw record copies
/// or per-node heap allocations. First/last refer to reconstruction order.
#[derive(Debug)]
pub struct TaskEpoch {
    key: TaskKey,
    // These are payload offsets in units of records, not sequence numbers.
    first: u32,
    last: u32,
    boundary: Option<u32>,
    observations: u32,
    state: EpochState,
    // Evidence links are incident-local and may be absent.
    creator: Option<TaskId>,
    leader: Option<TaskId>,
    exec_from: Option<TaskId>,
    // Intrusive, append-only adjacency stores no per-node allocation.
    first_child: Option<TaskId>,
    last_child: Option<TaskId>,
    next_sibling: Option<TaskId>,
}

impl TaskEpoch {
    /// Full observed identity; multiple epochs can have the same key.
    pub fn key(&self) -> TaskKey {
        self.key
    }

    /// Number of assigned process records (not number of all kernel events).
    pub fn observations(&self) -> u32 {
        self.observations
    }

    /// End evidence for this epoch, not measured process liveness.
    pub fn state(&self) -> EpochState {
        self.state
    }

    /// Candidate creator at fork, never inferred from exec/exit parent_tid.
    pub fn creator(&self) -> Option<TaskId> {
        self.creator
    }

    /// Candidate observed leader at the epoch's first record (threads only).
    pub fn leader_candidate(&self) -> Option<TaskId> {
        self.leader
    }

    /// Candidate source epoch of a non-leader exec.
    pub fn exec_from(&self) -> Option<TaskId> {
        self.exec_from
    }

    /// Zero-based index of the first observation in reconstruction order.
    pub fn first_index(&self) -> usize {
        self.first as usize
    }

    /// Zero-based index of the last observation in reconstruction order.
    pub fn last_index(&self) -> usize {
        self.last as usize
    }

    /// Record that closed this epoch; may belong to another epoch.
    pub fn boundary_index(&self) -> Option<usize> {
        self.boundary.map(|index| index as usize)
    }
}

/// Diagnostics for one reconstruction, counting observations rather than loss.
#[derive(Debug, Default, PartialEq, Eq)]
pub struct ReconstructionStats {
    /// Adjacent timestamp decreases in original ingestion order.
    pub timestamp_regressions: u64,
    /// Records assigned to task epochs.
    pub assigned: u64,
    /// Records with unrecognized types.
    pub unknown: u64,
    /// Skipped incomplete identities or impossible exec observations.
    pub invalid: u64,
    /// Fork records with a candidate creator.
    pub linked_creators: u64,
    /// Fork records without a usable candidate creator.
    pub unresolved_creators: u64,
    /// Active identities displaced by another birth/identity or leader exec.
    pub replaced: u64,
    /// Exec observations with a nonzero old TID different from the new TID.
    pub exec_tid_changes: u64,
    /// Such execs with a compatible observed old-TID candidate.
    pub linked_exec_sources: u64,
}

/// One item in the nonrecursive creator-forest traversal.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct TreeEntry {
    /// Arena ID of this epoch.
    pub id: TaskId,
    /// Creator-edge depth; roots have depth zero.
    pub depth: usize,
}

/// Location of the header's trigger relative to the observations of an epoch.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum TriggerPosition {
    /// Trigger predates the first observed record (not proof of absence).
    BeforeFirst,
    /// Trigger lies within the first-to-last observation interval.
    WithinObservations,
    /// Trigger is after the last assigned event, without a prior closure.
    AfterLast,
    /// Trigger has the same timestamp as observed/inferred closure.
    AtBoundary,
    /// Trigger follows a closure observation.
    AfterBoundary,
}

impl fmt::Display for TriggerPosition {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(match self {
            Self::BeforeFirst => "before-first",
            Self::WithinObservations => "within-observations",
            Self::AfterLast => "after-last",
            Self::AtBoundary => "at-boundary",
            Self::AfterBoundary => "after-boundary",
        })
    }
}

/// An exact identity-tuple candidate, not proof that the task was alive.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct TriggerMatch {
    /// Matching epoch ID.
    pub id: TaskId,
    /// Time relation to the observations in this epoch.
    pub position: TriggerPosition,
}

/// Whether the header contains a usable OOM victim identity.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum TriggerVictim {
    /// A manual or other non-OOM trigger.
    NotOom,
    /// At least one of the victim identity fields is zero.
    Incomplete,
    /// Complete OOM victim tuple; zero, one or multiple matches are possible.
    Identity(TaskKey),
}

/// Read-only graph, borrowing the verified incident for record access.
///
/// The arena stores one node per observed epoch; the build-only active TID
/// map and optional order index are freed before returning the graph.
pub struct Reconstruction<'a> {
    incident: &'a Incident,
    nodes: Vec<TaskEpoch>,
    stats: ReconstructionStats,
}

impl<'a> Reconstruction<'a> {
    /// Build from a verified incident, ordering by (timestamp, payload index).
    ///
    /// A linear monotonicity check avoids sorting and index allocation when
    /// timestamps are already nondecreasing. Otherwise sort only u32 indices
    /// in-place. Equal timestamps use ingestion order, not a causal guarantee.
    /// Allocation failures are reported rather than deliberately panicking.
    pub fn build(incident: &'a Incident) -> Result<Self, TryReserveError> {
        let mut builder = Builder {
            graph: Self {
                incident,
                nodes: Vec::new(),
                stats: ReconstructionStats::default(),
            },
            active: HashMap::new(),
        };

        // A preflight pass does not decode identities or allocate.
        let mut previous = None;
        for event in incident.events() {
            let timestamp = event.timestamp_ns();
            if previous.is_some_and(|last| timestamp < last) {
                builder.graph.stats.timestamp_regressions += 1;
            }
            previous = Some(timestamp);
        }

        if builder.graph.stats.timestamp_regressions == 0 {
            for (index, event) in incident.events().enumerate() {
                builder.observe(index as u32, event)?;
            }
        } else {
            // The validated v1 cap is 2,097,152 records (8 MiB of u32 indices).
            let count = incident.events().len();
            let mut order = Vec::new();
            order.try_reserve_exact(count)?;
            order.extend(0..count as u32);
            order.sort_unstable_by_key(|&index| {
                let event = incident.event_at(index as usize).expect("valid index");
                (event.timestamp_ns(), index)
            });

            for index in order {
                let event = incident.event_at(index as usize).expect("valid index");
                builder.observe(index, event)?;
            }
        }

        // Dropping the temporary map leaves only the arena and the borrowed
        // incident. Indices keep original sequences and segments recoverable.
        Ok(builder.graph)
    }

    /// Borrow the verified incident used by this reconstruction.
    pub fn incident(&self) -> &'a Incident {
        self.incident
    }

    /// Arena lookup; IDs are local to this reconstruction, not global handles.
    pub fn get(&self, id: TaskId) -> Option<&TaskEpoch> {
        self.nodes.get(id.index())
    }

    /// Traverse in epoch-creation order (sampled timestamp, then sequence).
    pub fn epochs(&self) -> impl ExactSizeIterator<Item = (TaskId, &TaskEpoch)> + '_ {
        self.nodes
            .iter()
            .enumerate()
            .map(|(index, node)| (TaskId::from_index(index), node))
    }

    /// Read diagnostics, including skipped records and temporal inversions.
    pub fn stats(&self) -> &ReconstructionStats {
        &self.stats
    }

    /// Traverse the creator forest in insertion-order DFS, without recursion
    /// or a separate adjacency allocation. Children always have larger IDs.
    pub fn tree(&self) -> impl Iterator<Item = TreeEntry> + '_ {
        TreeIter {
            nodes: &self.nodes,
            next_root: 0,
            current: None,
            depth: 0,
        }
    }

    /// Decode the header's OOM identity separately from captured task events.
    pub fn victim(&self) -> TriggerVictim {
        let header = self.incident.summary().header();
        if header.trigger_reason != TriggerReason::OutOfMemory {
            return TriggerVictim::NotOom;
        }

        TaskKey::new(
            header.trigger_tid,
            header.trigger_tgid,
            header.trigger_task_start_time_ns,
        )
        .map_or(TriggerVictim::Incomplete, TriggerVictim::Identity)
    }

    /// Find all exact tuple matches, including conflicting/closed epochs.
    ///
    /// No TID-only fallback and no automatic selection among matches. Clock
    /// relations are reported, not used to invent an unobserved lifetime.
    pub fn victim_matches(&self) -> impl Iterator<Item = TriggerMatch> + '_ {
        let victim = self.victim();
        let timestamp = self.incident.summary().header().trigger_timestamp_ns;
        self.epochs().filter_map(move |(id, node)| {
            if victim != TriggerVictim::Identity(node.key) {
                return None;
            }

            let first = self.record(node.first).timestamp_ns();
            let last = self.record(node.last).timestamp_ns();
            let boundary = node.boundary.map(|index| self.record(index).timestamp_ns());

            let position = if timestamp < first {
                TriggerPosition::BeforeFirst
            } else if boundary == Some(timestamp) {
                TriggerPosition::AtBoundary
            } else if boundary.is_some_and(|end| timestamp > end) {
                TriggerPosition::AfterBoundary
            } else if timestamp <= last {
                TriggerPosition::WithinObservations
            } else {
                TriggerPosition::AfterLast
            };

            Some(TriggerMatch { id, position })
        })
    }

    /// All internal record indices originated from the validated payload.
    fn record(&self, index: u32) -> EventRef<'_> {
        self.incident.event_at(index as usize).expect("arena record index")
    }
}

/// Temporary TID lookup for the most recent open *observed* epoch.
/// Missing exits or a missing newer fork can make a candidate stale.
struct Builder<'a> {
    graph: Reconstruction<'a>,
    active: HashMap<u32, TaskId>,
}

impl Builder<'_> {
    /// Interpret a known record without claiming unobserved kernel transitions.
    fn observe(&mut self, index: u32, event: EventRef<'_>) -> Result<(), TryReserveError> {
        let kind = event.kind();
        if matches!(kind, EventKind::Unknown(_)) {
            self.graph.stats.unknown += 1;
            return Ok(());
        }

        let Some(key) = TaskKey::new(event.tid(), event.tgid(), event.start_time_ns()) else {
            self.graph.stats.invalid += 1;
            return Ok(());
        };

        // Exec is observed after de-threading. A zero old_pid or a non-leader
        // exec record cannot support the v1 semantics: skip and count it.
        if kind == EventKind::Exec && (event.data() == 0 || !key.is_leader()) {
            self.graph.stats.invalid += 1;
            return Ok(());
        }

        let exec_transfer = kind == EventKind::Exec && event.data() != key.tid;
        let source = if exec_transfer {
            self.graph.stats.exec_tid_changes += 1;
            // Linux can copy the leader's start_time onto the execing thread.
            // Match the source only by old TID + same observed group, not by
            // comparing the new start_time with the old thread's start_time.
            let candidate = self.active.get(&event.data()).copied().filter(|&id| {
                self.graph.nodes[id.index()].key.tgid == key.tgid
            });

            if let Some(id) = candidate {
                self.close(id, EpochState::ExecTransferred, index);
                self.graph.stats.linked_exec_sources += 1;
            }
            candidate
        } else {
            None
        };

        let existing = self.active.get(&key.tid).copied();
        let update = existing.filter(|&id| {
            self.graph.nodes[id.index()].key == key
                && kind != EventKind::Fork
                && !exec_transfer
        });

        let id = if let Some(id) = update {
            let node = &mut self.graph.nodes[id.index()];
            node.last = index;
            // At most the validated event count contributes to one epoch.
            node.observations += 1;
            id
        } else {
            // A new fork, changed tuple or TID-changing exec is a boundary,
            // even if the previous identity tuple is identical.
            if let Some(id) = existing {
                let reason = if exec_transfer {
                    EpochState::ReplacedByExec
                } else {
                    EpochState::Superseded
                };
                self.close(id, reason, index);
                self.graph.stats.replaced += 1;
            }

            self.create(key, index, event, source)?
        };

        if kind == EventKind::Exit {
            self.close(id, EpochState::ExitObserved, index);
        }
        self.graph.stats.assigned += 1;
        Ok(())
    }

    /// Close an open epoch and retire its TID candidate; keep historical data.
    fn close(&mut self, id: TaskId, state: EpochState, index: u32) {
        let node = &mut self.graph.nodes[id.index()];
        debug_assert_eq!(node.state, EpochState::Open);
        node.state = state;
        node.boundary = Some(index);
        let removed = self.active.remove(&node.key.tid);
        debug_assert_eq!(removed, Some(id));
    }

    /// Insert one compact node; grow the arena/map amortized, not per event.
    ///
    /// Creator edges are linked at insertion only to an earlier open observed
    /// TID. They cannot form a cycle even on malformed-but-checksummed input.
    fn create(
        &mut self,
        key: TaskKey,
        index: u32,
        event: EventRef<'_>,
        exec_from: Option<TaskId>,
    ) -> Result<TaskId, TryReserveError> {
        self.graph.nodes.try_reserve(1)?;
        self.active.try_reserve(1)?;

        let creator = if event.kind() == EventKind::Fork {
            let parent = event.parent_tid();
            let candidate = if parent != 0 && parent != key.tid {
                self.active.get(&parent).copied()
            } else {
                None
            };
            if candidate.is_some() {
                self.graph.stats.linked_creators += 1;
            } else {
                self.graph.stats.unresolved_creators += 1;
            }
            candidate
        } else {
            None
        };

        // This is a candidate leader epoch at the first observation, not a
        // proof of group lifetime. Leader exit alone does not close threads.
        let leader = if key.is_leader() {
            None
        } else {
            self.active.get(&key.tgid).copied().filter(|&id| {
                self.graph.nodes[id.index()].key.tgid == key.tgid
            })
        };

        let id = TaskId::from_index(self.graph.nodes.len());
        self.graph.nodes.push(TaskEpoch {
            key,
            first: index,
            last: index,
            boundary: None,
            observations: 1,
            state: EpochState::Open,
            creator,
            leader,
            exec_from,
            first_child: None,
            last_child: None,
            next_sibling: None,
        });

        if let Some(parent) = creator {
            // Append to a flat intrusive child list. No Vec per node and no
            // second adjacency pass; sibling order follows creation order.
            let previous = self.graph.nodes[parent.index()].last_child;
            if let Some(previous) = previous {
                self.graph.nodes[previous.index()].next_sibling = Some(id);
            } else {
                self.graph.nodes[parent.index()].first_child = Some(id);
            }
            self.graph.nodes[parent.index()].last_child = Some(id);
        }

        let previous = self.active.insert(key.tid, id);
        debug_assert!(previous.is_none());
        Ok(id)
    }
}

/// Stackless DFS: child descent, sibling advance, then parent ascent.
/// Root scan moves forward once; every creator edge is traversed at most twice.
struct TreeIter<'a> {
    nodes: &'a [TaskEpoch],
    next_root: usize,
    current: Option<TaskId>,
    depth: usize,
}

impl Iterator for TreeIter<'_> {
    type Item = TreeEntry;

    fn next(&mut self) -> Option<Self::Item> {
        if self.current.is_none() {
            while self.next_root < self.nodes.len() {
                let index = self.next_root;
                self.next_root += 1;
                if self.nodes[index].creator.is_none() {
                    self.current = Some(TaskId::from_index(index));
                    self.depth = 0;
                    break;
                }
            }
        }

        let id = self.current?;
        let entry = TreeEntry { id, depth: self.depth };

        if let Some(child) = self.nodes[id.index()].first_child {
            self.current = Some(child);
            self.depth += 1;
        } else {
            let mut cursor = id;
            loop {
                let node = &self.nodes[cursor.index()];
                if let Some(sibling) = node.next_sibling {
                    self.current = Some(sibling);
                    break;
                }
                if let Some(parent) = node.creator {
                    cursor = parent;
                    self.depth -= 1;
                } else {
                    // Roots are not linked as siblings. Resume forward scan.
                    self.current = None;
                    break;
                }
            }
        }

        Some(entry)
    }
}
