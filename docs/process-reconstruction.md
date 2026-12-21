<!-- SPDX-License-Identifier: BSD-2-Clause -->

# Process reconstruction: observed task epochs

The analyzer now derives an evidence-based task graph from a verified,
single v1 incident. It is not a Linux process-table snapshot and does
not attach to the kernel, inspect /proc, or require privileges.

## CLI

```bash
cargo test --manifest-path analyzer/Cargo.toml --locked
cargo build --manifest-path analyzer/Cargo.toml --release --locked

bin=analyzer/target/release/timemachine
fixture=analyzer/tests/fixtures/reconstruction-v1.bin
"$bin" tasks "$fixture" --all
"$bin" tasks "$fixture" --tgid 200
"$bin" tree "$fixture" --all
"$bin" victim "$fixture" --all
```

All commands validate the entire incident and build the entire graph even
when output is filtered or limited. The default limit is 100 rows; --all
or --limit N (including zero) overrides it. Only tasks supports TID/TGID
filters, combined with AND. Repeated filters use the last value.
Task IDs in output are one-based arena indices, local to an analysis,
not kernel PIDs, disk IDs or stable identifiers between different files.

- tasks: flat observed epochs, their evidence, state and candidate links.
- tree: creation forest (including threads), in depth-first order.
  Roots lack a candidate creator; this does not establish real parentage.
  Indentation is capped at 12 levels; the explicit depth remains exact.
- victim: every exact OOM identity candidate and trigger time relation.
  A manual trigger or an incomplete victim identity is reported explicitly.
  No fallback to a numeric PID, and no automatic choice among matches.
- timeline remains the original byte-order/ingestion interpretation.

## Identity and evidence

A TaskKey is (start_time_ns, tid, tgid), scoped to the incident's boot.
It distinguishes observed reuse of a numeric PID. A key is not a durable
identity of a physical task_struct: Linux non-leader exec can take the old
leader's PID and copy its start_time. The exec tracepoint exposes old_pid
in the data field after that operation. Treat the resulting same-key
observation as a new epoch, retaining the old epoch and a candidate
exec-from edge if old_tid was observed open in the same TGID.

If a former leader's exit was not observed, a TID-changing exec replaces
its active epoch without inventing an exit event. A missing or incompatible
old TID produces no exec-from edge. Other sibling exits are not fabricated
from the exec observation; if their exit records were lost, their open
epochs are still only incomplete observations.

A fork produces a new epoch even when its key equals a current epoch.
A known event for a different identity at an occupied TID also closes
the previous candidate. An exec/exit with no observed birth creates an
epoch beginning at the first observation. After explicit closure, a later
event of the same key opens another epoch rather than silently merging it.
Duplicate or contradictory observations can therefore produce distinct
epochs in malformed or incomplete captures.

The states are:

| State | Evidence |
| --- | --- |
| open | No assigned closure; not proof of liveness. |
| exit-observed | Explicit sched_process_exit assigned to the epoch. |
| superseded | A new observed identity or fork displaced its TID slot. |
| replaced-by-exec | A non-leader exec took the target leader slot. |
| exec-transferred | The old-TID candidate was consumed by a TID-changing exec. |

Only exit-observed implies that an exit hook was recorded. Even a leader
exit does not prove that the entire thread group is gone. A boundary
sequence may refer to a record from another epoch. Raw Linux exit_code is
reported without translating it into an application exit status.

### Candidate relationships

The process ABI supplies only creator TID on fork, not creator start time
or TGID. Link a child to an earlier open observed epoch occupying that TID.
Never backfill the edge using a later observation, or use exec/exit
real_parent to invent a fork relationship. A creator may be an individual
thread, and Linux clone/reparenting semantics can differ from creator
ancestry. Edges are candidates; lost exits and PID reuse can make a
candidate stale. Self-TID references are not linked.

For a non-leader epoch, attach a leader candidate only if its TGID has a
matching observed open leader at the first event. This is not a complete
thread-group lifecycle or proof of group membership across TGID reuse.
No group-wide exit/death inference or group-wide invalidation is performed.
The active TID map tracks most recent unclosed observations, not the
actual kernel scheduler state.

Unknown event types and incomplete identities (zero TID, TGID, start
time) are counted and skipped for reconstruction. Exec without nonzero
old_pid or with tid != tgid is also skipped as semantically invalid.
The fully verified wire file remains readable through timeline. Nonzero
reserved record flags are retained by the existing reader; reconstruction
does not assign new semantics to them.

Upstream kernel references:
- https://code.googlesource.com/linux/torvalds/linux/+/refs/heads/master/fs/exec.c
  (de_thread: transfer of PID and start_time from the leader).
- https://kernel.googlesource.com/pub/scm/linux/kernel/git/mda/linux-next/+/refs/heads/master/include/trace/events/sched.h
  (typed fork/exec tracepoint arguments).

## Reconstruction order

An ordering by sampled kernel timestamp, then original payload index,
is explicitly used for reconstruction. Equal timestamps use ingestion
order and do not resolve causal ambiguity. Timestamp sampling at the hooks
and transport backlog do not guarantee a true causal order. Original
record indices, sequence, segmentation and byte contents are untouched.
A timestamp inversion counter counts adjacent decreases, not lost events.

Trigger calibration is not a new lifetime estimate. For every exact
victim key, victim reports whether the kernel trigger timestamp lies
before the first observation, within the first-to-last interval, after
the last observation, at a closure boundary or after closure. It does
not exclude an epoch on the basis of missing observations or claim that
the task was alive/died at the trigger.

## Data layout, complexity and guarantees

The graph borrows the Incident. Observations hold u32 payload indices;
names and full record fields are read on demand from the existing payload.
No copied per-task command strings or per-record heap allocations.

- One preflight pass detects adjacent timestamp regressions.
- Already nondecreasing: O(N) expected reconstruction time, no order vector.
- With inversions: O(N log N) sorting of u32 indices (at most 8 MiB for
  the 2,097,152-record v1 maximum); original payload is not sorted.
- A contiguous Vec<TaskEpoch> stores at most one node per input record.
  A build-only standard HashMap<u32, TaskId> maps TID to its current
  observed epoch. Hash lookups have expected, not guaranteed O(1) cost.
  Both grow amortized with fallible reservation; no giant up-front arena.
- TaskId is a transparent NonZeroU32. Optional links are four bytes
  (checked at compile time). Node bounds are checked before access.
- Each creator link points to a smaller arena ID. First/last-child and
  sibling indices implement an intrusive child list: append in O(1),
  no vector for each child list. DFS traverses links without recursion
  or a heap stack; time O(number of epochs).
- The map and optional order vector are discarded after construction.
  The arena remains bounded by validated record count; actual capacity,
  allocation overhead, cache efficiency and runtime must be measured.

These are design and complexity claims, not benchmark results.
No Rust dependency, new unsafe block, C++ daemon code, BPF program or
disk protocol change is required for reconstruction itself.

## Synthetic compatibility fixture

The second golden fixture is generated by the production C++ recorder
and IncidentStorage writer in incident_fixture.cpp's --reconstruction
scenario. No actual OOM is induced. It contains 10 synthetic records
(six pre, four post), including two timestamp regressions, an old leader
exit, a non-leader exec and PID reuse. Expected six epochs:

| ID | TID | TGID | start | State | Candidate creator / exec-from |
| --- | --- | --- | --- | --- | --- |
| 1 | 100 | 100 | 90 | open | none |
| 2 | 200 | 200 | 190 | exit-observed | creator 1 |
| 3 | 300 | 300 | 210 | exit-observed | creator 2 |
| 4 | 201 | 200 | 225 | exec-transferred | creator 2 |
| 5 | 200 | 200 | 190 | exit-observed | exec-from 4 |
| 6 | 200 | 200 | 430 | open | creator 1 |

The OOM header identifies (200, 200, 190) at 350 ns; epochs 2 and 5
match the tuple, and only 5 has the trigger within its observed range.
Epoch 6, the later PID reuse, does not match. The synthetic expected
values are also asserted by Rust tests, including malformed records,
missing exits, candidate ambiguity, timestamp ties and a deep tree.

Regenerate both fixtures with the currently merged C++ implementation:

```bash
cmake --build build/clang-release --target incident_fixture
bash scripts/test/incident_format_compat.sh \
    build/clang-release/daemon/tests/incident_fixture
```

The script uses private temporary files and does not attach BPF.
