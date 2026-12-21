<!-- SPDX-License-Identifier: BSD-2-Clause -->

# Incident capture and asynchronous validation

The `--chunked` mode connects the existing eBPF process recorder to the
userspace incident engine. `SIGUSR1` is the manual trigger; optional
`--chunked --oom` enables the [OOM source](oom-trigger.md). The default capture policy retains available live history and
up to 10 seconds of subsequent ingestion, followed by a 30-second cooldown
measured from Collector-side observation of worker completion. These are
policy defaults. In chunked mode, --post-seconds N (1..3600) and
--cooldown-seconds N (0..3600) override them without changing the recorder
capacity or per-event callback. See the [MVP guide](mvp.md).

## Ownership and publication

| Component | Responsibility |
| --- | --- |
| `ProcessCollector` | Read BPF ring records and call the existing append adapter. |
| `OomCollector` | Consume a separate control ring at process-batch boundaries when enabled. |
| `IncidentEngine` | Admit triggers, track deadlines, count outcomes and enforce cooldown. |
| `IncidentController` | Coordinate the engine, recorder and mailbox at batch boundaries. |
| `ChunkedFlightRecorder` | Seal chunks, maintain live history and retain/release incident pins. |
| `SnapshotMailbox` | Own one stable-address incident descriptor and synchronize its handoff. |
| `StorageWorker` | Validate pinned payload and persist it according to disk v1. |

The lifecycle uses separate engine and mailbox states:

| Engine state | Mailbox state | Ownership |
| --- | --- | --- |
| Idle | Idle | Collector; descriptor empty. |
| Capturing | Idle | Collector; descriptor and post-history may evolve. |
| PendingStorage | Idle | Collector; transient finalization state. |
| Persisting | Ready / Processing / Completed | Worker may read until it publishes Completed. |
| Cooldown | Idle | Collector; descriptor reset, pins released. |

The Collector seals and pins pre-history on admission. While recording
continues, sealed post-history chunks are retained at rotation. The
Controller finalizes the descriptor before publishing Ready with release
semantics. The worker acquires Ready before reading any descriptor or
payload, and publishes Completed with release semantics after every read.
The Collector acquires Completed before releasing pins and clearing the
descriptor. Neither the worker nor its const chunk accessor reads or
modifies the mutable pool reference counters.

The handoff does not copy events: the only per-event payload copy in the
Collector remains the existing append into the recorder. The worker scans
the initialized record prefix in each pinned chunk, including both segments
in ingestion order. It checks sequence continuity, record counts and
metadata counts. Empty segments are valid. The worker builds a bounded
scatter/gather plan, encodes the header and trailer, calculates CRC32C and
persists the borrowed payload with writev. The file is synchronized and
published with a non-replacing rename, followed by directory fsync. See
[incident file format v1](../protocol/disk/incident-v1.md) for the byte
layout, validation and durability contract.

## Batch boundaries and timing

The incident mode uses `ring_buffer__consume_n()` (libbpf >= 1.5) with
a maximum of 4096 delivered records per invocation, equal to one chunk.
An immediate bounded consumption attempt precedes any wait: an earlier
bounded read can leave queued records without a new adaptive notification.
After a zero result, the Collector waits on libbpf's epoll descriptor for
up to 100 ms and tries consumption again even on timeout.

No signal handling, clock read, mailbox operation or incident-policy
branch is added to the event callback. The other daemon modes keep the
existing polling path. Batching bounds the number of delivered records
between control checks, not elapsed time. Scheduling, callback execution,
logging and backlog can delay processing. Deadline and trigger boundaries
are defined by Collector ingestion, not by exact kernel event timestamps.

The pre- and post-segments each have a 256-chunk descriptor limit by default.
An exactly full final active post-chunk counts as capacity reached even
if no subsequent event has rotated it yet. Capacity takes precedence if
capacity and deadline are observed together. Records delivered after
the post-history limit stay in live history normally; they are not added
to the incident. Capacity and shutdown are reported as truncated capture
reasons, not as kernel transport drops.

Manual requests received while capturing or before worker completion are
rejected as busy. Requests during cooldown are rejected separately.
Standard signals can coalesce; the trigger counter counts observations,
not every SIGUSR1 sent by another process.

On shutdown the Collector detaches and attempts to drain the ring, seals
any active incident, publishes it, waits for worker completion, releases
pins, and only then stops and joins the worker. Shutdown does not create
a synthetic incident. Draining is best effort, not proof of kernel producer
quiescence. A failed validation or storage operation is counted; pins are
still released,
and the daemon continues recording until shutdown (with a nonzero exit
status if a worker failure was observed).

## Verification on the target machine

After merging, build and run the userspace tests (no root needed for CTest):

```bash
cmake --preset clang-debug -DBUILD_TESTING=ON
cmake --build --preset clang-debug
ctest --test-dir build/clang-debug --output-on-failure
```

Provision the private storage directory before starting the daemon
(default: /var/lib/timemachine/incidents; override with
`--chunked --storage-dir DIR`). The directory must already exist, be owned
by the effective daemon user, and have permission bits 0700.
Run the daemon from one terminal. The shell prints the exact process ID
which the daemon inherits through exec:

```bash
sudo install -d -m 0700 /var/lib/timemachine/incidents
# One-time provisioning: synchronize the newly created directory hierarchy.
sudo sync -f /var/lib/timemachine/incidents
sudo sh -c 'echo "Daemon PID: $$"; exec build/clang-debug/daemon/timemachined --chunked'
```

In another terminal, substitute the printed PID:

```bash
sudo kill -USR1 PID
./build/clang-debug/workloads/process_churn 10000 fork
```

Observe `Incident accepted`, then `Incident published` after the deadline
or capacity limit, and finally `Incident worker finished` with
`status=durable error=0`. The output gives the final .tmi basename.
Send a second trigger before the first capture finishes to observe busy
rejection. After its worker completes, another trigger within 30 seconds
should be rejected by cooldown. After cooldown, trigger again and stop
before the post-capture deadline to exercise shutdown finalization:

```bash
sudo kill -USR1 PID
sudo kill -TERM PID
```

Wait for the daemon to print `Incident accepted` before sending SIGTERM if
testing shutdown during capture. Otherwise the signal request may not have
been serviced and no incident is expected. On clean shutdown, incident
pins should be released: Pool available + History chunks = Pool capacity.

## Current limitations

- OOM victim marking is supported with explicit opt-in; no trigger queue,
  orphan recovery or disk retention policy is integrated.
- The [Rust analyzer](analyzer.md) reads published v1 incidents offline.
- Storage is synchronous on the worker; slow or failed I/O extends the
  interval during which new incident triggers are rejected as busy.
- Use a persistent local filesystem that supports RENAME_NOREPLACE and
  directory fsync. Power-loss behavior depends on filesystem/device flush
  semantics; a .part file can remain after a crash.
- Kernel ring losses and recorder losses are accounted independently.
  Contiguous recorder sequence numbers do not prove zero kernel event loss.
- No precise event-time window, kernel-time sorting or CPU-affinity tuning
  is introduced. Actual overhead and batch-size tradeoffs need measurement
  with the target kernel and workload.
