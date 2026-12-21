<!-- SPDX-License-Identifier: BSD-2-Clause -->

# Incident capture and asynchronous validation

The `--chunked` mode connects the existing eBPF process recorder to the
userspace incident engine. `SIGUSR1` is the manual trigger for this
iteration. The default capture policy retains available live history and
up to 10 seconds of subsequent ingestion, followed by a 30-second cooldown
measured from Collector-side observation of worker completion. These are
policy defaults, not configurable command-line options yet.

## Ownership and publication

| Component | Responsibility |
| --- | --- |
| `ProcessCollector` | Read BPF ring records and call the existing append adapter. |
| `IncidentEngine` | Admit triggers, track deadlines, count outcomes and enforce cooldown. |
| `IncidentController` | Coordinate the engine, recorder and mailbox at batch boundaries. |
| `ChunkedFlightRecorder` | Seal chunks, maintain live history and retain/release incident pins. |
| `SnapshotMailbox` | Own one stable-address incident descriptor and synchronize its handoff. |
| `StorageWorker` | Read sealed, pinned payload; validate sequences and compute a diagnostic checksum. |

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

The handoff does not copy events: the only per-event payload copy remains
the existing append into the recorder. The worker scans the initialized
record prefix in each pinned chunk, including both segments in ingestion
order. It checks sequence continuity, record counts and metadata counts.
An empty segment (including both segments empty) is valid. The diagnostic
FNV-1a checksum covers payload bytes only; it is not a cryptographic
integrity guarantee or an on-disk format.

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
quiescence. A failed worker validation is counted, pins are still released,
and the daemon continues recording until shutdown (with a nonzero exit
status if a worker failure was observed).

## Verification on the target machine

After merging, build and run the userspace tests (no root needed for CTest):

```bash
cmake --preset clang-debug -DBUILD_TESTING=ON
cmake --build --preset clang-debug
ctest --test-dir build/clang-debug --output-on-failure
```

Run the daemon from one terminal. The shell prints the exact process ID
which the daemon inherits through exec:

```bash
sudo sh -c 'echo "Daemon PID: $$"; exec build/clang-debug/daemon/timemachined --chunked'
```

In another terminal, substitute the printed PID:

```bash
sudo kill -USR1 PID
./build/clang-debug/workloads/process_churn 10000 fork
```

Observe `Incident accepted`, then `Incident published` after the deadline
or capacity limit, and finally `Incident worker finished` with `error=0`.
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

- The worker validates and checksums; it does not persist to a file.
- No automatic OOM trigger, file format, disk durability protocol or Rust
  analyzer is integrated yet.
- Kernel ring losses and recorder losses are accounted independently.
  Contiguous recorder sequence numbers do not prove zero kernel event loss.
- No precise event-time window, kernel-time sorting or CPU-affinity tuning
  is introduced. Actual overhead and batch-size tradeoffs need measurement
  with the target kernel and workload.
