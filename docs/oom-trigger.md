<!-- SPDX-License-Identifier: BSD-2-Clause -->

# Automatic OOM trigger

## Hook and identity

The optional source attaches to `tp_btf/mark_victim`, the BTF representation
of the Linux `oom:mark_victim` tracepoint. Recent kernels expose a
`task_struct *` as the first argument. Older kernels exposed an integer PID;
this implementation intentionally requires the typed victim argument.
Check the running kernel, including custom TKG builds, before enabling:

```bash
sudo cat /sys/kernel/tracing/events/oom/mark_victim/format
sudo bpftool btf dump file /sys/kernel/btf/vmlinux format raw \
    | grep -E "btf_trace_mark_victim|__traceiter_mark_victim"
```

The tracefs format is the flattened trace-event ABI, not the BTF argument
prototype. In the BTF dump, follow the typedef's type_id to the pointer
and FUNC_PROTO, then confirm the first tracepoint argument after the
internal data pointer is a pointer to task_struct. A verifier rejection
on an incompatible kernel is a startup failure when OOM was requested.

The program observes marking, not every allocation failure or every task
killed as a side effect of shared memory/group OOM handling. A marked task
may already be exiting. This is not a trace of signal delivery or proof
of the eventual death time. Userspace memory-pressure daemons that send
SIGKILL without kernel OOM victim marking do not necessarily trigger it.

The 24-byte native control record contains:
- offset 0: kernel CLOCK_MONOTONIC-compatible timestamp (u64);
- offset 8: victim task_struct start_time (u64);
- offset 16: victim TID (u32);
- offset 20: victim TGID (u32).

The program reads the typed victim directly; current task helpers identify
the execution context, not necessarily the victim. No UID, cgroup
attribution, namespace translation, or task pointer is transmitted.

## Transport and processing

The 64 KiB OOM ring is independent of the existing 4 MiB process-event
ring. Each OOM record occupies 32 bytes including its ring header.
A failed reservation increments a separate per-CPU dropped counter;
there is no retry or blocking. No wakeups are requested because the
Collector directly consumes this ring at existing process-batch boundaries.

Start with `--chunked --oom`; without --oom the original BPF lifecycle
program, process callback, ring and recorder path are unchanged.
If enabled, a second skeleton loads only after the recorder, storage
worker and process collector are ready. Failed OOM attachment aborts startup.

At each boundary:
1. Observe worker completion and advance the existing incident controller.
2. Consume up to 32 OOM ring callbacks without waiting. Decode the
   notification, use the existing controller and account its result.
3. Process any observed manual signal request.
4. Consume one bounded process batch (up to 4096 records). If the OOM
   batch limit was hit, skip the process wait for this iteration; otherwise
   the existing process wait may last up to 100 ms.

The two rings do not establish a total order. OOM has priority over a
manual signal already pending at the same control boundary, but it does
not preempt active capture, storage or cooldown. Further OOM notifications
during those states are rejected, counted and not queued. The 100 ms
wait is merely one contributor to observation latency; cross-CPU
scheduling, incomplete ring reservations, logging and process backlog
may add delay. There is no hard real-time guarantee. This design adds
no new work to each lifecycle event; the extra scan happens per batch.

The kernel timestamp is preserved, and admission/deadline use the
Collector's clock at observation. The pre/post split is by process
ingestion order, not a reconstruction of kernel event chronology.
Only the admitted trigger is serialized, in the existing v1 header
(reason 2). A separate OOM record is not appended to the process history.
Rust verify/info/timeline need no new record schema.

Shutdown detaches the OOM source first and drains its currently available
notifications without admitting new captures. A stop request observed
inside a running callback is also counted as ignored. A signal received
after the admission check cannot retroactively cancel admission. Process
drain retains the remainder of an already active capture.

## Accounting and limitations

After stopping, the daemon prints OOM-specific counters. Under quiescent
successful drain, Submitted = Received + Malformed; Received =
Accepted + Rejected + Ignored shutdown. Dropped counts reservation failures
and is not part of Received. Neither equation proves that there was no
kernel-level loss or detach race. Incident engine statistics still include
both manual and OOM policy outcomes.

The kernel may run out of memory while the daemon itself needs resources.
The separate preallocated ring and recorder reduce allocations on the
path, but do not protect the daemon from being killed, stalled, denied
memory or unable to persist a file. No memory locking or OOM protection
policy is installed. The disk format still lacks per-incident loss counts
and retains only the trigger that was admitted.

Upstream references:
- https://kernel.googlesource.com/pub/scm/linux/kernel/git/torvalds/linux/+/141b164bbe186423e295b139e40e8e2d11cf1341/include/trace/events/oom.h
- https://docs.kernel.org/6.12/admin-guide/cgroup-v2.html
- https://freedesktop.org/software/systemd/man/latest/systemd.resource-control.html

## Verification

Run the existing userspace test suite; it now verifies decode, delayed
delivery, manual/OOM contention, worker-busy/cooldown policy, shutdown,
v1 victim metadata/CRC, and pin recycling with no actual OOM.

```bash
cmake --preset clang-debug -DBUILD_TESTING=ON
cmake --build --preset clang-debug
ctest --test-dir build/clang-debug --output-on-failure
cargo test --manifest-path analyzer/Cargo.toml --locked
```

Provision a private storage directory as documented in incident-lifecycle.md.
Run in a dedicated terminal:

```bash
sudo build/clang-debug/daemon/timemachined --chunked --oom
```

Confirm readiness and attach on the running target without inducing OOM:

```bash
sudo bpftool prog show name on_oom_victim
sudo bpftool prog dump xlated name on_oom_victim linum
sudo bpftool prog dump jited name on_oom_victim
sudo bpftool map show name oom_events
sudo bpftool map show name oom_counters
```

In a disposable VM with sufficient free memory, systemd and cgroup v2,
the following helper creates an isolated service with a 64 MiB memory
limit and no swap. It verifies those limits in the child before touching
a bounded allocation, refuses bare-metal execution, and does not change
host-wide memory settings. Do not use global RAM exhaustion as a test.

```bash
sudo bash scripts/test/oom_memcg.sh
```

A killed test process normally makes the command return nonzero. A
nonzero exit alone does not establish success. Compare the printed PID
with the daemon's `Incident accepted: ... source=oom` log and the kernel
journal (e.g. `sudo journalctl -k -b`). Wait for `status=durable`, then
inspect the authorized private copy of that capture:

```bash
analyzer/target/release/timemachine info /path/to/incident.tmi
analyzer/target/release/timemachine timeline /path/to/incident.tmi --tgid VICTIM_TGID
analyzer/target/release/timemachine victim /path/to/incident.tmi
```

Expect trigger_reason=oom, victim identity, and distinct trigger and
admission timestamps. A matching exit need not appear due to loss,
backlog, capture limits, or exit before/after the recorded history.

The [MVP live smoke test](mvp.md) can also use --oom-attach to check
that the hook loads while exercising manual captures. It never induces OOM.
