<!-- SPDX-License-Identifier: BSD-2-Clause -->

# MVP: build, operate, validate and study

## Scope and completion criteria

The MVP is a Linux process-lifecycle black box, not a general-purpose
profiler. It records fork/exec/exit, can capture an incident manually or
on a supported kernel OOM tracepoint, persists a private binary file
and reconstructs observed task epochs in a separate offline analyzer.

The acceptance gates below are intentionally stronger than checking
whether the probes load. A delivery is an MVP **candidate** until they
pass on the intended target. Record the kernel, toolchain/build mode,
daemon log and analyzer outputs for each run. Target both locally
supported Arch Linux kernel builds (6.18 and 7.3 in the development
environment); do not infer acceptance on a kernel that was not tested.

| Gate | Expected evidence |
| --- | --- |
| Unprivileged tests | Recorder retention, incident lifecycle, storage fault handling, startup policy and Rust tests pass. |
| Cross-language roundtrip | Both C++ writer fixtures pass the real Rust reader/reconstruction tests. |
| Live manual capture | Known fork/exec/exit tasks in pre/post segments; deadline and shutdown files verify. |
| Control policy | Busy and cooldown requests rejected, one committed file per admitted capture, pins released. |
| OOM attachment | With explicit --oom, typed mark_victim hook attaches on the target kernel. |
| Live OOM (disposable VM only) | A bounded memcg test yields an admitted OOM incident, durable file and matching victim identity. |

A synthetic OOM test passes a notification through the real userspace
controller; it cannot substitute for the live kernel-to-userspace test.
A verifier-accepted program is not proof of correct end-to-end behavior.
Never induce host-wide OOM to satisfy an acceptance gate.

## Dependencies

On the target Arch installation use CMake 3.28+, Ninja, a C++23 compiler,
Clang with the BPF backend, bpftool, libbpf 1.5+, kernel BTF and Rust 1.86+
(Cargo, with the 2024 edition). The live smoke test uses Python 3 and
/usr/bin/true. Build with the normal Clang presets; release the daemon
and analyzer using the same source revision. No Rust third-party crates
are required.

### Gate 1: unprivileged tests and protocol compatibility

From the repository root:

```bash
CC=clang CXX=clang++ bash scripts/test/mvp_check.sh
```

This configures a dedicated build/mvp-userspace tree with BPF/daemon
compilation disabled, not the normal daemon build. The recorder,
controller, storage and option parser are still compiled from production
sources and tested by CTest. It runs Cargo tests, builds the release
analyzer and generates both real C++ fixtures for cross-language tests.

### Gate 2: full build

```bash
cmake --preset clang-release -DBUILD_TESTING=ON
cmake --build --preset clang-release
ctest --test-dir build/clang-release --output-on-failure
cargo build --manifest-path analyzer/Cargo.toml --release --locked
```

The generated vmlinux.h and BPF objects live in the build tree. On switching
kernels, regenerate them from the running target BTF before testing; a
clean build tree avoids stale skeletons or objects. The target needs
sufficient privileges to load and attach BPF; this MVP uses sudo rather
than provisioning capabilities, service units or system-wide policy.

### Gate 3: live manual capture and decoding

Use a quiet development host in its initial PID namespace. The helper
starts its own daemon in a private, newly created temporary directory
(default under /tmp) and generates only a few ordinary /usr/bin/true
processes. It neither contacts an existing daemon nor changes sysctls,
services or kernel settings. Stop any unrelated Time Machine test run
first for unambiguous diagnostics.

```bash
sudo python3 scripts/test/mvp_smoke.py \
    build/clang-release/daemon/timemachined \
    analyzer/target/release/timemachine
```

It exercises:
1. Deadline capture with a six-second post window; verify manual admission,
   busy/cooldown rejection and a durable commit.
2. Shutdown during a separate capture with a sixty-second post window;
   verify a shutdown-truncated, durable commit.
3. For each file, verify CRC32C and counts; verify all three lifecycle
   hooks for one known pre-marker and one known post-marker, reconstructed
   exit epochs, candidate tree and absence of an OOM subject.
4. Check shutdown counters, no observed process event loss in this
   small test, and complete snapshot pin recycling.

The helper checks actual output/records, not only exit codes. The short
sleeps are merely opportunities to drain the ring; they are not proofs
of event delivery. Heavy host scheduling or backlog may cause test
failure. Inspect the retained daemon.log and distinguish a performance
issue from an incorrect test environment. Do not ignore a failure.

Optionally repeat with --oom-attach (requires the typed BTF hook).
This tests attachment without inducing OOM; an unrelated OOM during
the manual scenario makes the result invalid. The separate VM procedure
in [oom-trigger.md](oom-trigger.md) is the live OOM gate.

The test prints a root-private result directory and leaves its logs,
captures and analysis.txt files for inspection; it does not delete
anything. The helper itself needs root to launch the daemon and read
the result, but the analyzer does not require kernel privileges.

## Normal usage

Provision an owned, private directory on a persistent local filesystem
with non-replacing rename and directory fsync support:

```bash
sudo install -d -m 0700 /var/lib/timemachine/incidents
sudo sync -f /var/lib/timemachine/incidents
sudo sh -c 'echo "Daemon PID: $$"; exec build/clang-release/daemon/timemachined --chunked --oom'
```

Omit --oom on a kernel lacking the typed tracepoint or when testing manual
capture only. Explicitly requesting an incompatible OOM hook fails
startup instead of silently disabling it. Wait for the collector-ready
diagnostic. In a separate terminal send SIGUSR1 to the exact printed PID:

```bash
sudo kill -USR1 PID
```

Wait for Incident worker finished with status=durable, error=0 and the
file basename. Stop the daemon with SIGTERM and wait for it to print the
shutdown accounting. A normal stop without an admitted trigger does
not create a file.

### Policy options

```bash
sudo build/clang-release/daemon/timemachined --chunked \
    --storage-dir /var/lib/timemachine/incidents \
    --post-seconds 5 --cooldown-seconds 20 --oom
```

| Option | Default | Valid values |
| --- | --- | --- |
| --post-seconds | 10 | Integer 1..3600 |
| --cooldown-seconds | 30 | Integer 0..3600 |
| --storage-dir | /var/lib/timemachine/incidents | Existing private directory owned by daemon effective UID, mode 0700 |
| --oom | disabled | Explicit opt-in |

Only chunked mode accepts these options. Zero cooldown disables the
post-completion delay; it does not allow simultaneous incidents. Duration
limits are an operational choice, not a BPF ABI limit. Pre-history is
bounded by available retained records and is not a requested time window.
Capacity can end capture before the deadline. The defaults and other
benchmark modes are unchanged.

### Analyze

Copy only the authorized completed .tmi to an owner-only file as your
regular user. For example, from a regular user's shell with sudo access
(substitute the actual basename; never copy a .part file):

```bash
sudo install -m 0600 -o "$(id -u)" -g "$(id -g)" \
    /var/lib/timemachine/incidents/INCIDENT_BASENAME.tmi ./my-incident.tmi
bin=analyzer/target/release/timemachine
"$bin" verify ./my-incident.tmi
"$bin" info ./my-incident.tmi
"$bin" timeline ./my-incident.tmi --limit 50
"$bin" tasks ./my-incident.tmi --limit 50
"$bin" tree ./my-incident.tmi --limit 50
"$bin" victim ./my-incident.tmi
```

Review the reconstruction semantics in process-reconstruction.md.
The numeric PID alone is not identity. Candidate ancestry is not
necessarily POSIX ancestry. The timeline is ingestion-ordered; the
graph uses sampled timestamps with sequence tie-breaks.

## Limits and operational safety

- The default chunk pool reserves space for 768 256-KiB payload chunks
  (192 MiB of payload capacity plus metadata), including one outstanding
  incident. Each v1 incident has at most 128 MiB of records plus framing.
  These are capacity bounds, not a measured RSS or guaranteed latency.
- The storage directory is not automatically rotated or pruned. Monitor
  its usage and free space; use a dedicated filesystem/quota and manual,
  authorized cleanup. No unattended retention service is supplied.
- Disk or directory synchronization failure is reported; file presence
  alone does not establish a durable commit. After a crash, inspect
  .part files separately; no automatic recovery is implemented.
- Process event drops and recorder drops are separate counters, reported
  at daemon shutdown. The v1 file cannot prove complete kernel history.
- An OOM notification can be dropped, rejected during a busy/cooldown
  interval or not reach userspace before termination. The daemon can also
  become a victim or fail to persist under memory pressure.
- Both timestamps and PID/TGID are boot/kernel scoped. No wall-clock
  anchor, PID namespace translation, general scheduler, memory-pressure
  or block-I/O history is included.
- CPU overhead, tail latency, memory residency and sustained event-rate
  limits must be measured, not inferred from code size or a smoke test.

## Study guide for the development pause

A useful reading order that follows the actual data path:

1. bpf/probes/process.bpf.c and oom.bpf.c: typed BTF tracepoints,
   CO-RE field access, ring reserve/submit, per-CPU atomics. Compare
   translated and JIT output using bpftool on the running daemon.
2. daemon/src/collector: ring-buffer mmap ownership, bounded consumption,
   callback lifetime and separate control ring.
3. daemon/include/timemachine/recorder and daemon/src/recorder:
   chunk metadata, cache-line alignment, capacity and eviction, pin
   accounting and why a published sealed chunk cannot be recycled.
4. daemon/src/incident and storage/snapshot_mailbox.hpp: the state
   machine, acquire/release handoff, single-writer invariants and worker
   completion. Trace manual and OOM requests through the same controller.
5. daemon/src/storage and protocol/disk/incident-v1.md: borrowed buffers,
   writev, short writes, CRC32C, sync and atomic publication.
6. analyzer/src: checked binary parsing, borrowed views, Rust lifetimes,
   reconstruction arena, Option<NonZeroU32>, timestamp index ordering,
   evidence limitations. Compare the Rust tests with the C++ fixtures.
7. scripts/benchmark/process_lifecycle.sh: measure baseline and recorded
   workloads separately on P-cores and E-cores under controlled CPU and
   kernel configurations. The smoke gate is not a performance benchmark.

Scheduler latency, CPU runtime/off-CPU, memory pressure, block I/O,
aggregation, deeper correlation and production service management are
post-MVP work. Preserve the current protocol and hot path during the
study pause unless measured correctness or performance requires a fix.
