<!-- SPDX-License-Identifier: BSD-2-Clause -->

# Time Machine

An experimental Linux flight recorder for system incidents.

The C eBPF probes observe process lifecycle events and optional kernel OOM
victim marking. A C++23 daemon retains bounded event history and publishes
incidents asynchronously. The independent Rust analyzer verifies and
reconstructs the recorded history offline.

## MVP

- Record fork, exec and exit events continuously.
- Capture pre/post history on SIGUSR1 or optional kernel OOM notification.
- Persist the incident as a checksummed, versioned binary file.
- Inspect the timeline, observed task epochs, candidate creation tree and
  OOM victim candidates without access to the running kernel.

Start with [MVP build, run and acceptance guide](docs/mvp.md).
This is an experimental MVP candidate, not an unattended production recorder.
Kernel compatibility and live acceptance must be verified on each target.

## Internals

- [Incident ownership and lifecycle](docs/incident-lifecycle.md)
- [OOM trigger](docs/oom-trigger.md)
- [Persistent protocol v1](protocol/disk/incident-v1.md)
- [Rust analyzer](docs/analyzer.md)
- [Process reconstruction semantics](docs/process-reconstruction.md)
- [Architectural decisions](docs/decisions)

The userspace project is BSD-2-Clause; see the component SPDX identifiers,
[LICENSE](LICENSE), [LICENSES](LICENSES) and [third-party notices](THIRD_PARTY_NOTICES.md).
