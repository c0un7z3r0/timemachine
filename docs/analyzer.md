<!-- SPDX-License-Identifier: BSD-2-Clause -->

# Offline analyzer

The Rust analyzer is a separate executable and reusable library. It consumes
the existing [incident format v1.0](../protocol/disk/incident-v1.md), without
linking libbpf or importing native C++ structures. Rust 1.86 or newer is
the intended minimum; Rust edition 2024 is used. Cargo dependencies: none.

## Build and test

From the repository root:

```sh
cargo test --manifest-path analyzer/Cargo.toml --locked
cargo build --manifest-path analyzer/Cargo.toml --release --locked
```

The committed lockfile is deliberately tracked. No package download is
needed for this crate once the Rust toolchain is installed.

## Work with a capture

Use the release executable and an already-published incident file readable
by the current user. The analyzer needs neither root nor BPF capabilities.
The daemon creates private files; transfer only an incident you are
authorized to inspect into a private directory owned by your user.

```sh
analyzer/target/release/timemachine verify /path/to/incident.tmi
analyzer/target/release/timemachine info /path/to/incident.tmi
analyzer/target/release/timemachine timeline /path/to/incident.tmi
analyzer/target/release/timemachine timeline /path/to/incident.tmi \
    --segment post --tgid 42 --type exit --limit 20
```

For a quick check without live capture, use
`analyzer/tests/fixtures/cpp-v1.bin` instead of the incident path.

- `verify`: strict metadata, length, framing and CRC32C validation.
- `info`: the same validation, then capture/session/boot metadata.
- `timeline`: validated records in ingestion order; default 100 matching rows.
  Select all rows with `--all`, or specify `--limit N` (including zero).
  Filters combine with logical AND; repeated segment, TID, TGID and type
  options use the last value. `--type unknown` matches all unknown values.
  `--limit` and `--all` cannot be combined or repeated.
- `tasks`, `tree`, and `victim`: [task reconstruction](process-reconstruction.md)
  from the verified payload. These commands explicitly order observations by
  sampled kernel timestamp and original sequence; the timeline does not.
- Exit status 0 indicates success, 1 indicates read/validation/output error,
  2 indicates incorrect invocation. An early-terminated output pipe is
  handled as normal completion.

Sequences are scoped to a daemon session. Clock values are monotonic,
not UTC; task-start timestamps retain kernel ABI semantics. `delta_ns`
is signed relative to the trigger. A positive pre delta and a negative
post delta are both valid. The records are not sorted or grouped by PID.

## Data path and performance

Both reading modes use identical structural validation and incremental
CRC32C over the original wire bytes. A file can contain at most 128 MiB
of payload. Length, metadata and trailer constraints are checked before
allocation.

| Command | Payload handling |
| --- | --- |
| verify / info | Fixed 64 KiB streaming buffer, no retained payload |
| timeline | One bounded, initialized byte vector, CRC verifies those exact bytes |

The timeline uses a borrowed `EventRef<'_>` for each record and decodes
numeric fields on demand with little-endian conversions. It does not copy
records into native Rust structs, allocate a string per event, or sort
the entire capture. stdout is buffered. The zero-initialization of the
owned payload vector is an intentional safe-Rust cost; it can be profiled
before considering lower-level alternatives. Peak RSS includes runtime,
allocator, output buffers, and mapped libraries, not just payload memory.

On x86-64, runtime SSE4.2 detection chooses the hardware Castagnoli CRC
backend. A compile-time table provides the portable fallback. The unsafe
boundary is confined to the feature-gated CPU instructions. No global
target-cpu=native build requirement. Throughput is not yet benchmarked.

## Limitations and security

- CRC32C is corruption detection, not authentication.
- Format v1 does not carry kernel or userspace loss counters; the analyzer
  cannot establish completeness of the actual kernel history.
- The parser rejects unsupported format versions, invalid reason codes,
  unexpected lengths, reserved metadata and trailer bits, and .part paths.
  Unknown record types and flags are retained. The library preserves all
  16 comm bytes; CLI renders only the bounded name with ASCII escaping.
- Use immutable, published inputs. Rechecking the trailer
  cannot prove an atomic snapshot of a concurrently rewritten file.
  Owned events are decoded from the verified in-memory bytes, never by
  reopening the source path. Linux x86-64 path opening is nonblocking
  to avoid waiting on a FIFO before the regular-file check.
- Task reconstruction produces an evidence-based creator forest and OOM
  candidates, not a complete process table. No metrics reconstruction or
  multiple-incident merge yet.

## Cross-language compatibility test

`tests/fixtures/cpp-v1.bin` is a 432-byte synthetic file generated by
`daemon/tests/integration/incident_fixture.cpp` through the real
recorder and IncidentStorage writer. It contains four invented records:
two pre and two post, starting at successful append sequence 4096.
The boot and session identifiers are opaque values from the fixture
generator's environment; timestamps and task records are synthetic.

Normal Cargo tests read this small golden fixture, exercise malformed
inputs and both CRC implementations, and invoke the compiled CLI.

To check the current locally merged C++ implementation instead of the
checked-in fixture, build the test generator using a configured CMake
build directory with BUILD_TESTING enabled:

```sh
cmake --build build/clang-release --target incident_fixture
bash scripts/test/incident_format_compat.sh \
    build/clang-release/daemon/tests/incident_fixture
```

The script generates both the original and a reconstruction incident in
a private temporary directory, runs their ignored integration tests with
the fresh files, then removes the temporary directory. The generator is single-threaded, preserves pinned
chunk lifetimes, and does not require BPF attachment or privileges. The
top-level CMake configuration still has the daemon's normal dependencies.

## Next step

The [OOM source](oom-trigger.md) uses the already supported v1 OOM reason
and victim identity fields. [Process reconstruction](process-reconstruction.md)
now correlates task observations and identifies candidate OOM victim epochs.
Future iterations can extend the kernel ABI with stronger creator/group
identity and loss evidence; do not retroactively label v1 candidates as
definite relationships.
