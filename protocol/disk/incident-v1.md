<!-- SPDX-License-Identifier: BSD-2-Clause -->

# Time Machine incident file format — v1.0

This is the language-neutral persistent protocol between the C++ daemon and
Rust analyzer. It is not a serialization of `IncidentMetadata`, a
native C++ structure, a memory image of the recorder, or a filesystem ABI.

## File layout

All integers are unsigned little-endian. Offsets are byte offsets, and
sizes are bytes. No implicit padding or alignment gaps are present.

```text
+-------------------------+ offset 0
| Header                  | 160 bytes
+-------------------------+ offset 160
| Pre-history records     | pre_event_count * 64
+-------------------------+
| Post-history records    | post_event_count * 64
+-------------------------+
| Trailer                 | 16 bytes
+-------------------------+
```

The exact file size is `176 + 64 * (pre_event_count + post_event_count)`.
Each count is at most 1,048,576 in v1.0, so the maximum file size is
134,217,904 bytes (128 MiB of payload plus 176 bytes of framing).
Both segments may be empty: the smallest file is 176 bytes.

## Header (160 bytes)

| Offset | Width | Field | Description |
| ---: | ---: | --- | --- |
| 0 | 8 | magic | ASCII `TMACHINC` (no NUL). |
| 8 | 2 | major | 1 |
| 10 | 2 | minor | 0 |
| 12 | 4 | header_size | 160 |
| 16 | 4 | record_size | 64 |
| 20 | 4 | trailer_size | 16 |
| 24 | 8 | incident_id | Nonzero daemon-session-local ID. |
| 32 | 16 | session_id | 128-bit random session identifier (16 bytes) from Linux getrandom, opaque to the reader. |
| 48 | 16 | boot_id | Linux boot UUID bytes in canonical textual hex order (no mixed-endian UUID fields). |
| 64 | 8 | trigger_timestamp_ns | Trigger timestamp. |
| 72 | 8 | accepted_at_ns | Admission timestamp. |
| 80 | 8 | deadline_ns | Requested post-capture deadline. |
| 88 | 8 | finalized_at_ns | Finalization timestamp. |
| 96 | 8 | pre_event_count | Number of pre-history records. |
| 104 | 8 | post_event_count | Number of post-history records. |
| 112 | 8 | first_sequence | Sequence of first retained successful append. |
| 120 | 8 | end_sequence | Exclusive sequence end. |
| 128 | 8 | trigger_task_start_time_ns | Associated task start timestamp, or zero when unknown. |
| 136 | 4 | trigger_tid | Kernel task ID, or zero when unknown. |
| 140 | 4 | trigger_tgid | Kernel thread-group ID, or zero when unknown. |
| 144 | 2 | trigger_reason | 1 manual; 2 out-of-memory victim marking. |
| 146 | 1 | capture_end_reason | 1 deadline; 2 capacity; 3 shutdown. |
| 147 | 13 | reserved | All zero. |

The header clock domain is Linux CLOCK_MONOTONIC, compatible with
`bpf_ktime_get_ns()`, for the specific boot identified by boot_id.
Task-start timestamps retain the kernel ABI's semantics. There is no
wall-clock anchor in v1.0. IDs and sequences are scoped by session_id, not
globally comparable across daemon restarts. Session IDs are random; boot IDs
are identifiers, not authentication secrets.

For nonempty incidents, first_sequence + total_records = end_sequence
without integer overflow. For both segments empty, both sequence fields
are zero. Sequence numbers count successful recorder appends and are
implicit in payload position, not stored per record. They are not eBPF
transport-loss counters and do not imply contiguous kernel timestamps.
Version 1.0 does not serialize per-incident kernel or recorder loss
counters: completeness with respect to actual kernel events is unknown
from the file alone. The daemon still reports cumulative losses at shutdown.

For an OOM incident, trigger_timestamp_ns is sampled at the kernel hook
and accepted_at_ns is sampled by the userspace Collector at admission.
The associated TID, TGID and task-start timestamp refer to the marked
victim, not the task executing the OOM path. The trigger travels through
a separate control ring; it is not itself a 64-byte process record.
Only an admitted trigger is encoded in the header.

Pre/post segmentation follows Collector ingestion order. A pre-record's
kernel timestamp can be after the trigger timestamp, and a post-record's
timestamp can be earlier due to transport backlog and cross-CPU ordering.
A capacity- or shutdown-limited capture is a valid but truncated capture,
not a malformed file. The deadline must not precede admission; finalization
must not precede admission. For end reason 1, finalization is at or after
the deadline.

## Process record (64 bytes)

The disk record matches the current little-endian x86-64 kernel transport
ABI byte-for-byte, enabling the daemon to borrow initialized chunk prefixes
without repacking. This table, rather than a C/C++ layout, defines disk v1.
Compile-time checks in the writer enforce all field widths and offsets.

| Relative offset | Width | Field |
| ---: | ---: | --- |
| 0 | 8 | timestamp_ns |
| 8 | 8 | start_time_ns |
| 16 | 8 | cgroup_id |
| 24 | 4 | tid |
| 28 | 4 | tgid |
| 32 | 4 | parent_tid |
| 36 | 4 | cpu |
| 40 | 2 | type |
| 42 | 2 | flags (reserved in the current kernel ABI) |
| 44 | 4 | data |
| 48 | 16 | comm (raw bytes) |

Type 1 is fork, 2 exec, 3 exit. Data is zero for fork, old PID for exec,
raw Linux exit_code for exit. IDs are kernel task IDs, not namespace-
translated IDs. On fork, cgroup_id is the executing parent's cgroup, not
necessarily the child's eventual cgroup. comm is a bounded byte array,
not necessarily NUL-terminated or UTF-8. Bytes after the first NUL may be
nonzero. A reader must not read beyond its 16 bytes.

No chunk IDs, chunk metadata, reference counters or unused chunk capacity
appear in the file. The first pre_event_count records belong to the
pre-segment; the remaining post_event_count records are the post-segment.

## Trailer (16 bytes)

| Relative offset | Width | Field |
| ---: | ---: | --- |
| 0 | 8 | ASCII `TMACHEND` (no NUL) |
| 8 | 4 | CRC32C of all header and payload bytes in file order |
| 12 | 4 | Reserved zero |

CRC32C is reflected Castagnoli (polynomial 0x82f63b78), with initial register
0xffffffff and final XOR 0xffffffff. The check vector ASCII `123456789`
produces 0xe3069283. The trailer is excluded from coverage. CRC32C detects
accidental data corruption; it is not cryptographic, does not authenticate
the source, and does not guarantee detection of every possible change.
The writer dispatches to x86 SSE4.2 when available, otherwise a portable
table implementation.

## Reader requirements

Treat the file as untrusted input. Before allocating or accessing payload:

1. Require both framing magics, exact supported version 1.0, fixed sizes,
   zero reserved fields, known metadata reason values and nonzero ID.
2. Bound both counts by 1,048,576 and validate all arithmetic, including
   file size, offsets and sequence end, using checked operations. Require
   exact file length, rejecting trailing bytes as well as truncation.
3. Validate timestamp and sequence constraints described above.
4. Calculate CRC32C over the header and payload, verify the trailer.
5. Decode records by numeric byte offsets rather than by a packed native
   structure or unaligned reference; handle unknown event values safely.

Do not trust a filename alone. A name with the final suffix indicates
successful publication at some point, not verified content integrity.
The analyzer rejects `.part` paths during normal analysis.

## Publication protocol on Linux

The directory is durably provisioned in advance by the administrator,
owned by the effective daemon user, and has permission bits 0700. The
daemon synchronizes entries inside that directory, not its parent
directory creation. Parent path
components must be trusted. The daemon opens a directory fd at startup
with O_DIRECTORY, O_CLOEXEC and O_NOFOLLOW; subsequent file operations
are relative to this fd. Incident files have at most owner read/write
permissions (requested mode 0600, subject to umask).

Final filename: `incident-<32 lowercase session-id hex digits>-<16 lowercase incident-id hex digits>.tmi`.
The incident ID is rendered as a fixed-width hexadecimal number (most
significant digit first). Temporary filename is the final name plus
`.part`; both are in the same directory.

1. Validate sealed metadata and chunk sequence continuity. Construct the
   160-byte header, 16-byte trailer and a fixed array of at most 514 iovecs.
2. Open the temporary name with openat(O_CREAT | O_EXCL | O_WRONLY |
   O_CLOEXEC | O_NOFOLLOW), mode 0600.
3. Write header, initialized pre/post chunk prefixes and trailer with
   writev. Retry interrupted calls and continue after short writes, using
   the same borrowed payload and advancing consumed iovec positions.
4. fdatasync the completed file and check close (do not retry Linux close).
5. Atomically rename the temporary name to the final name with
   renameat2(RENAME_NOREPLACE). No replacement fallback.
6. fsync the directory to confirm persistence of the name.

The worker reports:

- `NotPublished`: no final name was created by this attempt. An owned
  temporary file is unlinked on an ordinary pre-publication failure. A
  cleanup failure is reported separately from the original error.
- `PublishedUnconfirmed`: rename succeeded, but directory sync failed.
  The visible final file remains untouched; durability is uncertain.
- `Durable`: all write, data sync, close, rename and directory sync
  operations succeeded. This is the application's local-filesystem
  durability contract, subject to the filesystem, storage device and
  its flush semantics. Use a pre-provisioned persistent local filesystem
  supporting RENAME_NOREPLACE; network filesystems and tmpfs are not a
  power-loss durability target.

A process crash before publication may leave an incomplete or complete
`.part`. A process crash after rename but before directory sync may leave
the final name visible without confirmed power-loss durability. Automatic
orphan recovery, retention quotas, disk encryption and remote filesystem
support are not part of v1.0. The writer deliberately never cleans up
temporary names it did not itself create.

No additional full-payload userspace copy is made, but CRC reads the
payload and buffered writev still copies bytes into the kernel/page cache.
Filesystem I/O and syncing can be slow; pins remain held until completion.
The Collector continues live recording, and only one incident may be in
flight. Storage failure is reported to Collector, which releases pins and
enters cooldown; failures do not trigger immediate automatic retries.
