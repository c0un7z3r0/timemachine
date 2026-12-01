
/* SPDX-License-Identifier: BSD-2-Clause */

/** @file
 * Native kernel-to-userspace transport ABI. This is not a versioned disk format.
 * Current layout is 64 bytes on the supported x86-64 target.
 */

#ifndef TIMEMACHINE_PROCESS_EVENT_H
#define TIMEMACHINE_PROCESS_EVENT_H

/// Avoid redefining kernel integer types when included after generated vmlinux.h.
#ifndef __VMLINUX_H__
#include <linux/types.h>
#endif

/// Stable numeric discriminants for the current transport ABI.
enum process_event_type {
    PROCESS_EVENT_FORK = 1,
    PROCESS_EVENT_EXEC = 2,
    PROCESS_EVENT_EXIT = 3,
};

/// One observed task event; IDs are kernel task IDs, not namespace-translated IDs.
/// Timestamp uses monotonic kernel time; start_time helps distinguish PID reuse.
/// parent_tid is the creator on fork and real_parent PID on exec/exit.
/// data is zero on fork, old PID on exec and raw exit_code on exit.
/// comm is a bounded byte array, not necessarily a NUL-terminated string.
struct process_event {
    __u64 timestamp_ns;  // Monotonic event timestamp
    __u64 start_time_ns; // Observed task start time
    __u64 cgroup_id;     // Cgroup of current task at hook

    __u32 tid;        // Kernel task PID
    __u32 tgid;       // Thread group ID
    __u32 parent_tid; // Parent or creator TID
    __u32 cpu;        // CPU executing the probe

    __u16 type;  // Fork / Exec / Exit
    __u16 flags; // Reserved

    __u32 data; // Event-specific payload

    char comm[16]; // Task name, bounded to 16 bytes
};

/// Per-CPU cumulative counters: successful submissions and failed reservations.
/// These do not count userspace history eviction or malformed records.
struct process_stats {
    __u64 submitted;
    __u64 dropped;
};

#endif
