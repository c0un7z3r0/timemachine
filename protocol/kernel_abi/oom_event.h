/* SPDX-License-Identifier: BSD-2-Clause */

/** @file
 * @brief Native kernel-to-userspace OOM trigger transport ABI.
 *
 * Separate from the 64-byte process event stream. The persistent incident
 * header already encodes the same identity and kernel trigger timestamp.
 */

#ifndef TIMEMACHINE_OOM_EVENT_H
#define TIMEMACHINE_OOM_EVENT_H

#ifndef __VMLINUX_H__
#include <linux/types.h>
#endif

/** @brief One notification that a task was marked as an OOM victim.
 *
 * All IDs identify the victim, not the execution context of the hook.
 * Timestamp is CLOCK_MONOTONIC-compatible; start_time has the same
 * task_struct semantics as the process lifecycle records.
 */
struct tm_oom_event {
    __u64 timestamp_ns;
    __u64 start_time_ns;
    __u32 tid;
    __u32 tgid;
};

/// Independent per-CPU transport accounting for the OOM notification ring.
struct tm_oom_stats {
    __u64 submitted;
    __u64 dropped;
};

#endif
