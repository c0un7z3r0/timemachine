/* SPDX-License-Identifier: BSD-2-Clause OR GPL-2.0-only */

/** @file
 * @brief Observe kernel OOM victim marking without changing the OOM decision.
 *
 * A separate transport prevents process-event backlog from exhausting the
 * control notification capacity. No task pointers cross the kernel ABI.
 */

#include "vmlinux.h"

#include <bpf/bpf_helpers.h>
#include <bpf/bpf_tracing.h>

#include "oom_event.h"

_Static_assert(sizeof(struct tm_oom_event) == 24, "Invalid OOM event ABI");
_Static_assert(sizeof(struct tm_oom_stats) == 16, "Invalid OOM stats ABI");

/// 64 KiB; each 24-byte record consumes 32 bytes including its ring header.
#define OOM_RING_CAPACITY (64U * 1024U)

struct {
    __uint(type, BPF_MAP_TYPE_RINGBUF);
    __uint(max_entries, OOM_RING_CAPACITY);
} oom_events SEC(".maps");

/// Avoid global atomic contention; account independently of process events.
struct {
    __uint(type, BPF_MAP_TYPE_PERCPU_ARRAY);
    __uint(max_entries, 1);
    __type(key, __u32);
    __type(value, struct tm_oom_stats);
} oom_counters SEC(".maps");

/**
 * @brief Report a newly marked OOM victim on kernels exposing a task pointer.
 *
 * Consume only the first BTF argument; the UID argument is not needed.
 * Read the victim directly through the typed tracepoint argument, like the
 * lifecycle probes. bpf_get_current_pid_tgid() would identify the caller,
 * which need not be the OOM victim.
 *
 * Reservation failure is counted and never retried. The consumer polls this
 * ring at process batch boundaries, so no additional wakeup is requested.
 */
SEC("tp_btf/mark_victim")
int BPF_PROG(on_oom_victim, struct task_struct *victim)
{
    const __u32 key = 0;
    struct tm_oom_stats *counters = bpf_map_lookup_elem(&oom_counters, &key);

    struct tm_oom_event *event = bpf_ringbuf_reserve(
        &oom_events,
        sizeof(struct tm_oom_event),
        0
    );

    if (!event) {
        if (counters) {
            __atomic_fetch_add(&counters->dropped, 1, __ATOMIC_RELAXED);
        }
        return 0;
    }

    /// Initialize all 24 bytes before publishing the borrowed ring record.
    event->timestamp_ns = bpf_ktime_get_ns();
    event->start_time_ns = victim->start_time;
    event->tid = victim->pid;
    event->tgid = victim->tgid;

    bpf_ringbuf_submit(event, BPF_RB_NO_WAKEUP);

    if (counters) {
        __atomic_fetch_add(&counters->submitted, 1, __ATOMIC_RELAXED);
    }

    return 0;
}

/// Kernel-recognized GPL-compatible dual-license declaration.
char LICENSE[] SEC("license") = "Dual BSD/GPL";
