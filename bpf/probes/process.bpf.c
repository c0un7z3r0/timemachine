
/* SPDX-License-Identifier: BSD-2-Clause OR GPL-2.0-only */

/** @file
 * BTF tracepoint probes for task lifecycle events.
 * The kernel path reserves transport space, fills it directly and publishes it;
 * there is no history retention or blocking userspace work here.
 */

#include "common.bpf.h"

/// Shared MPSC transport capacity in bytes, not a history retention budget.
#define RINGBUF_CAPACITY (4U * 1024U * 1024U)

struct {
    __uint(type, BPF_MAP_TYPE_RINGBUF);
    __uint(max_entries, RINGBUF_CAPACITY);
} events SEC(".maps");

/// One counter pair per possible CPU avoids a shared global counter cache line.
struct {
    __uint(type, BPF_MAP_TYPE_PERCPU_ARRAY);
    __uint(max_entries, 1);
    __type(key, __u32);
    __type(value, struct process_stats);
} stats SEC(".maps");

/// Lookup may return NULL; event delivery must not depend on accounting.
static __always_inline
struct process_stats *get_stats(void)
{
    const __u32 key = 0;

    return bpf_map_lookup_elem(&stats, &key);
}

/// Emit one fixed-size record. Return zero even on transport exhaustion;
/// failed reservations are counted rather than retried in the probe.
static __always_inline
int emit_process_event(
    struct task_struct *task,
    __u32 parent_tid,
    __u16 type,
    __u32 data
)
{
    struct process_stats *counters = get_stats();

    struct process_event *event =
        bpf_ringbuf_reserve(
            &events,
            sizeof(struct process_event),
            0
        );

    /// A full ring or other reservation failure must not block the observed task.
    if (!event) {
        if (counters) {
            __atomic_fetch_add(
                &counters->dropped,
                1,
                __ATOMIC_RELAXED
            );
        }

        return 0;
    }

    /// Sample after reservation; timestamps need not match cross-CPU reservation order.
    event->timestamp_ns = bpf_ktime_get_ns();

    /// Direct BTF field reads avoid helper-based copies for these scalar fields.
    event->start_time_ns = task->start_time;

    /// This identifies the executing task, which on fork is not necessarily the child.
    event->cgroup_id = bpf_get_current_cgroup_id();

    event->tid = task->pid;
    event->tgid = task->tgid;

    event->parent_tid = parent_tid;
    event->cpu = bpf_get_smp_processor_id();

    event->type = type;
    event->flags = 0;
    event->data = data;

    /// Copy all 16 bytes, not a normalized C string; trailing bytes may be nonzero.
    __builtin_memcpy(
        event->comm,
        task->comm,
        sizeof(event->comm)
    );

    /// Publish the initialized payload with default adaptive wakeup behavior.
    /// The pointer must not be accessed after submission.
    bpf_ringbuf_submit(event, 0);

    /// Relaxed accounting is independent of ring publication; atomic updates
    /// avoid lost increments if execution nests on the same CPU.
    if (counters) {
        __atomic_fetch_add(
            &counters->submitted,
            1,
            __ATOMIC_RELAXED
        );
    }

    return 0;
}

/// Subject is the new task; parent_tid identifies the creator at this hook.
SEC("tp_btf/sched_process_fork")
int BPF_PROG(
    on_process_fork,
    struct task_struct *parent,
    struct task_struct *child
)
{
    return emit_process_event(
        child,
        parent->pid,
        PROCESS_EVENT_FORK,
        0
    );
}

/// Record the post-exec task and old PID, which may differ after de-threading.
SEC("tp_btf/sched_process_exec")
int BPF_PROG(
    on_process_exec,
    struct task_struct *task,
    pid_t old_pid,
    struct linux_binprm *bprm
)
{
    return emit_process_event(
        task,
        BPF_CORE_READ(task, real_parent, pid),
        PROCESS_EVENT_EXEC,
        (__u32)old_pid
    );
}

/// Record task exit, including individual threads, with raw kernel exit status.
SEC("tp_btf/sched_process_exit")
int BPF_PROG(
    on_process_exit,
    struct task_struct *task
)
{
    return emit_process_event(
        task,
        BPF_CORE_READ(task, real_parent, pid),
        PROCESS_EVENT_EXIT,
        (__u32)task->exit_code
    );
}

/// Kernel-recognized dual license declaration for BPF loading.
char LICENSE[] SEC("license") = "Dual BSD/GPL";
