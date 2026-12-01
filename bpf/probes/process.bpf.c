
// SPDX-License-Identifier: BSD-2-Clause OR GPL-2.0-only

#include "common.bpf.h"

#define RINGBUF_CAPACITY (4U * 1024U * 1024U)

struct {
    __uint(type, BPF_MAP_TYPE_RINGBUF);
    __uint(max_entries, RINGBUF_CAPACITY);
} events SEC(".maps");

struct {
    __uint(type, BPF_MAP_TYPE_PERCPU_ARRAY);
    __uint(max_entries, 1);
    __type(key, __u32);
    __type(value, struct process_stats);
} stats SEC(".maps");

static __always_inline
struct process_stats *get_stats(void)
{
    const __u32 key = 0;

    return bpf_map_lookup_elem(&stats, &key);
}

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

    if (!event) {
        if (counters)
            __sync_fetch_and_add(
                &counters->dropped, 1
            );

        return 0;
    }

    event->timestamp_ns = bpf_ktime_get_ns();

    event->start_time_ns =
        BPF_CORE_READ(task, start_time);

    event->cgroup_id =
        bpf_get_current_cgroup_id();

    event->tid = BPF_CORE_READ(task, pid);
    event->tgid = BPF_CORE_READ(task, tgid);

    event->parent_tid = parent_tid;
    event->cpu = bpf_get_smp_processor_id();

    event->type = type;
    event->flags = 0;
    event->data = data;

    __builtin_memset(
        event->comm, 0, sizeof(event->comm)
    );

    BPF_CORE_READ_STR_INTO(
        &event->comm, task, comm
    );

    bpf_ringbuf_submit(event, 0);

    if (counters)
        __sync_fetch_and_add(
            &counters->submitted, 1
        );

    return 0;
}

SEC("tp_btf/sched_process_fork")
int BPF_PROG(
    on_process_fork,
    struct task_struct *parent,
    struct task_struct *child
)
{
    return emit_process_event(
        child,
        BPF_CORE_READ(parent, pid),
        PROCESS_EVENT_FORK,
        0
    );
}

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
        (__u32)BPF_CORE_READ(task, exit_code)
    );
}

char LICENSE[] SEC("license") = "Dual BSD/GPL";
