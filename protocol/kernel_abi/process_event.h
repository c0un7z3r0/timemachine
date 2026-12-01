
/* SPDX-License-Identifier: BSD-2-Clause */

#ifndef TIMEMACHINE_PROCESS_EVENT_H
#define TIMEMACHINE_PROCESS_EVENT_H

#ifndef __VMLINUX_H__
#include <linux/types.h>
#endif

enum process_event_type {
    PROCESS_EVENT_FORK = 1,
    PROCESS_EVENT_EXEC = 2,
    PROCESS_EVENT_EXIT = 3,
};

struct process_event {
    __u64 timestamp_ns;  // Monotonic timestamp события
    __u64 start_time_ns; // Время создания наблюдаемой задачи
    __u64 cgroup_id;     // Cgroup текущей задачи в контексте hook

    __u32 tid;        // Kernel task PID
    __u32 tgid;       // Thread group ID
    __u32 parent_tid; // TID родительской задачи
    __u32 cpu;        // CPU, на котором выполняется probe

    __u16 type;  // Fork / Exec / Exit
    __u16 flags; // Зарезервировано

    __u32 data; // Event-specific payload

    char comm[16]; // Имя задачи, максимум 16 байт
};

struct process_stats {
    __u64 submitted;
    __u64 dropped;
};

#endif
