
/* SPDX-License-Identifier: BSD-2-Clause OR GPL-2.0-only */

#ifndef TIMEMACHINE_COMMON_BPF_H
#define TIMEMACHINE_COMMON_BPF_H

#include "vmlinux.h"

#include <bpf/bpf_helpers.h>
#include <bpf/bpf_core_read.h>
#include <bpf/bpf_tracing.h>

#include "process_event.h"

_Static_assert(
    sizeof(struct process_event) == 64,
    "Invalid process event ABI"
);

_Static_assert(
    sizeof(struct process_stats) == 16,
    "Invalid process stats ABI"
);

_Static_assert(
    sizeof(((struct task_struct *)0)->comm) ==
    sizeof(((struct process_event *)0)->comm),
    "Task comm size mismatch"
);

#endif
