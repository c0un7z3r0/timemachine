
/* SPDX-License-Identifier: BSD-2-Clause OR GPL-2.0-only */

/** @file
 * Shared BPF compilation environment and kernel/userspace ABI checks.
 * Generated vmlinux.h supplies BTF types and CO-RE access annotations.
 */

#ifndef TIMEMACHINE_COMMON_BPF_H
#define TIMEMACHINE_COMMON_BPF_H

#include "vmlinux.h"

#include <bpf/bpf_helpers.h>
#include <bpf/bpf_core_read.h>
#include <bpf/bpf_tracing.h>

#include "process_event.h"

/// Keep the transport payload fixed across the BPF and C++ builds.
_Static_assert(
    sizeof(struct process_event) == 64,
    "Invalid process event ABI"
);

_Static_assert(
    sizeof(struct process_stats) == 16,
    "Invalid process stats ABI"
);

/// The direct comm copy assumes the source array has the same extent.
_Static_assert(
    sizeof(((struct task_struct *)0)->comm) ==
    sizeof(((struct process_event *)0)->comm),
    "Task comm size mismatch"
);

#endif
