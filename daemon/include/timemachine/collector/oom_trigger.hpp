/* SPDX-License-Identifier: BSD-2-Clause */

/** @file
 * @brief Decode the small control ABI without linking libbpf.
 */

#pragma once

#include "oom_event.h"
#include "timemachine/incident/incident_types.hpp"

#include <bit>
#include <cstddef>
#include <cstring>
#include <optional>
#include <type_traits>

namespace timemachine {

/// This is the native little-endian x86-64 transport, not a disk struct.
static_assert(std::endian::native == std::endian::little);
static_assert(sizeof(tm_oom_event) == 24);
static_assert(alignof(tm_oom_event) == 8);
static_assert(offsetof(tm_oom_event, timestamp_ns) == 0);
static_assert(offsetof(tm_oom_event, start_time_ns) == 8);
static_assert(offsetof(tm_oom_event, tid) == 16);
static_assert(offsetof(tm_oom_event, tgid) == 20);
static_assert(std::is_trivially_copyable_v<tm_oom_event>);
static_assert(sizeof(tm_oom_stats) == 16);

/**
 * @brief Decode a size-valid notification into a value-owned trigger.
 *
 * The mapped ring record is borrowed only during the callback. A small
 * memcpy avoids alignment and C++ object lifetime assumptions, and is
 * performed only on the rare OOM path. Zero victim identifiers are invalid;
 * zero timestamps are not rejected because the format permits them.
 */
[[nodiscard]] inline std::optional<IncidentTrigger> decode_oom_trigger(
    const void* data,
    std::size_t size
) noexcept
{
    if (data == nullptr || size != sizeof(tm_oom_event)) {
        return std::nullopt;
    }

    tm_oom_event event;
    std::memcpy(&event, data, sizeof(event));

    if (event.tid == 0 || event.tgid == 0) {
        return std::nullopt;
    }

    return IncidentTrigger{
        .timestamp_ns = event.timestamp_ns,
        .reason = TriggerReason::OutOfMemory,
        .tid = event.tid,
        .tgid = event.tgid,
        .task_start_time_ns = event.start_time_ns
    };
}

} // namespace timemachine
