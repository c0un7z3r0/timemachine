
/* SPDX-License-Identifier: BSD-2-Clause */

#pragma once

#include <cstdint>

namespace timemachine {

/**
 * @file incident_types.hpp
 * @brief Internal types describing incident capture and its lifecycle.
 *
 * These types belong to the userspace incident engine.
 * Their native memory representation is not a persistent
 * file format or a stable external ABI.
 */

using IncidentId = std::uint64_t;

/**
 * @brief Identifies the condition that initiated an incident.
 *
 * Explicit values simplify diagnostics and future mapping
 * to the versioned incident file format.
 */
enum class TriggerReason : std::uint16_t {
    Manual = 1,
    OutOfMemory = 2,
};

/**
 * @brief Collector-owned incident lifecycle state.
 *
 * All state transitions must be performed by the Collector
 * thread. Storage workers report completion through the
 * mailbox rather than modifying this state directly.
 */
enum class IncidentState : std::uint8_t {
    Idle,
    Capturing,
    PendingStorage,
    Persisting,
    Cooldown,
};

/**
 * @brief Reason why post-incident capture was terminated.
 *
 * A capacity-limited capture is valid but incomplete.
 * Consumers must not interpret it as a complete time window.
 */
enum class CaptureEndReason : std::uint8_t {
    DeadlineReached = 1,
    CapacityReached = 2,
    Shutdown = 3,
};

/**
 * @brief Description of an incident trigger.
 *
 * Timestamps use the CLOCK_MONOTONIC clock domain,
 * compatible with timestamps from bpf_ktime_get_ns().
 */
struct IncidentTrigger {
    std::uint64_t timestamp_ns{};

    TriggerReason reason{TriggerReason::Manual};

    /// Kernel task ID associated with the trigger, if known.
    std::uint32_t tid{};

    /// Kernel thread-group ID, if known.
    std::uint32_t tgid{};

    /// Task creation timestamp used to disambiguate PID reuse.
    std::uint64_t task_start_time_ns{};
};

/**
 * @brief Configurable incident capture policy.
 *
 * Durations are expressed in nanoseconds to avoid implicit
 * conversions between different time units.
 */
struct IncidentPolicy {
    std::uint64_t post_duration_ns{
        10'000'000'000ULL
    };

    std::uint64_t cooldown_ns{
        30'000'000'000ULL
    };
};

/**
 * @brief Metadata associated with a captured incident.
 *
 * Event payload ownership is managed separately by the
 * recorder. This structure does not own any event memory.
 */
struct IncidentMetadata {
    IncidentId id{};

    IncidentTrigger trigger{};

    /// Userspace time at which capture was accepted.
    std::uint64_t accepted_at_ns{};

    /// Requested end of the post-incident capture window.
    std::uint64_t deadline_ns{};

    /// Actual time at which capture was finalized.
    std::uint64_t finalized_at_ns{};

    std::uint64_t pre_event_count{};
    std::uint64_t post_event_count{};

    CaptureEndReason end_reason{
        CaptureEndReason::DeadlineReached
    };
};

/**
 * @brief Cumulative incident lifecycle counters.
 *
 * Access is restricted to the Collector thread unless
 * an external synchronization mechanism is provided.
 */
struct IncidentStatistics {
    std::uint64_t triggers_received{};
    std::uint64_t triggers_accepted{};
    std::uint64_t rejected_busy{};
    std::uint64_t rejected_cooldown{};
    std::uint64_t rejected_capture{};

    std::uint64_t captures_completed{};
    std::uint64_t captures_truncated{};

    std::uint64_t storage_completed{};
    std::uint64_t storage_failed{};
};

} // namespace timemachine
