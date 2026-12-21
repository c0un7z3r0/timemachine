/* SPDX-License-Identifier: BSD-2-Clause */

/** @file
 * @brief Optional single-owner BPF OOM notification source.
 */

#pragma once

#include "timemachine/incident/incident_types.hpp"

#include <cstddef>
#include <cstdint>
#include <memory>

namespace timemachine {

/** @brief Cumulative OOM control-transport accounting, independent of lifecycle records. */
struct OomCollectorStatistics {
    std::uint64_t submitted{};       ///< Kernel ring submissions.
    std::uint64_t dropped{};         ///< Kernel reservation failures.
    std::uint64_t received{};        ///< Valid decoded notifications, including shutdown drain.
    std::uint64_t malformed{};       ///< Invalid length or victim identity.
    std::uint64_t ignored_on_stop{}; ///< Valid notifications drained without dispatch.
};

/**
 * @brief Load and consume a separate BTF tracepoint and ring buffer.
 *
 * All methods are called by the existing Collector thread. No additional
 * thread, process-event branch, lock or per-notification allocation.
 * The callback context remains alive until stop() or destruction.
 */
class OomCollector final {
public:
    /// Maximum callbacks per control boundary; prevent starvation of process batches.
    static constexpr std::size_t batch_limit = 32;

    /// Called synchronously during consume(), never during shutdown drain.
    /// The trigger reference is valid only for the duration of this call.
    using TriggerCallback = void (*)(void*, const IncidentTrigger&) noexcept;

    /// Allocate the implementation but do not open or attach BPF.
    OomCollector(TriggerCallback callback, void* context);

    /// Detach via RAII; explicit stop() is required for drain accounting.
    ~OomCollector();

    OomCollector(const OomCollector&) = delete;
    OomCollector& operator=(const OomCollector&) = delete;
    OomCollector(OomCollector&&) = delete;
    OomCollector& operator=(OomCollector&&) = delete;

    /// Load, prepare consumer, attach. Failure is explicit; no silent fallback.
    [[nodiscard]] int start() noexcept;

    /// Nonblocking bounded consumption at a process-batch boundary.
    /// Returns delivered callback count (including malformed), or negative error.
    [[nodiscard]] int consume() noexcept;

    /// Detach and best-effort drain without admitting any new incidents.
    /// Repeated stop after transition to Stopped is a no-op.
    [[nodiscard]] int stop() noexcept;

    /// Aggregate per-CPU counters after stop; assign output only on success.
    /// May allocate scratch storage; not a coherent snapshot while running.
    [[nodiscard]] int statistics(OomCollectorStatistics& result) const;

private:
    struct Impl;
    std::unique_ptr<Impl> impl_;
};

} // namespace timemachine
