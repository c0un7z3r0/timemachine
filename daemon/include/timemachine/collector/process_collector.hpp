
/* SPDX-License-Identifier: BSD-2-Clause */

/** @file
 * Single-owner libbpf lifecycle and borrowed event delivery interface.
 */

#pragma once

#include <cstddef>
#include <cstdint>
#include <memory>

namespace timemachine {

/// Cumulative kernel submissions/reservation failures and userspace callback counts.
/// Received counts size-valid records; malformed counts rejected payload sizes.
struct CollectorStatistics {
    std::uint64_t submitted{};
    std::uint64_t dropped{};
    std::uint64_t received{};
    std::uint64_t malformed{};
};

/// Owns BPF resources; all operations must run on one owner thread.
/// The callback context must outlive polling and explicit stop/drain.
class ProcessCollector final {
public:
    /// Synchronous callback for size-valid payloads. Data is borrowed only for
    /// the duration of the call; copy it to retain it. Null callback enables counting.
    using EventCallback = void (*)(
        void* context,
        const void* data,
        std::size_t size
    ) noexcept;

    /// Construct without loading BPF; may allocate implementation storage.
    ProcessCollector(
        EventCallback callback,
        void* context
    );

    /// Detach and release resources; does not promise to drain pending records.
    ~ProcessCollector();

    ProcessCollector(const ProcessCollector&) = delete;
    ProcessCollector& operator=(
        const ProcessCollector&
    ) = delete;

    ProcessCollector(ProcessCollector&&) = delete;
    ProcessCollector& operator=(
        ProcessCollector&&
    ) = delete;

    /// Open, load, initialize consumer and attach. Returns zero or negative error.
    /// A successfully started collector cannot be restarted.
    [[nodiscard]]
    int start() noexcept;

    /// Consume available records, waiting up to timeout_ms for readiness.
    /// Returns consumed count or negative error; callback processing can exceed timeout.
    [[nodiscard]]
    int poll(int timeout_ms) noexcept;

    /**
     * @brief Consume at most max_records delivered records per invocation.
     *
     * Check queued data before waiting for a notification, then consume again
     * after readiness or timeout. This avoids stranding backlog after a
     * bounded read with adaptive BPF wakeups. The timeout must be nonnegative
     * and max_records must be in [1, INT_MAX]. Returns count or negative error.
     * Bounds callbacks, not elapsed time; discarded records do not invoke the
     * callback. Owner thread only; no new work per event.
     */
    [[nodiscard]]
    int poll_bounded(
        int timeout_ms,
        std::size_t max_records
    ) noexcept;

    /// Detach and attempt to drain available records; zero or negative error.
    /// Repeated stop after transition to Stopped is a no-op.
    [[nodiscard]]
    int stop() noexcept;

    /// Aggregate per-CPU map values and local counters. May allocate; not a
    /// coherent live snapshot. Output is assigned only on success.
    [[nodiscard]]
    int statistics(
        CollectorStatistics& result
    ) const;

private:
    struct Impl;

    std::unique_ptr<Impl> impl_;
};

} // namespace timemachine
