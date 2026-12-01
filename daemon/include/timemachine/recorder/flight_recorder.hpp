
/* SPDX-License-Identifier: BSD-2-Clause */

/** @file
 * Fixed-record circular history used as the single-thread performance baseline.
 */

#pragma once

#include "process_event.h"

#include <cstddef>
#include <cstdint>
#include <cstring>
#include <memory>
#include <span>

namespace timemachine {

/// One aligned event per slot; alignment is a target-specific layout choice.
struct alignas(64) RecorderSlot {
    process_event event;
};

static_assert(sizeof(RecorderSlot) == 64);
static_assert(alignof(RecorderSlot) == 64);

/// Written = retained + overwritten; eviction is normal retention behavior.
struct RecorderStatistics {
    std::uint64_t written{};
    std::uint64_t retained{};
    std::uint64_t overwritten{};
    std::size_t capacity{};
    std::size_t memory_bytes{};
};

/// Borrowed spans in ingestion order, not necessarily timestamp order.
/// Sequence interval is half-open; no ownership or immutability is transferred.
struct RecorderView {
    std::span<const RecorderSlot> first;
    std::span<const RecorderSlot> second;

    std::uint64_t first_sequence{};
    std::uint64_t end_sequence{};

    [[nodiscard]]
    std::size_t size() const noexcept
    {
        return first.size() + second.size();
    }

    [[nodiscard]]
    bool empty() const noexcept
    {
        return size() == 0;
    }
};

/// Single-owner bounded ring. No concurrent append/read is supported.
class FlightRecorder final {
public:
    static constexpr std::size_t default_memory_bytes =
        64ULL * 1024 * 1024;

    /// Allocate at startup; round budget down to a power-of-two slot count.
    /// Throws for a budget smaller than one slot or allocation failure.
    explicit FlightRecorder(
        std::size_t memory_bytes = default_memory_bytes
    );

    ~FlightRecorder() = default;

    FlightRecorder(const FlightRecorder&) = delete;
    FlightRecorder& operator=(const FlightRecorder&) = delete;

    FlightRecorder(FlightRecorder&&) = delete;
    FlightRecorder& operator=(FlightRecorder&&) = delete;

    // Precondition:
    // data points to a validated process_event payload.
    /// Copy one validated record, overwriting the oldest slot when full.
    /// No allocation or synchronization; source must not overlap destination.
    void append(const void* data) noexcept
    {
        const auto index =
            static_cast<std::size_t>(write_sequence_) & mask_;

        std::memcpy(
            &slots_[index].event,
            data,
            sizeof(process_event)
        );

        ++write_sequence_;
    }

    [[nodiscard]]
    RecorderStatistics statistics() const noexcept;

    /// Return a borrowed view; consume before further mutation or destruction.
    [[nodiscard]]
    RecorderView view() const noexcept;

private:
    std::size_t capacity_;
    std::size_t mask_;

    std::unique_ptr<RecorderSlot[]> slots_;

    std::uint64_t write_sequence_{};
};

} // namespace timemachine
