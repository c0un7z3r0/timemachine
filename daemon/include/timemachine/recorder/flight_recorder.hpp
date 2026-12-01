
/* SPDX-License-Identifier: BSD-2-Clause */

#pragma once

#include "process_event.h"

#include <cstddef>
#include <cstdint>
#include <cstring>
#include <memory>
#include <span>

namespace timemachine {

struct alignas(64) RecorderSlot {
    process_event event;
};

static_assert(sizeof(RecorderSlot) == 64);
static_assert(alignof(RecorderSlot) == 64);

struct RecorderStatistics {
    std::uint64_t written{};
    std::uint64_t retained{};
    std::uint64_t overwritten{};
    std::size_t capacity{};
    std::size_t memory_bytes{};
};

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

class FlightRecorder final {
public:
    static constexpr std::size_t default_memory_bytes =
        64ULL * 1024 * 1024;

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

    [[nodiscard]]
    RecorderView view() const noexcept;

private:
    std::size_t capacity_;
    std::size_t mask_;

    std::unique_ptr<RecorderSlot[]> slots_;

    std::uint64_t write_sequence_{};
};

} // namespace timemachine
