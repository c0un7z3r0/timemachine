
/* SPDX-License-Identifier: BSD-2-Clause */

#pragma once

#include "timemachine/recorder/chunk_pool.hpp"

#include <array>
#include <cstddef>
#include <cstdint>
#include <span>

namespace timemachine {

inline constexpr std::size_t max_history_chunks = 256;

class ChunkedFlightRecorder;

class RecorderSnapshot final {
public:
    RecorderSnapshot() = default;

    RecorderSnapshot(const RecorderSnapshot&) = delete;
    RecorderSnapshot& operator=(
        const RecorderSnapshot&
    ) = delete;

    RecorderSnapshot(RecorderSnapshot&&) = delete;
    RecorderSnapshot& operator=(
        RecorderSnapshot&&
    ) = delete;

    [[nodiscard]]
    bool valid() const noexcept
    {
        return valid_;
    }

    [[nodiscard]]
    std::span<const ChunkId> chunks() const noexcept
    {
        return {chunks_.data(), chunk_count_};
    }

    [[nodiscard]]
    std::uint64_t event_count() const noexcept
    {
        return event_count_;
    }

    [[nodiscard]]
    std::uint64_t first_sequence() const noexcept
    {
        return first_sequence_;
    }

    [[nodiscard]]
    std::uint64_t end_sequence() const noexcept
    {
        return end_sequence_;
    }

private:
    friend class ChunkedFlightRecorder;

    std::array<ChunkId, max_history_chunks> chunks_;

    std::size_t chunk_count_{};

    std::uint64_t event_count_{};
    std::uint64_t first_sequence_{};
    std::uint64_t end_sequence_{};

    bool valid_{};
};

} // namespace timemachine
