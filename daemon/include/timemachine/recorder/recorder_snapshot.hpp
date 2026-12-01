
/* SPDX-License-Identifier: BSD-2-Clause */

/** @file
 * Fixed-size descriptor for a pinned, immutable sequence of history chunks.
 */

#pragma once

#include "timemachine/recorder/chunk_pool.hpp"

#include <array>
#include <cstddef>
#include <cstdint>
#include <span>

namespace timemachine {

inline constexpr std::size_t max_history_chunks = 256;

class ChunkedFlightRecorder;

/// Non-owning descriptor managed explicitly by ChunkedFlightRecorder.
/// Must remain at a stable address until release; destruction does not unpin.
/// Publish through synchronization before reading from another thread.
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

    /// IDs in ingestion order; valid only while the descriptor remains captured.
    [[nodiscard]]
    std::span<const ChunkId> chunks() const noexcept
    {
        return {chunks_.data(), chunk_count_};
    }

    /// Number of successfully recorded events represented by the descriptor.
    [[nodiscard]]
    std::uint64_t event_count() const noexcept
    {
        return event_count_;
    }

    /// Inclusive first successful-write sequence.
    [[nodiscard]]
    std::uint64_t first_sequence() const noexcept
    {
        return first_sequence_;
    }

    /// Exclusive end sequence; dropped events do not consume sequence numbers.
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
