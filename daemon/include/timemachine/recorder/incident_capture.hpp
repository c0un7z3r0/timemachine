
/* SPDX-License-Identifier: BSD-2-Clause */

#pragma once

#include "timemachine/recorder/chunk_pool.hpp"

#include <array>
#include <cassert>
#include <cstddef>
#include <cstdint>
#include <span>

namespace timemachine {

/**
 * @brief Maximum number of chunks retained by each
 *        incident capture segment.
 *
 * The pre-incident and post-incident segments have
 * independent limits to preserve a bounded memory budget.
 */
inline constexpr std::size_t incident_segment_capacity =
    256;

/**
 * @brief Fixed-capacity descriptor of retained event chunks.
 *
 * This descriptor does not modify reference counters.
 * Its owner must retain a chunk before inserting its ID
 * and release the corresponding reference before clearing
 * or destroying the descriptor.
 *
 * Thread safety:
 * Mutable access is restricted to the Collector thread.
 * Read-only access from another thread requires immutable
 * publication and a valid chunk lifetime guarantee.
 */
class IncidentSegment final {
public:
    IncidentSegment() = default;

    IncidentSegment(const IncidentSegment&) = delete;
    IncidentSegment& operator=(
        const IncidentSegment&
    ) = delete;

    /**
     * @brief Append an already retained, sealed chunk.
     *
     * @return False if the descriptor has reached capacity.
     *
     * Failure leaves the descriptor unchanged. The caller
     * remains responsible for the chunk reference.
     */
    [[nodiscard]]
    bool append(
        ChunkId id,
        std::uint32_t event_count
    ) noexcept
    {
        assert(id != invalid_chunk_id);
        assert(event_count > 0);
        assert(event_count <= records_per_chunk);

        if (full()) [[unlikely]] {
            return false;
        }

        chunks_[count_++] = id;
        event_count_ += event_count;

        return true;
    }

    /// Return chunk identifiers in recorder sequence order.
    [[nodiscard]]
    std::span<const ChunkId> chunks() const noexcept
    {
        return {chunks_.data(), count_};
    }

    [[nodiscard]]
    bool full() const noexcept
    {
        return count_ == chunks_.size();
    }

    [[nodiscard]]
    bool empty() const noexcept
    {
        return count_ == 0;
    }

    [[nodiscard]]
    std::uint64_t event_count() const noexcept
    {
        return event_count_;
    }

    /**
     * @brief Reset the descriptor without touching payload.
     *
     * @pre All references represented by this descriptor
     *      have already been released or transferred.
     */
    void clear() noexcept
    {
        count_ = 0;
        event_count_ = 0;
    }

private:
    // Only the initialized prefix [0, count_) is readable.
    std::array<ChunkId, incident_segment_capacity> chunks_;

    std::size_t count_{};
    std::uint64_t event_count_{};
};

} // namespace timemachine
