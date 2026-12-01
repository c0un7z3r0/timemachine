
/* SPDX-License-Identifier: BSD-2-Clause */

#pragma once

#include "timemachine/recorder/event_chunk.hpp"

#include <cstddef>
#include <cstdint>
#include <limits>
#include <memory>

namespace timemachine {

using ChunkId = std::uint32_t;

inline constexpr ChunkId invalid_chunk_id =
    std::numeric_limits<ChunkId>::max();

class ChunkPool final {
public:
    explicit ChunkPool(std::size_t chunk_count);

    ~ChunkPool() = default;

    ChunkPool(const ChunkPool&) = delete;
    ChunkPool& operator=(const ChunkPool&) = delete;

    ChunkPool(ChunkPool&&) = delete;
    ChunkPool& operator=(ChunkPool&&) = delete;

    // The caller must guarantee that the chunk remains
    // pinned for the entire duration of access.
    [[nodiscard]]
    const EventChunk& read_pinned(
        ChunkId id
    ) const noexcept;

    [[nodiscard]]
    ChunkId acquire() noexcept;

    void retain(ChunkId id) noexcept;

    void release(ChunkId id) noexcept;

    [[nodiscard]]
    EventChunk& get(ChunkId id) noexcept;

    [[nodiscard]]
    const EventChunk& get(ChunkId id) const noexcept;

    [[nodiscard]]
    std::uint32_t references(ChunkId id) const noexcept;

    [[nodiscard]]
    std::size_t available() const noexcept
    {
        return free_count_;
    }

    [[nodiscard]]
    std::size_t capacity() const noexcept
    {
        return capacity_;
    }

    [[nodiscard]]
    std::size_t memory_bytes() const noexcept
    {
        return capacity_ * (
            sizeof(EventChunk)
            + sizeof(ChunkId)
            + sizeof(std::uint32_t)
        );
    }

private:
    std::size_t capacity_;
    std::size_t free_count_;

    std::unique_ptr<EventChunk[]> chunks_;

    std::unique_ptr<ChunkId[]> free_ids_;

    std::unique_ptr<std::uint32_t[]> references_;
};

} // namespace timemachine
