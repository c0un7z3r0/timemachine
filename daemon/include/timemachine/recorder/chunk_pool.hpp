
/* SPDX-License-Identifier: BSD-2-Clause */

/** @file
 * Preallocated chunk storage with owner-thread reference accounting.
 */

#pragma once

#include "timemachine/recorder/event_chunk.hpp"

#include <cstddef>
#include <cstdint>
#include <limits>
#include <memory>

namespace timemachine {

/// Pool-local index; IDs are recycled and do not encode a generation.
using ChunkId = std::uint32_t;

inline constexpr ChunkId invalid_chunk_id =
    std::numeric_limits<ChunkId>::max();

/// Stable addresses and O(1) LIFO allocation/recycling. Ownership metadata
/// is single-threaded; readers may access pinned immutable payloads only
/// through an accessor that does not read mutable ownership metadata.
class ChunkPool final {
public:
    /// Allocate all arrays; throws on invalid capacity or allocation failure.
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

    /// Take one free ID with one reference, or return invalid_chunk_id.
    /// Does not reset payload or metadata.
    [[nodiscard]]
    ChunkId acquire() noexcept;

    /// Add a reference to a live ID; owner thread only.
    void retain(ChunkId id) noexcept;

    /// Drop one live reference; recycle ID when the last reference is removed.
    void release(ChunkId id) noexcept;

    /// Owner-thread access; mutation requires exclusive writer ownership.
    [[nodiscard]]
    EventChunk& get(ChunkId id) noexcept;

    /// Owner-thread access in this implementation: the debug assertion reads
    /// mutable reference counters. Not safe for concurrent worker access.
    [[nodiscard]]
    const EventChunk& get(ChunkId id) const noexcept;

    /// Owner-thread diagnostic query; not an atomic lifetime check.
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

    /// Array storage only; excludes allocator and object overhead.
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
