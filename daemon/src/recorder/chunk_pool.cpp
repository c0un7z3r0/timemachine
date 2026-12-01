
/* SPDX-License-Identifier: BSD-2-Clause */

#include "timemachine/recorder/chunk_pool.hpp"

#include <cassert>
#include <limits>
#include <stdexcept>

namespace timemachine {

namespace {

std::size_t validate_capacity(std::size_t count)
{
    if (count == 0 || count >= invalid_chunk_id) {
        throw std::invalid_argument{
            "Invalid ChunkPool capacity"
        };
    }

    constexpr auto bytes_per_chunk =
        sizeof(EventChunk)
        + sizeof(ChunkId)
        + sizeof(std::uint32_t);

    if (count >
        std::numeric_limits<std::size_t>::max()
            / bytes_per_chunk) {
        throw std::length_error{
            "ChunkPool size overflow"
        };
    }

    return count;
}

} // namespace

ChunkPool::ChunkPool(std::size_t chunk_count)
    : capacity_{validate_capacity(chunk_count)},
      free_count_{capacity_},
      chunks_{
          std::make_unique<EventChunk[]>(capacity_)
      },
      free_ids_{
          std::make_unique_for_overwrite<ChunkId[]>(
              capacity_
          )
      },
      references_{
          std::make_unique<std::uint32_t[]>(capacity_)
      }
{
    for (std::size_t i = 0; i < capacity_; ++i) {
        free_ids_[i] = static_cast<ChunkId>(
            capacity_ - i - 1
        );
    }
}

const EventChunk& ChunkPool::read_pinned(
    ChunkId id
) const noexcept
{
    assert(id < capacity_);

    return chunks_[id];
}

ChunkId ChunkPool::acquire() noexcept
{
    if (free_count_ == 0) [[unlikely]] {
        return invalid_chunk_id;
    }

    const ChunkId id = free_ids_[--free_count_];

    assert(references_[id] == 0);

    references_[id] = 1;

    return id;
}

void ChunkPool::retain(ChunkId id) noexcept
{
    assert(id < capacity_);
    assert(references_[id] > 0);
    assert(
        references_[id] <
        std::numeric_limits<std::uint32_t>::max()
    );

    ++references_[id];
}

void ChunkPool::release(ChunkId id) noexcept
{
    assert(id < capacity_);
    assert(references_[id] > 0);

    if (--references_[id] == 0) {
        assert(free_count_ < capacity_);

        free_ids_[free_count_++] = id;
    }
}

EventChunk& ChunkPool::get(ChunkId id) noexcept
{
    assert(id < capacity_);
    assert(references_[id] > 0);

    return chunks_[id];
}

const EventChunk& ChunkPool::get(
    ChunkId id
) const noexcept
{
    assert(id < capacity_);
    assert(references_[id] > 0);

    return chunks_[id];
}

std::uint32_t ChunkPool::references(
    ChunkId id
) const noexcept
{
    assert(id < capacity_);

    return references_[id];
}

} // namespace timemachine
