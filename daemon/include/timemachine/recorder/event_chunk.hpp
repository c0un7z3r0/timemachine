
/* SPDX-License-Identifier: BSD-2-Clause */

#pragma once

#include "process_event.h"

#include <array>
#include <cstddef>
#include <cstdint>
#include <cstring>
#include <span>
#include <type_traits>

namespace timemachine {

inline constexpr std::size_t cache_line_size = 64;

inline constexpr std::size_t chunk_payload_bytes =
    256ULL * 1024;

struct alignas(cache_line_size) ChunkRecord {
    process_event event;
};

static_assert(sizeof(ChunkRecord) == 64);
static_assert(alignof(ChunkRecord) == 64);

static_assert(
    std::is_trivially_copyable_v<ChunkRecord>
);

inline constexpr std::size_t records_per_chunk =
    chunk_payload_bytes / sizeof(ChunkRecord);

static_assert(records_per_chunk == 4096);

struct alignas(cache_line_size) ChunkMetadata {
    std::uint64_t first_sequence;
    std::uint32_t count;
};

static_assert(sizeof(ChunkMetadata) == 64);

struct alignas(cache_line_size) EventChunk {
    ChunkMetadata metadata;

    std::array<
        ChunkRecord,
        records_per_chunk
    > records;

    void reset(std::uint64_t sequence) noexcept
    {
        metadata.first_sequence = sequence;
        metadata.count = 0;
    }

    [[nodiscard]]
    bool full() const noexcept
    {
        return metadata.count == records_per_chunk;
    }

    [[nodiscard]]
    bool empty() const noexcept
    {
        return metadata.count == 0;
    }

    // Preconditions:
    // - The chunk is exclusively owned by the writer.
    // - The chunk is not full.
    // - data points to a validated process_event.
    void append_unchecked(const void* data) noexcept
    {
        std::memcpy(
            &records[metadata.count].event,
            data,
            sizeof(process_event)
        );

        ++metadata.count;
    }

    [[nodiscard]]
    std::span<const ChunkRecord> view() const noexcept
    {
        return {
            records.data(),
            metadata.count
        };
    }

    [[nodiscard]]
    std::uint64_t end_sequence() const noexcept
    {
        return metadata.first_sequence
            + metadata.count;
    }
};

static_assert(
    offsetof(EventChunk, records) == cache_line_size
);

static_assert(
    sizeof(EventChunk) ==
        chunk_payload_bytes + cache_line_size
);

} // namespace timemachine
