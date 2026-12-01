
/* SPDX-License-Identifier: BSD-2-Clause */

#pragma once

#include "timemachine/recorder/chunk_pool.hpp"
#include "timemachine/recorder/recorder_snapshot.hpp"

#include <array>
#include <cstddef>
#include <cstdint>

namespace timemachine {

struct ChunkedRecorderStatistics {
    std::uint64_t written{};
    std::uint64_t retained{};
    std::uint64_t overwritten{};
    std::uint64_t dropped{};

    std::uint64_t rotations{};
    std::uint64_t snapshots_created{};
    std::uint64_t snapshots_rejected{};

    std::size_t history_chunks{};
    std::size_t pool_capacity{};
    std::size_t pool_available{};
    std::size_t memory_bytes{};
};

class ChunkedFlightRecorder final {
public:
    static constexpr std::size_t default_pool_chunks =
        max_history_chunks * 2;

    explicit ChunkedFlightRecorder(
        std::size_t history_capacity = max_history_chunks,
        std::size_t pool_capacity = default_pool_chunks
    );

    ~ChunkedFlightRecorder() = default;

    ChunkedFlightRecorder(
        const ChunkedFlightRecorder&
    ) = delete;

    ChunkedFlightRecorder& operator=(
        const ChunkedFlightRecorder&
    ) = delete;

    ChunkedFlightRecorder(
        ChunkedFlightRecorder&&
    ) = delete;

    ChunkedFlightRecorder& operator=(
        ChunkedFlightRecorder&&
    ) = delete;

    void append(const void* data) noexcept
    {
        if (active_ == nullptr || active_->full())
            [[unlikely]] {
            if (!rotate()) {
                ++dropped_;
                return;
            }
        }

        active_->append_unchecked(data);

        ++written_;
    }

    [[nodiscard]]
    bool capture(RecorderSnapshot& snapshot) noexcept;

    void release(RecorderSnapshot& snapshot) noexcept;

    [[nodiscard]]
    const EventChunk& chunk(
        ChunkId id
    ) const noexcept
    {
        return pool_.get(id);
    }

    [[nodiscard]]
    ChunkedRecorderStatistics statistics() const noexcept;

private:
    [[nodiscard]]
    bool rotate() noexcept;

    void evict_oldest() noexcept;

    void seal_active() noexcept;

    ChunkPool pool_;

    std::array<ChunkId, max_history_chunks> history_;

    std::size_t history_capacity_;
    std::size_t history_mask_;

    std::size_t history_head_{};
    std::size_t history_count_{};

    EventChunk* active_{};
    ChunkId active_id_{invalid_chunk_id};

    RecorderSnapshot* outstanding_snapshot_{};

    std::uint64_t written_{};
    std::uint64_t overwritten_{};
    std::uint64_t dropped_{};
    std::uint64_t rotations_{};

    std::uint64_t snapshots_created_{};
    std::uint64_t snapshots_rejected_{};
};

} // namespace timemachine
