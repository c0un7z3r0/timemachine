
/* SPDX-License-Identifier: BSD-2-Clause */

/** @file
 * Bounded chunk history with explicit pinning of one outstanding snapshot.
 */

#pragma once

#include "timemachine/recorder/chunk_pool.hpp"
#include "timemachine/recorder/recorder_snapshot.hpp"

#include <array>
#include <cstddef>
#include <cstdint>

namespace timemachine {

/// Written = retained + overwritten. Dropped counts failed recorder appends,
/// not kernel transport loss. Rotations include initial acquisition.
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

/// Collector owns all mutation and reference accounting. History contains
/// the active chunk and sealed chunks; snapshots pin sealed chunks separately.
/// Concurrent readers require safe publication and a race-free payload accessor.
class ChunkedFlightRecorder final {
public:
    static constexpr std::size_t default_pool_chunks =
        max_history_chunks * 2;

    /// History capacity must be a power of two within max_history_chunks;
    /// pool capacity must be at least twice history capacity.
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

    /// Copy a validated non-overlapping payload; rotate only at a chunk boundary
    /// or after sealing. On exhaustion count a drop without blocking.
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

    /// Seal active history and pin its chunks without copying payload. Reject
    /// empty history, an already-valid descriptor or another outstanding snapshot.
    [[nodiscard]]
    bool capture(RecorderSnapshot& snapshot) noexcept;

    /// Owner thread only, after all readers finish. Requires the exact captured
    /// descriptor; invalidates it and returns its references to the pool.
    void release(RecorderSnapshot& snapshot) noexcept;

    /// Borrow a live chunk. Current implementation delegates to get(), whose
    /// debug reference assertion is unsafe during concurrent eviction; see review.
    [[nodiscard]]
    const EventChunk& chunk(
        ChunkId id
    ) const noexcept
    {
        return pool_.get(id);
    }

    /// Owner-thread counters; memory_bytes covers pool arrays only.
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
