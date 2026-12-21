
/* SPDX-License-Identifier: BSD-2-Clause */

/** @file
 * Bounded chunk history with explicit pinning of one outstanding snapshot.
 */

#pragma once

#include "timemachine/recorder/chunk_pool.hpp"
#include "timemachine/recorder/incident_snapshot.hpp"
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
    /**
    * @brief Pool capacity sufficient for live history and
    *        one fully retained incident.
    *
    * The incident may retain both a complete pre-history
    * segment and a complete post-history segment while
    * the recorder continues replacing its live history.
    */
    static constexpr std::size_t default_pool_chunks =
        max_history_chunks + 2 * incident_segment_capacity;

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

    /// Borrow a live chunk. Worker access requires a published, pinned, sealed
    /// chunk. get() deliberately does not read mutable reference counters.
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

    /**
     * @brief Begin retaining an incident's event history.
     *
     * Seals the current active chunk and retains the
     * available live history as the pre-incident segment.
     *
     * Subsequent sealed chunks are retained automatically
     * as post-incident history until its capacity is reached.
     *
     * @param incident Empty descriptor at a stable address.
     * @param metadata Initial incident metadata.
     *
     * @return False if another snapshot or incident is
     *         outstanding, or the configured pool cannot
     *         guarantee the required recording reserve.
     *
     * Admission rejection leaves the recorder unchanged; defensive rollback
     * after sealing restores pins and leaves the descriptor empty, but may
     * leave the active chunk sealed.
     *
     * @note Collector thread only.
     */
    [[nodiscard]]
    bool begin_incident(
        IncidentSnapshot& incident,
        const IncidentMetadata& metadata
    ) noexcept;

    /**
     * @brief Check whether post-incident capacity is exhausted.
     *
     * Includes a full active chunk if it occupies the last post-history slot.
     * Once exhausted, additional chunks are not retained
     * by the incident. Normal recording continues.
     *
     * @note Collector thread only.
     */
    [[nodiscard]]
    bool incident_capacity_reached() const noexcept;

    /**
     * @brief Seal the final post-incident chunk.
     *
     * After this operation, no additional chunks are retained
     * by the incident. The descriptor is not yet publishable:
     * final incident metadata must be committed separately.
     *
     * @pre An incident is currently being captured.
     * @note Collector thread only.
     */
    void finish_incident_capture() noexcept;

    /**
     * @brief Commit final metadata and seal the descriptor.
     *
     * @pre finish_incident_capture() has been called.
     * @pre Metadata event counts match the retained segments.
     * @note Collector thread only.
     */
    void seal_incident(
        IncidentSnapshot& incident,
        const IncidentMetadata& metadata
    ) noexcept;

    /**
     * @brief Release all chunk references held by an incident.
     *
    * @pre No Storage Worker is accessing the descriptor
     *      or any of its retained chunks.
     * @pre The incident is sealed.
     * @note Collector thread only.
     */
    void release_incident(
        IncidentSnapshot& incident
    ) noexcept;

private:
    /**
     * @brief Retain a sealed chunk in the post-history segment.
     *
     * Called only at chunk boundaries. Does not allocate,
     * copy event payload or perform inter-thread synchronization.
     */
    void retain_post_chunk(ChunkId id) noexcept;

    /// Seal the active chunk, removing it if it is empty.
    void seal_nonempty_active() noexcept;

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
    IncidentSnapshot* outstanding_incident_{};
    IncidentSnapshot* capturing_incident_{};

    std::uint64_t written_{};
    std::uint64_t overwritten_{};
    std::uint64_t dropped_{};
    std::uint64_t rotations_{};

    std::uint64_t snapshots_created_{};
    std::uint64_t snapshots_rejected_{};
};

} // namespace timemachine
