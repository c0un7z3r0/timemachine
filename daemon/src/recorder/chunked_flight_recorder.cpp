
/* SPDX-License-Identifier: BSD-2-Clause */

/** @file
 * History rotation, whole-chunk eviction and explicit snapshot pinning.
 */

#include "timemachine/recorder/chunked_flight_recorder.hpp"

#include <bit>
#include <cassert>
#include <stdexcept>

namespace timemachine {

namespace {

std::size_t validate_configuration(
    std::size_t history_capacity,
    std::size_t pool_capacity
)
{
    if (!std::has_single_bit(history_capacity)
        || history_capacity > max_history_chunks) {
        throw std::invalid_argument{
            "Invalid history chunk capacity"
        };
    }

    /// Reserve enough chunks for disjoint full history and one full snapshot.
    if (pool_capacity < history_capacity * 2) {
        throw std::invalid_argument{
            "Insufficient snapshot reserve"
        };
    }

    return pool_capacity;
}

} // namespace

ChunkedFlightRecorder::ChunkedFlightRecorder(
    std::size_t history_capacity,
    std::size_t pool_capacity
)
    : pool_{
          validate_configuration(
              history_capacity,
              pool_capacity
          )
      },
      history_capacity_{history_capacity},
      history_mask_{history_capacity - 1}
{
    const bool acquired = rotate();

    assert(acquired);

    (void)acquired;
}

/// Remove writer access without releasing the history reference.
void ChunkedFlightRecorder::seal_active() noexcept
{
    active_ = nullptr;
    active_id_ = invalid_chunk_id;
}

/// Remove oldest history reference; snapshot pins can keep the payload alive.
void ChunkedFlightRecorder::evict_oldest() noexcept
{
    assert(history_count_ > 0);

    const ChunkId id = history_[history_head_];

    assert(id != active_id_);

    const auto& chunk = pool_.get(id);

    overwritten_ += chunk.metadata.count;

    pool_.release(id);

    history_head_ =
        (history_head_ + 1) & history_mask_;

    --history_count_;
}

bool ChunkedFlightRecorder::rotate() noexcept
{
    seal_active();

    if (history_count_ == history_capacity_) {
        evict_oldest();
    }

    const ChunkId id = pool_.acquire();

    if (id == invalid_chunk_id) [[unlikely]] {
        return false;
    }

    active_id_ = id;
    active_ = &pool_.get(id);

    /// Sequence numbers count successful writes, not attempted appends.
    active_->reset(written_);

    const auto tail =
        (history_head_ + history_count_)
        & history_mask_;

    history_[tail] = id;

    ++history_count_;
    ++rotations_;

    return true;
}

bool ChunkedFlightRecorder::capture(
    RecorderSnapshot& snapshot
) noexcept
{
    if (snapshot.valid_
        || outstanding_snapshot_ != nullptr
        || written_ == overwritten_) {
        ++snapshots_rejected_;
        return false;
    }

    // Do not retain an empty active chunk.
    if (active_ != nullptr && active_->empty()) {
        pool_.release(active_id_);

        --history_count_;

        seal_active();
    }

    // Seal the partially filled chunk.
    // The next append will acquire a new one.
    seal_active();

    snapshot.chunk_count_ = history_count_;
    snapshot.event_count_ = written_ - overwritten_;
    snapshot.end_sequence_ = written_;

    /// Pin in logical order across physical history-ring wraparound.
    for (std::size_t i = 0; i < history_count_; ++i) {
        const auto index =
            (history_head_ + i) & history_mask_;

        const ChunkId id = history_[index];

        pool_.retain(id);

        snapshot.chunks_[i] = id;
    }

    const auto first_id = snapshot.chunks_[0];

    snapshot.first_sequence_ =
        pool_.get(first_id).metadata.first_sequence;

    snapshot.valid_ = true;

    /// Descriptor identity enforces the single-outstanding-snapshot contract.
    outstanding_snapshot_ = &snapshot;

    ++snapshots_created_;

    return true;
}

void ChunkedFlightRecorder::release(
    RecorderSnapshot& snapshot
) noexcept
{
    assert(outstanding_snapshot_ == &snapshot);
    assert(snapshot.valid_);

    /// Reader completion must happen-before these releases and subsequent reuse.
    for (const ChunkId id : snapshot.chunks()) {
        pool_.release(id);
    }

    snapshot.chunk_count_ = 0;
    snapshot.event_count_ = 0;
    snapshot.first_sequence_ = 0;
    snapshot.end_sequence_ = 0;
    snapshot.valid_ = false;

    outstanding_snapshot_ = nullptr;
}

ChunkedRecorderStatistics
ChunkedFlightRecorder::statistics() const noexcept
{
    return ChunkedRecorderStatistics{
        .written = written_,
        .retained = written_ - overwritten_,
        .overwritten = overwritten_,
        .dropped = dropped_,
        .rotations = rotations_,
        .snapshots_created = snapshots_created_,
        .snapshots_rejected = snapshots_rejected_,
        .history_chunks = history_count_,
        .pool_capacity = pool_.capacity(),
        .pool_available = pool_.available(),
        .memory_bytes = pool_.memory_bytes()
    };
}

} // namespace timemachine
