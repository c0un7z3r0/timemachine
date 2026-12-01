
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
    // Incident bookkeeping belongs to the chunk boundary,
    // keeping the per-event append path unchanged.
    if (capturing_incident_ != nullptr
        && active_ != nullptr
        && !active_->empty()) {

        retain_post_chunk(active_id_);
    }

    active_ = nullptr;
    active_id_ = invalid_chunk_id;
}

void ChunkedFlightRecorder::seal_nonempty_active() noexcept
{
    if (active_ != nullptr && active_->empty()) {
        // The active chunk is always the newest entry
        // in the live history ring.
        assert(history_count_ > 0);

        pool_.release(active_id_);

        --history_count_;

        active_ = nullptr;
        active_id_ = invalid_chunk_id;

        return;
    }

    seal_active();
}

void ChunkedFlightRecorder::retain_post_chunk(
    ChunkId id
) noexcept
{
    assert(capturing_incident_ != nullptr);

    auto& segment = capturing_incident_->post_;

    // Reaching the incident budget must never prevent
    // normal recorder rotation or event collection.
    if (segment.full()) {
        return;
    }

    const auto& chunk = pool_.get(id);

    assert(!chunk.empty());

    pool_.retain(id);

    if (!segment.append(id, chunk.metadata.count)) {
        // Preserve ownership accounting if insertion fails.
        pool_.release(id);
    }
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
        || written_ == overwritten_
        || outstanding_incident_ != nullptr) {
        ++snapshots_rejected_;
        return false;
    }

    seal_nonempty_active();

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


bool ChunkedFlightRecorder::begin_incident(
    IncidentSnapshot& incident,
    const IncidentMetadata& metadata
) noexcept
{
    if (outstanding_incident_ != nullptr
        || outstanding_snapshot_ != nullptr
        || incident.state_ != IncidentSnapshotState::Empty
        || history_capacity_ > incident_segment_capacity) {

        return false;
    }

    // Reserve enough chunks for independent live history,
    // the maximum retained pre-history and post-history.
    const auto required_capacity =
        2 * history_capacity_
        + incident_segment_capacity;

    if (pool_.capacity() < required_capacity) {
        return false;
    }

    // Seal before enabling post-history retention.
    // Otherwise the last pre-incident chunk would also
    // be inserted into the post-incident segment.
    seal_nonempty_active();

    incident.metadata_ = metadata;

    for (std::size_t i = 0; i < history_count_; ++i) {
        const auto index =
            (history_head_ + i) & history_mask_;

        const ChunkId id = history_[index];

        const auto& chunk = pool_.get(id);

        assert(!chunk.empty());

        pool_.retain(id);

        if (!incident.pre_.append(
                id,
                chunk.metadata.count
            )) {

            pool_.release(id);

            // Roll back all references acquired so far.
            for (const ChunkId retained :
                 incident.pre_.chunks()) {

                pool_.release(retained);
            }

            incident.pre_.clear();

            return false;
        }
    }

    incident.state_ =
        IncidentSnapshotState::Capturing;

    outstanding_incident_ = &incident;
    capturing_incident_ = &incident;

    return true;
}


bool ChunkedFlightRecorder::incident_capacity_reached()
    const noexcept
{
    return capturing_incident_ != nullptr
        && capturing_incident_->post_.full();
}

void ChunkedFlightRecorder::finish_incident_capture()
    noexcept
{
    assert(capturing_incident_ != nullptr);

    // Include the partially filled final chunk whenever
    // the post-history descriptor still has capacity.
    seal_nonempty_active();

    // Disable retention before subsequent recorder writes.
    capturing_incident_ = nullptr;
}

void ChunkedFlightRecorder::seal_incident(
    IncidentSnapshot& incident,
    const IncidentMetadata& metadata
) noexcept
{
    assert(outstanding_incident_ == &incident);
    assert(capturing_incident_ == nullptr);

    assert(
        incident.state_ ==
        IncidentSnapshotState::Capturing
    );

    assert(
        metadata.pre_event_count ==
        incident.pre_.event_count()
    );

    assert(
        metadata.post_event_count ==
        incident.post_.event_count()
    );

    incident.metadata_ = metadata;

    // Publication is performed separately by the mailbox.
    // No descriptor fields may change after publication
    // until the Storage Worker reports completion.
    incident.state_ =
        IncidentSnapshotState::Sealed;
}


void ChunkedFlightRecorder::release_incident(
    IncidentSnapshot& incident
) noexcept
{
    assert(outstanding_incident_ == &incident);
    assert(capturing_incident_ == nullptr);
    assert(incident.sealed());

    // Storage completion must happen-before releasing
    // these references. Otherwise a chunk could be
    // recycled while its payload is still being read.
    for (const ChunkId id : incident.pre_.chunks()) {
        pool_.release(id);
    }

    for (const ChunkId id : incident.post_.chunks()) {
        pool_.release(id);
    }

    incident.pre_.clear();
    incident.post_.clear();

    incident.metadata_ = {};

    incident.state_ =
        IncidentSnapshotState::Empty;

    outstanding_incident_ = nullptr;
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
