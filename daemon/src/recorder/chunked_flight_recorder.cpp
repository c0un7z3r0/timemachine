
/* SPDX-License-Identifier: BSD-2-Clause */

/** @file
 * @brief Bounded live history, snapshot pinning and incident retention.
 *
 * The Collector owns all mutations and pool reference accounting. Sealed
 * chunks may be read by Storage after synchronized publication; their pins
 * prevent recycling until reader completion. Incident bookkeeping runs at
 * chunk boundaries rather than on the common per-event append path.
 */

#include "timemachine/recorder/chunked_flight_recorder.hpp"

#include <bit>
#include <cassert>
#include <stdexcept>

namespace timemachine {

namespace {

/**
 * Validate the history ring and ordinary snapshot reserve before allocation.
 * Incident admission checks its larger reserve separately, allowing smaller
 * configurations to continue supporting ordinary snapshots.
 */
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

    // Reserve enough chunks for disjoint full history and one full snapshot.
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
    // A validated, freshly allocated pool must supply the initial chunk.
    const bool acquired = rotate();

    assert(acquired);

    (void)acquired;
}

/// Remove writer access without releasing the history reference.
void ChunkedFlightRecorder::seal_active() noexcept
{
    // Pin the completed payload before eviction can release its history reference.
    if (capturing_incident_ != nullptr
        && active_ != nullptr
        && !active_->empty()) {
        retain_post_chunk(active_id_);
    }
    // No further writes are permitted through the active pointer.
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
    // Seal before eviction so an incident can retain the outgoing writer chunk.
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

    // Sequence numbers count successful writes, not attempted appends.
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
    // Ordinary snapshots and incidents share the same bounded reserve.
    if (snapshot.valid_
        || outstanding_snapshot_ != nullptr
        || outstanding_incident_ != nullptr
        || written_ == overwritten_) {
        ++snapshots_rejected_;
        return false;
    }

    // Only nonempty immutable chunks belong to the published descriptor.
    seal_nonempty_active();

    snapshot.chunk_count_ = history_count_;
    snapshot.event_count_ = written_ - overwritten_;
    snapshot.end_sequence_ = written_;

    // Pin in logical order across physical history-ring wraparound.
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

    // Descriptor identity enforces the single-outstanding-snapshot contract.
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

    // Reader completion must happen-before these releases and subsequent reuse.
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

/**
 * Retain a completed post-trigger chunk without copying its payload.
 * The Collector owns both the descriptor and the non-atomic reference count.
 */
void ChunkedFlightRecorder::retain_post_chunk(ChunkId id) noexcept
{
    assert(capturing_incident_ != nullptr);

    auto& segment = capturing_incident_->post_;

    // A full incident must not prevent live recording. Later chunks remain
    // part of live history but are not included in this incident.
    if (segment.full()) {
        return;
    }

    const auto& chunk = pool_.get(id);

    assert(!chunk.empty());

    pool_.retain(id);

    if (!segment.append(id, chunk.metadata.count)) {
        // Defensive rollback: descriptor insertion must not leak a pin.
        pool_.release(id);
    }
}

void ChunkedFlightRecorder::seal_nonempty_active() noexcept
{
    if (active_ != nullptr && active_->empty()) {
        // The active chunk is always the newest history entry. Removing an
        // empty chunk changes neither the head nor the event counters.
        assert(history_count_ > 0);

        pool_.release(active_id_);

        --history_count_;

        active_ = nullptr;
        active_id_ = invalid_chunk_id;

        return;
    }

    seal_active();
}

bool ChunkedFlightRecorder::begin_incident(
    IncidentSnapshot& incident,
    const IncidentMetadata& metadata
) noexcept
{
    // Reject overlapping descriptors: the reserve is sized for one incident
    // or one ordinary snapshot, not both simultaneously.
    if (outstanding_incident_ != nullptr
        || outstanding_snapshot_ != nullptr
        || incident.state_ != IncidentSnapshotState::Empty
        || history_capacity_ > incident_segment_capacity) {
        return false;
    }

    // Worst case: live history, pre-history and post-history are disjoint.
    // Admission must preserve enough capacity for independent live rotation.
    if (pool_.capacity() < 2 * history_capacity_ + incident_segment_capacity) {
        return false;
    }

    // Seal before enabling post retention to avoid duplicating the boundary
    // chunk. The split follows collector ingestion order, not kernel time.
    seal_nonempty_active();

    incident.metadata_ = metadata;

    for (std::size_t i = 0; i < history_count_; ++i) {
        const ChunkId id = history_[(history_head_ + i) & history_mask_];
        const auto& chunk = pool_.get(id);

        assert(!chunk.empty());

        pool_.retain(id);

        if (!incident.pre_.append(id, chunk.metadata.count)) {
            // Defensive rollback. Admission bounds the number of history
            // chunks, so insertion should not fail under valid invariants.
            // The active chunk may remain sealed, but no incident pins leak.
            pool_.release(id);

            for (const ChunkId retained : incident.pre_.chunks()) {
                pool_.release(retained);
            }

            incident.pre_.clear();

            return false;
        }
    }

    incident.state_ = IncidentSnapshotState::Capturing;

    // Lifetime extends through storage completion; retention ends earlier.
    outstanding_incident_ = &incident;
    capturing_incident_ = &incident;

    return true;
}

bool ChunkedFlightRecorder::incident_capacity_reached() const noexcept
{
    if (capturing_incident_ == nullptr) {
        return false;
    }

    const auto& post = capturing_incident_->post_;

    // Recognize an exactly full final active chunk without waiting for one
    // extra event to rotate it. finish_incident_capture() will retain it.
    return post.full()
        || (post.chunks().size() == incident_segment_capacity - 1
            && active_ != nullptr
            && active_->full());
}

void ChunkedFlightRecorder::finish_incident_capture() noexcept
{
    assert(capturing_incident_ != nullptr);

    // Retain the final partial chunk if capacity permits. Disable retention
    // only after sealing so that the last eligible payload is included.
    seal_nonempty_active();

    capturing_incident_ = nullptr;
}

void ChunkedFlightRecorder::seal_incident(
    IncidentSnapshot& incident,
    const IncidentMetadata& metadata
) noexcept
{
    assert(outstanding_incident_ == &incident);
    assert(capturing_incident_ == nullptr);
    assert(incident.state_ == IncidentSnapshotState::Capturing);
    assert(metadata.pre_event_count == incident.pre_.event_count());
    assert(metadata.post_event_count == incident.post_.event_count());

    incident.metadata_ = metadata;

    // Sealing alone is not synchronization. The caller must publish through
    // the mailbox before Storage reads the descriptor or retained payload.
    incident.state_ = IncidentSnapshotState::Sealed;
}

void ChunkedFlightRecorder::release_incident(
    IncidentSnapshot& incident
) noexcept
{
    assert(outstanding_incident_ == &incident);
    assert(capturing_incident_ == nullptr);
    assert(incident.sealed());

    // Reader completion must happen-before releasing these pins. A chunk
    // whose last reference is removed may immediately return to the writer.
    for (const ChunkId id : incident.pre_.chunks()) {
        pool_.release(id);
    }

    for (const ChunkId id : incident.post_.chunks()) {
        pool_.release(id);
    }

    // Clear descriptors only after releasing their represented references.
    // Live history references, if any, remain unaffected.
    incident.pre_.clear();
    incident.post_.clear();
    incident.metadata_ = {};
    incident.state_ = IncidentSnapshotState::Empty;

    outstanding_incident_ = nullptr;
}

} // namespace timemachine
