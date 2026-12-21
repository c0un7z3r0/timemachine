
/* SPDX-License-Identifier: BSD-2-Clause */

/** @file
 * Read and validate pinned incidents on the cold path.
 * Current implementation computes a diagnostic checksum instead of writing files.
 */

#include "timemachine/storage/storage_worker.hpp"

#include <cerrno>
#include <cstddef>
#include <cstdint>
#include <exception>
#include <span>

namespace timemachine {

StorageWorker::StorageWorker(
    const ChunkedFlightRecorder& recorder,
    SnapshotMailbox& mailbox
)
    : recorder_{recorder},
      mailbox_{mailbox},
      thread_{&StorageWorker::run, this}
{
}

StorageWorker::~StorageWorker()
{
    // Shutdown must be completed explicitly.
    if (thread_.joinable()) {
        std::terminate();
    }
}

void StorageWorker::join() noexcept
{
    if (thread_.joinable()) {
        thread_.join();
    }
}

void StorageWorker::run() noexcept
{
    for (;;) {
        const auto* snapshot =
            mailbox_.wait_for_snapshot();

        if (snapshot == nullptr) {
            return;
        }

        /// All payload reads finish before completion is published.
        mailbox_.complete(process(*snapshot));
    }
}

SnapshotResult StorageWorker::process(
    const IncidentSnapshot& snapshot
) const noexcept
{
    // FNV-1a forces a full payload read; not a cryptographic integrity guarantee.
    constexpr std::uint64_t fnv_offset =
        14695981039346656037ULL;

    constexpr std::uint64_t fnv_prime =
        1099511628211ULL;

    SnapshotResult result{};
    result.checksum = fnv_offset;

    const auto& metadata = snapshot.metadata();

    // An empty pre- or post-segment is valid. Validate metadata before reading
    // payload; sequence continuity must also hold across the segment boundary.
    if (!snapshot.sealed()
        || metadata.id == 0
        || metadata.pre_event_count != snapshot.pre_history().event_count()
        || metadata.post_event_count != snapshot.post_history().event_count()) {
        result.error = EPROTO;
        return result;
    }

    std::uint64_t expected_sequence{};
    bool have_sequence = false;

    /**
     * Validate one segment while retaining checksum and sequence state across
     * both segments. Only initialized records are read; metadata and padding
     * outside the record array are not part of the diagnostic checksum.
     */
    const auto process_segment = [&](const IncidentSegment& segment) noexcept {
        std::uint64_t segment_events{};

        for (const ChunkId id : segment.chunks()) {
            const auto& chunk = recorder_.chunk(id);

            if (!have_sequence) {
                expected_sequence = chunk.metadata.first_sequence;
                have_sequence = true;
            }

            if (chunk.metadata.first_sequence != expected_sequence
                || chunk.metadata.count == 0
                || chunk.metadata.count > records_per_chunk) {
                return false;
            }

            const auto records = chunk.view();
            const auto bytes = std::as_bytes(records);

            for (const std::byte value : bytes) {
                result.checksum ^= std::to_integer<std::uint8_t>(value);
                result.checksum *= fnv_prime;
            }

            result.events += records.size();
            result.bytes += bytes.size();
            segment_events += records.size();
            expected_sequence += records.size();
        }

        return segment_events == segment.event_count();
    };

    // Short-circuit on invalid pre-history; result counters may then be partial.
    if (!process_segment(snapshot.pre_history())
        || !process_segment(snapshot.post_history())
        || result.events != snapshot.event_count()) {
        result.error = EPROTO;
    }

    return result;
}

} // namespace timemachine
