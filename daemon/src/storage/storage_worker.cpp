
/* SPDX-License-Identifier: BSD-2-Clause */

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

        mailbox_.complete(process(*snapshot));
    }
}

SnapshotResult StorageWorker::process(
    const RecorderSnapshot& snapshot
) const noexcept
{
    constexpr std::uint64_t fnv_offset =
        14695981039346656037ULL;

    constexpr std::uint64_t fnv_prime =
        1099511628211ULL;

    SnapshotResult result{};

    result.checksum = fnv_offset;

    auto expected_sequence =
        snapshot.first_sequence();

    for (const ChunkId id : snapshot.chunks()) {
        const auto& chunk = recorder_.chunk(id);

        if (chunk.metadata.first_sequence
                != expected_sequence
            || chunk.metadata.count == 0
            || chunk.metadata.count
                > records_per_chunk) {

            result.error = EPROTO;
            return result;
        }

        const auto records = chunk.view();
        const auto bytes = std::as_bytes(records);

        for (const std::byte value : bytes) {
            result.checksum ^=
                std::to_integer<std::uint8_t>(value);

            result.checksum *= fnv_prime;
        }

        result.events += records.size();
        result.bytes += bytes.size();

        expected_sequence += records.size();
    }

    if (result.events != snapshot.event_count()
        || expected_sequence
            != snapshot.end_sequence()) {

        result.error = EPROTO;
    }

    return result;
}

} // namespace timemachine
