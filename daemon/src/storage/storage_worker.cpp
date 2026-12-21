
/* SPDX-License-Identifier: BSD-2-Clause */

/** @file
 * Persist pinned incidents on the cold path; the worker never recycles chunks.
 */

#include "timemachine/storage/storage_worker.hpp"

#include <exception>

namespace timemachine {

StorageWorker::StorageWorker(
    const ChunkedFlightRecorder& recorder,
    SnapshotMailbox& mailbox,
    const IncidentStorage& storage
)
    : recorder_{recorder},
      mailbox_{mailbox},
      storage_{storage},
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
        mailbox_.complete(storage_.persist(recorder_, *snapshot));
    }
}

} // namespace timemachine
