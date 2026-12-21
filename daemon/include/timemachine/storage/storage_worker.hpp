
/* SPDX-License-Identifier: BSD-2-Clause */

/** @file
 * Background incident persistence worker.
 */

#pragma once

#include "timemachine/recorder/chunked_flight_recorder.hpp"
#include "timemachine/storage/snapshot_mailbox.hpp"
#include "timemachine/storage/incident_storage.hpp"

#include <thread>

namespace timemachine {

/// Borrows recorder, mailbox and storage; all must outlive the thread.
/// Caller must complete outstanding work, stop mailbox and join before destruction.
class StorageWorker final {
public:
    /// Start worker immediately; thread creation may throw.
    StorageWorker(
        const ChunkedFlightRecorder& recorder,
        SnapshotMailbox& mailbox,
        const IncidentStorage& storage
    );

    /// Terminate if explicit shutdown/join was omitted.
    ~StorageWorker();

    StorageWorker(const StorageWorker&) = delete;
    StorageWorker& operator=(
        const StorageWorker&
    ) = delete;

    /// Wait for thread exit; mailbox must have been stopped to guarantee progress.
    void join() noexcept;

private:
    /// Worker loop: persist a sealed descriptor and acknowledge all payload reads.
    void run() noexcept;

    const ChunkedFlightRecorder& recorder_;
    SnapshotMailbox& mailbox_;
    const IncidentStorage& storage_;

    std::thread thread_;
};

} // namespace timemachine
