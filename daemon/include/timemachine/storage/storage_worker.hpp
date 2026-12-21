
/* SPDX-License-Identifier: BSD-2-Clause */

/** @file
 * Background incident validation worker; no persistent storage yet.
 */

#pragma once

#include "timemachine/recorder/chunked_flight_recorder.hpp"
#include "timemachine/storage/snapshot_mailbox.hpp"

#include <thread>

namespace timemachine {

/// Borrows recorder and mailbox, both of which must outlive the thread.
/// Caller must complete outstanding work, stop mailbox and join before destruction.
class StorageWorker final {
public:
    /// Start worker immediately; thread creation may throw.
    StorageWorker(
        const ChunkedFlightRecorder& recorder,
        SnapshotMailbox& mailbox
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
    /// Worker loop: wait for a sealed descriptor, validate, then publish completion.
    void run() noexcept;

    /// Validate both segments in ingestion order and checksum the initialized payload.
    [[nodiscard]]
    SnapshotResult process(
        const IncidentSnapshot& snapshot
    ) const noexcept;

    const ChunkedFlightRecorder& recorder_;
    SnapshotMailbox& mailbox_;

    std::thread thread_;
};

} // namespace timemachine
