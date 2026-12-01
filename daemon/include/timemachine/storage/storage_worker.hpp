
/* SPDX-License-Identifier: BSD-2-Clause */

#pragma once

#include "timemachine/recorder/chunked_flight_recorder.hpp"
#include "timemachine/storage/snapshot_mailbox.hpp"

#include <thread>

namespace timemachine {

class StorageWorker final {
public:
    StorageWorker(
        const ChunkedFlightRecorder& recorder,
        SnapshotMailbox& mailbox
    );

    ~StorageWorker();

    StorageWorker(const StorageWorker&) = delete;
    StorageWorker& operator=(
        const StorageWorker&
    ) = delete;

    void join() noexcept;

private:
    void run() noexcept;

    [[nodiscard]]
    SnapshotResult process(
        const RecorderSnapshot& snapshot
    ) const noexcept;

    const ChunkedFlightRecorder& recorder_;
    SnapshotMailbox& mailbox_;

    std::thread thread_;
};

} // namespace timemachine
