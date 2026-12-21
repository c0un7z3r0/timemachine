/* SPDX-License-Identifier: BSD-2-Clause */

/** @file
 * @brief Versioned incident file persistence on a local Linux filesystem.
 */

#pragma once

#include "timemachine/recorder/chunked_flight_recorder.hpp"
#include "timemachine/storage/storage_result.hpp"

#include <array>
#include <cstddef>

namespace timemachine {

/**
 * @brief Directory-relative, synchronous persistence of a sealed incident.
 *
 * Construct before attaching BPF producers. The directory must exist, admit
 * only the effective owner, and have a trusted parent path. The opened
 * directory fd anchors subsequent operations. A random session identifier
 * prevents incident ID collisions across launches; boot ID scopes monotonic
 * timestamps. Construction may throw std::system_error.
 *
 * persist() runs on the single Storage Worker only. It borrows pinned
 * immutable records, never changes recorder references, and performs no
 * dynamic allocation or event-payload copy. It can block on filesystem I/O.
 * Lifetime: this object and the recorder outlive all worker operations.
 */
class IncidentStorage final {
public:
    /// No implicit directory creation or permission changes.
    explicit IncidentStorage(const char* directory);

    /// Close the directory fd after the worker has been joined.
    ~IncidentStorage();

    IncidentStorage(const IncidentStorage&) = delete;
    IncidentStorage& operator=(const IncidentStorage&) = delete;
    IncidentStorage(IncidentStorage&&) = delete;
    IncidentStorage& operator=(IncidentStorage&&) = delete;

    /**
     * @brief Validate, frame, write and durably publish one incident.
     *
     * @pre Every chunk is sealed and pinned until this call returns.
     * @return Immutable result with publication status and positive errno
     *         on failure. No existing final file is overwritten.
     */
    [[nodiscard]]
    SnapshotResult persist(
        const ChunkedFlightRecorder& recorder,
        const IncidentSnapshot& snapshot
    ) const noexcept;

private:
    int directory_fd_{-1};
    std::array<std::byte, 16> session_id_{};
    std::array<std::byte, 16> boot_id_{};
};

} // namespace timemachine
