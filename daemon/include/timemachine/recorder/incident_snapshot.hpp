
/* SPDX-License-Identifier: BSD-2-Clause */

#pragma once

#include "timemachine/incident/incident_types.hpp"
#include "timemachine/recorder/incident_capture.hpp"

namespace timemachine {

class ChunkedFlightRecorder;

/**
 * @brief Lifecycle of an incident payload descriptor.
 *
 * State transitions are performed exclusively by the
 * Collector thread. A sealed descriptor may be published
 * to a Storage Worker through a synchronized mailbox.
 */
enum class IncidentSnapshotState : std::uint8_t {
    Empty,
    Capturing,
    Sealed,
};

/**
 * @brief Bounded descriptor of an incident's event history.
 *
 * The descriptor retains references to existing chunks
 * rather than owning a separate copy of their payload.
 *
 * During capture, only the Collector may modify it.
 * After sealing and synchronized publication, a Storage
 * Worker may read its metadata and retained chunks.
 *
 * The descriptor must remain at a stable address until
 * all retained references have been released.
 *
 * @note This is an internal userspace representation,
 *       not a persistent binary format.
 */
class IncidentSnapshot final {
public:
    IncidentSnapshot() = default;

    IncidentSnapshot(const IncidentSnapshot&) = delete;
    IncidentSnapshot& operator=(
        const IncidentSnapshot&
    ) = delete;

    IncidentSnapshot(IncidentSnapshot&&) = delete;
    IncidentSnapshot& operator=(
        IncidentSnapshot&&
    ) = delete;

    [[nodiscard]]
    IncidentSnapshotState state() const noexcept
    {
        return state_;
    }

    [[nodiscard]]
    bool sealed() const noexcept
    {
        return state_ == IncidentSnapshotState::Sealed;
    }

    /// Return immutable incident metadata.
    [[nodiscard]]
    const IncidentMetadata& metadata() const noexcept
    {
        return metadata_;
    }

    /// Return the history retained at trigger admission.
    [[nodiscard]]
    const IncidentSegment& pre_history() const noexcept
    {
        return pre_;
    }

    /// Return the history retained after trigger admission.
    [[nodiscard]]
    const IncidentSegment& post_history() const noexcept
    {
        return post_;
    }

    [[nodiscard]]
    std::uint64_t event_count() const noexcept
    {
        return pre_.event_count() + post_.event_count();
    }

private:
    friend class ChunkedFlightRecorder;

    IncidentMetadata metadata_{};

    IncidentSegment pre_;
    IncidentSegment post_;

    IncidentSnapshotState state_{
        IncidentSnapshotState::Empty
    };
};

} // namespace timemachine
