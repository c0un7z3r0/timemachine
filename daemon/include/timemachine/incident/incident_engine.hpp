
/* SPDX-License-Identifier: BSD-2-Clause */

#pragma once

#include "timemachine/incident/incident_types.hpp"

namespace timemachine {

/**
 * @brief Single-writer incident lifecycle controller.
 *
 * IncidentEngine manages capture policy, deadlines,
 * trigger admission and lifecycle transitions.
 *
 * Event storage and inter-thread publication are handled
 * by separate components.
 *
 * Thread safety:
 * All methods must be called by the Collector thread.
 * No internal synchronization is provided.
 *
 * Performance:
 * Operations are allocation-free and have constant
 * complexity. The engine is intended to be serviced at
 * collector batch boundaries, not for every event.
 */
class IncidentEngine final {
public:
    explicit IncidentEngine(
        IncidentPolicy policy = {}
    ) noexcept;

    /**
     * @brief Attempt to admit a new incident trigger.
     *
     * @param trigger Description of the triggering event.
     * @param now_ns Current monotonic userspace timestamp.
     *
     * @return True if the caller may begin retaining
     *         recorder history.
     *
     * A successful admission transitions the engine to
     * Capturing. If recorder capture cannot be initialized,
     * the caller must invoke abort_capture().
     */
    [[nodiscard]]
    bool try_trigger(
        IncidentTrigger trigger,
        std::uint64_t now_ns
    ) noexcept;

    /**
     * @brief Roll back an admitted trigger when recorder
     *        capture initialization fails.
     *
     * @pre State is Capturing.
     * @pre Any acquired chunk references have been released.
     */
    void abort_capture() noexcept;

    /**
     * @brief Determine whether the post-capture deadline
     *        has been reached.
     */
    [[nodiscard]]
    bool deadline_reached(
        std::uint64_t now_ns
    ) const noexcept;

    /**
     * @brief Finalize incident metadata.
     *
     * @pre State is Capturing.
     * @pre All incident chunks have been sealed.
     *
     * Transitions to PendingStorage.
     */
    void finalize(
        CaptureEndReason reason,
        std::uint64_t now_ns,
        std::uint64_t pre_events,
        std::uint64_t post_events
    ) noexcept;

    /**
     * @brief Record successful publication to Storage.
     *
     * @pre State is PendingStorage.
     */
    void mark_published() noexcept;

    /**
     * @brief Process storage completion and enter cooldown.
     *
     * @pre State is Persisting.
     * @pre Storage has stopped reading the incident payload.
     * @pre Recorder references have been released.
     */
    void storage_finished(
        bool success,
        std::uint64_t now_ns
    ) noexcept;

    /// Advance time-dependent lifecycle transitions.
    void tick(std::uint64_t now_ns) noexcept;

    [[nodiscard]]
    IncidentState state() const noexcept
    {
        return state_;
    }

    /**
     * @brief Access metadata for the current or last incident.
     *
     * The returned reference must not be published directly
     * to another thread. Copy metadata into the immutable
     * incident descriptor before publication.
     */
    [[nodiscard]]
    const IncidentMetadata& metadata() const noexcept
    {
        return metadata_;
    }

    [[nodiscard]]
    IncidentStatistics statistics() const noexcept
    {
        return statistics_;
    }

private:
    IncidentPolicy policy_;

    IncidentState state_{IncidentState::Idle};

    IncidentId next_id_{1};

    IncidentMetadata metadata_{};
    IncidentStatistics statistics_{};

    std::uint64_t cooldown_until_ns_{};
};

} // namespace timemachine
