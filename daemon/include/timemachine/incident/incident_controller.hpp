/* SPDX-License-Identifier: BSD-2-Clause */

/** @file
 * @brief Collector-side orchestration of incident retention and worker handoff.
 */

#pragma once

#include "timemachine/incident/incident_engine.hpp"
#include "timemachine/recorder/chunked_flight_recorder.hpp"
#include "timemachine/storage/snapshot_mailbox.hpp"

#include <optional>

namespace timemachine {

/** @brief Completion copied before the mailbox descriptor and its pins are recycled. */
struct IncidentCompletion {
    IncidentMetadata metadata; ///< Finalized incident metadata.
    SnapshotResult result;     ///< Worker diagnostics; may describe partial reads on error.
};

/**
 * @brief Connect the single-writer engine, recorder and single-slot mailbox.
 *
 * The Collector calls all methods between process-event batches, never from
 * the process callback. The separate OOM control-ring callback may admit a
 * trigger synchronously at such a boundary. Only the Storage Worker may
 * consume/complete the mailbox.
 * The controller owns the immovable descriptor; recorder and controller
 * must outlive the worker. Before destruction, finalize any active capture,
 * acknowledge completion, stop the mailbox and join the worker.
 *
 * Times supplied by the caller must use CLOCK_MONOTONIC, in nanoseconds.
 * No event payload copies, allocations, locks or logging are introduced here.
 */
class IncidentController final {
public:
    /// Borrow the recorder and initialize a single incident policy.
    explicit IncidentController(
        ChunkedFlightRecorder& recorder,
        IncidentPolicy policy = {}
    ) noexcept;

    IncidentController(const IncidentController&) = delete;
    IncidentController& operator=(
        const IncidentController&
    ) = delete;

    IncidentController(IncidentController&&) = delete;
    IncidentController& operator=(IncidentController&&) = delete;

    /// Borrow the mailbox for worker construction and explicit shutdown.
    [[nodiscard]]
    SnapshotMailbox& mailbox() noexcept
    {
        return mailbox_;
    }

    /**
     * @brief Try to admit a trigger and pin its pre-history.
     * @return True only if both engine admission and recorder retention succeed.
     * On retention rejection, the engine rolls back to Idle.
     */
    [[nodiscard]]
    bool trigger(
        IncidentTrigger trigger,
        std::uint64_t now_ns
    ) noexcept;

    /**
     * @brief Advance cooldown and finalize/publish an eligible active capture.
     * @return True when an incident was published.
     * Capacity takes precedence when capacity and deadline are both observed
     * at the same batch boundary; later events may exist only in live history.
     */
    [[nodiscard]]
    bool advance(std::uint64_t now_ns) noexcept;

    /**
     * @brief Finalize an active capture after collector stop/drain.
     * @return True when an incident was published; otherwise no state changes.
     * Capacity exhaustion takes precedence over shutdown truncation.
     */
    [[nodiscard]]
    bool finish_on_shutdown(std::uint64_t now_ns) noexcept;

    /**
     * @brief Acquire worker completion, release the pins and enter cooldown.
     * @return A copied completion, or nullopt if no result is ready.
     * Both successful and failed worker results recycle the descriptor.
     * Cooldown is measured from the Collector observation time supplied here,
     * not the exact instant at which the worker finished its last read.
     */
    [[nodiscard]]
    std::optional<IncidentCompletion> complete(
        std::uint64_t now_ns
    ) noexcept;

    /// Collector-owned state; metadata references must not escape to Storage.
    [[nodiscard]]
    IncidentState state() const noexcept
    {
        return engine_.state();
    }

    /// Metadata for the current or most recent incident.
    [[nodiscard]]
    const IncidentMetadata& metadata() const noexcept
    {
        return engine_.metadata();
    }

    /// Cumulative lifecycle counters, read only by the Collector.
    [[nodiscard]]
    IncidentStatistics statistics() const noexcept
    {
        return engine_.statistics();
    }

private:
    /// Seal retained chunks, commit metadata, then publish the immutable descriptor.
    void publish(
        CaptureEndReason reason,
        std::uint64_t now_ns
    ) noexcept;

    ChunkedFlightRecorder& recorder_;
    IncidentEngine engine_;
    SnapshotMailbox mailbox_;
};

} // namespace timemachine
