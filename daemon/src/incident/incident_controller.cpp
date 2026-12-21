/* SPDX-License-Identifier: BSD-2-Clause */

/** @file
 * @brief Incident lifecycle coordination at Collector batch boundaries.
 */

#include "timemachine/incident/incident_controller.hpp"

#include <cassert>

namespace timemachine {

IncidentController::IncidentController(
    ChunkedFlightRecorder& recorder,
    IncidentPolicy policy
) noexcept
    : recorder_{recorder},
      engine_{policy}
{
}

bool IncidentController::trigger(
    IncidentTrigger trigger,
    std::uint64_t now_ns
) noexcept
{
    if (!engine_.try_trigger(trigger, now_ns)) {
        return false;
    }

    // Only Idle can admit a new incident. The descriptor stays in the mailbox
    // throughout retention; the worker cannot observe it until publication.
    assert(mailbox_.state() == MailboxState::Idle);

    if (!recorder_.begin_incident(
            mailbox_.writable_snapshot(),
            engine_.metadata()
        )) {
        engine_.abort_capture();
        return false;
    }

    return true;
}

bool IncidentController::advance(std::uint64_t now_ns) noexcept
{
    engine_.tick(now_ns);

    if (engine_.state() != IncidentState::Capturing) {
        return false;
    }

    // Check capacity first: a long batch may saturate the segment even
    // before userspace gets a chance to observe the elapsed deadline.
    if (recorder_.incident_capacity_reached()) {
        publish(CaptureEndReason::CapacityReached, now_ns);
        return true;
    }

    if (engine_.deadline_reached(now_ns)) {
        publish(CaptureEndReason::DeadlineReached, now_ns);
        return true;
    }

    return false;
}

bool IncidentController::finish_on_shutdown(
    std::uint64_t now_ns
) noexcept
{
    if (engine_.state() != IncidentState::Capturing) {
        return false;
    }

    publish(
        recorder_.incident_capacity_reached()
            ? CaptureEndReason::CapacityReached
            : CaptureEndReason::Shutdown,
        now_ns
    );

    return true;
}

void IncidentController::publish(
    CaptureEndReason reason,
    std::uint64_t now_ns
) noexcept
{
    assert(engine_.state() == IncidentState::Capturing);

    auto& snapshot = mailbox_.writable_snapshot();

    // Sealing the active partial chunk may add events to the post segment.
    // Read final counts only after this step.
    recorder_.finish_incident_capture();

    engine_.finalize(
        reason,
        now_ns,
        snapshot.pre_history().event_count(),
        snapshot.post_history().event_count()
    );

    recorder_.seal_incident(snapshot, engine_.metadata());

    // No failure or blocking path exists between these two transitions.
    // Engine state is collector-local; Ready's release store publishes payload
    // and descriptor to Storage, not the engine itself.
    engine_.mark_published();
    mailbox_.publish();
}

std::optional<IncidentCompletion> IncidentController::complete(
    std::uint64_t now_ns
) noexcept
{
    if (mailbox_.state() != MailboxState::Completed) {
        return std::nullopt;
    }

    assert(engine_.state() == IncidentState::Persisting);

    // Completed's acquire guarantees Storage has stopped reading. Copy
    // diagnostics before release clears the descriptor and recycle reuses it.
    const IncidentCompletion completion{
        .metadata = mailbox_.completed_snapshot().metadata(),
        .result = mailbox_.result()
    };

    recorder_.release_incident(mailbox_.completed_snapshot());
    mailbox_.recycle();

    engine_.storage_finished(completion.result.succeeded(), now_ns);

    return completion;
}

} // namespace timemachine
