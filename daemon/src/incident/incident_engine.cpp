
/* SPDX-License-Identifier: BSD-2-Clause */

#include "timemachine/incident/incident_engine.hpp"

#include <cassert>
#include <limits>

namespace timemachine {

namespace {

/**
 * @brief Add a duration to a timestamp without wrapping.
 *
 * Saturation prevents an excessively large configured
 * duration from producing a deadline in the past.
 */
constexpr std::uint64_t make_deadline(
    std::uint64_t now,
    std::uint64_t duration
) noexcept
{
    constexpr auto maximum =
        std::numeric_limits<std::uint64_t>::max();

    if (duration > maximum - now) {
        return maximum;
    }

    return now + duration;
}

} // namespace

IncidentEngine::IncidentEngine(
    IncidentPolicy policy
) noexcept
    : policy_{policy}
{
}

bool IncidentEngine::try_trigger(
    IncidentTrigger trigger,
    std::uint64_t now_ns
) noexcept
{
    ++statistics_.triggers_received;

    // Expire cooldown before evaluating the new trigger.
    tick(now_ns);

    if (state_ == IncidentState::Cooldown) {
        ++statistics_.rejected_cooldown;
        return false;
    }

    if (state_ != IncidentState::Idle) {
        ++statistics_.rejected_busy;
        return false;
    }

    metadata_ = IncidentMetadata{
        .id = next_id_++,
        .trigger = trigger,
        .accepted_at_ns = now_ns,
        .deadline_ns = make_deadline(
            now_ns,
            policy_.post_duration_ns
        )
    };

    state_ = IncidentState::Capturing;

    ++statistics_.triggers_accepted;

    return true;
}

void IncidentEngine::abort_capture() noexcept
{
    assert(state_ == IncidentState::Capturing);

    ++statistics_.rejected_capture;

    // No incident payload remains owned by the engine.
    // The consumed incident ID is intentionally not reused.
    state_ = IncidentState::Idle;
}

bool IncidentEngine::deadline_reached(
    std::uint64_t now_ns
) const noexcept
{
    return state_ == IncidentState::Capturing
        && now_ns >= metadata_.deadline_ns;
}

void IncidentEngine::finalize(
    CaptureEndReason reason,
    std::uint64_t now_ns,
    std::uint64_t pre_events,
    std::uint64_t post_events
) noexcept
{
    assert(state_ == IncidentState::Capturing);

    metadata_.finalized_at_ns = now_ns;
    metadata_.pre_event_count = pre_events;
    metadata_.post_event_count = post_events;
    metadata_.end_reason = reason;

    ++statistics_.captures_completed;

    if (reason != CaptureEndReason::DeadlineReached) {
        ++statistics_.captures_truncated;
    }

    state_ = IncidentState::PendingStorage;
}

void IncidentEngine::mark_published() noexcept
{
    assert(state_ == IncidentState::PendingStorage);

    state_ = IncidentState::Persisting;
}

void IncidentEngine::storage_finished(
    bool success,
    std::uint64_t now_ns
) noexcept
{
    assert(state_ == IncidentState::Persisting);

    if (success) {
        ++statistics_.storage_completed;
    } else {
        ++statistics_.storage_failed;
    }

    // Cooldown starts after storage completion rather
    // than trigger admission. This bounds incident frequency
    // even when storage processing is unusually slow.
    cooldown_until_ns_ = make_deadline(
        now_ns,
        policy_.cooldown_ns
    );

    state_ = IncidentState::Cooldown;

    tick(now_ns);
}

void IncidentEngine::tick(
    std::uint64_t now_ns
) noexcept
{
    if (state_ == IncidentState::Cooldown
        && now_ns >= cooldown_until_ns_) {

        state_ = IncidentState::Idle;
    }
}

} // namespace timemachine
