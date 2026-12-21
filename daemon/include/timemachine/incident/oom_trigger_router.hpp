/* SPDX-License-Identifier: BSD-2-Clause */

/** @file
 * @brief Account for decoded OOM notifications at Collector control boundaries.
 */

#pragma once

#include "timemachine/incident/incident_controller.hpp"

namespace timemachine {

/// Outcomes for valid OOM notifications dispatched by the transport.
struct OomRoutingStatistics {
    std::uint64_t accepted{};         ///< A capture was successfully admitted.
    std::uint64_t rejected{};         ///< Busy, cooldown or retention rejection.
    std::uint64_t ignored_shutdown{}; ///< Stop flag observed before admission.
};

/**
 * @brief Reuse the ordinary incident policy instead of introducing a second state machine.
 *
 * Owner thread only. The caller supplies the observation/admission clock and
 * the observed shutdown flag. No queue, retries or replacement of a busy
 * incident. The kernel trigger timestamp is deliberately preserved.
 */
class OomTriggerRouter final {
public:
    /// Borrow the existing controller for the entire dispatch lifetime.
    explicit OomTriggerRouter(IncidentController& incidents) noexcept
        : incidents_{incidents}
    {
    }

    // Stable callback context; copying could split the routing accounting.
    OomTriggerRouter(const OomTriggerRouter&) = delete;
    OomTriggerRouter& operator=(const OomTriggerRouter&) = delete;
    OomTriggerRouter(OomTriggerRouter&&) = delete;
    OomTriggerRouter& operator=(OomTriggerRouter&&) = delete;

    /// Return true only when this notification started a new capture.
    [[nodiscard]] bool dispatch(
        const IncidentTrigger& trigger,
        std::uint64_t now_ns,
        bool stopping
    ) noexcept
    {
        if (stopping) {
            ++statistics_.ignored_shutdown;
            return false;
        }

        if (incidents_.trigger(trigger, now_ns)) {
            ++statistics_.accepted;
            return true;
        }

        ++statistics_.rejected;
        return false;
    }

    /// No synchronization needed: access is restricted to the Collector.
    [[nodiscard]] OomRoutingStatistics statistics() const noexcept
    {
        return statistics_;
    }

private:
    IncidentController& incidents_;
    OomRoutingStatistics statistics_{};
};

} // namespace timemachine
