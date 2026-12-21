/* SPDX-License-Identifier: BSD-2-Clause */

/** @file
 * @brief Exercise the real Collector-side controller and worker without BPF.
 *
 * Synthetic payloads and an explicitly controlled monotonic clock make
 * lifecycle tests independent of sleep durations and kernel privileges.
 */

#include "timemachine/incident/incident_controller.hpp"
#include "timemachine/storage/storage_worker.hpp"

#include <cerrno>
#include <cstddef>
#include <cstdint>
#include <cstdio>
#include <cstdlib>
#include <span>

namespace {

using namespace timemachine;

// Small live history forces eviction; preserve the full incident reserve.
constexpr std::size_t history_chunks = 4;
constexpr std::size_t pool_chunks =
    2 * history_chunks + incident_segment_capacity;

constexpr IncidentPolicy policy{
    .post_duration_ns = 10,
    .cooldown_ns = 30
};

/// Unlike assert(), test checks remain active in optimized builds.
void require(bool condition, const char* message)
{
    if (!condition) {
        std::fprintf(stderr, "%s\n", message);
        std::abort();
    }
}

/// Generate a deterministic initialized wire record with a unique marker.
process_event make_event(std::uint64_t marker) noexcept
{
    process_event event{};
    event.timestamp_ns = marker;
    event.type = PROCESS_EVENT_FORK;
    return event;
}

/// Append a deterministic contiguous input range through the real hot path.
void append_events(
    ChunkedFlightRecorder& recorder,
    std::uint64_t first,
    std::uint64_t count
)
{
    for (std::uint64_t i = 0; i < count; ++i) {
        const auto event = make_event(first + i);
        recorder.append(&event);
    }
}

/// Independent expected checksum of the original wire bytes in ingestion order.
std::uint64_t expected_checksum(
    std::uint64_t first,
    std::uint64_t count
)
{
    std::uint64_t checksum = 14695981039346656037ULL;

    for (std::uint64_t i = 0; i < count; ++i) {
        const auto event = make_event(first + i);
        const auto bytes = std::as_bytes(std::span{&event, 1});

        for (const auto byte : bytes) {
            checksum ^= std::to_integer<std::uint8_t>(byte);
            checksum *= 1099511628211ULL;
        }
    }

    return checksum;
}

/// Admit a manual trigger at a deterministic clock boundary.
bool trigger(IncidentController& controller, std::uint64_t now)
{
    return controller.trigger(
        IncidentTrigger{
            .timestamp_ns = now,
            .reason = TriggerReason::Manual
        },
        now
    );
}

/// Check that only live history references remain after acknowledgement.
void verify_recycled(
    const ChunkedFlightRecorder& recorder,
    IncidentController& controller
)
{
    const auto stats = recorder.statistics();

    require(stats.dropped == 0, "Recorder unexpectedly dropped an event");
    require(
        stats.pool_available + stats.history_chunks == stats.pool_capacity,
        "An incident leaked pool references"
    );
    require(controller.mailbox().state() == MailboxState::Idle, "Mailbox not Idle");
}

/// Wait for a real worker and verify its completion can be consumed only once.
IncidentCompletion await_completion(
    IncidentController& controller,
    std::uint64_t now
)
{
    controller.mailbox().wait_for_completion();

    const auto completion = controller.complete(now);

    require(completion.has_value(), "Expected an incident completion");
    require(!controller.complete(now), "Completion consumed more than once");

    return *completion;
}

/**
 * @brief Exercise deadline, repeated admission and asynchronous worker read.
 *
 * Post-history contains both a full chunk and a partial chunk. While the
 * worker can read the pinned descriptor, the Collector rotates live history
 * repeatedly. Expected checksum covers both segments, including the boundary.
 */
void test_deadline_and_cooldown()
{
    ChunkedFlightRecorder recorder{history_chunks, pool_chunks};
    IncidentController controller{recorder, policy};
    StorageWorker worker{recorder, controller.mailbox()};

    constexpr std::uint64_t pre = 2 * records_per_chunk + 13;
    constexpr std::uint64_t post = records_per_chunk + 17;

    append_events(recorder, 0, pre);

    require(trigger(controller, 100), "First trigger rejected");
    require(controller.state() == IncidentState::Capturing, "Not capturing");
    require(controller.mailbox().state() == MailboxState::Idle, "Premature publish");
    require(!controller.complete(101), "Unpublished incident completed");
    require(!trigger(controller, 102), "Busy capture accepted a trigger");

    append_events(recorder, pre, post);

    require(!controller.advance(109), "Finalized before deadline");
    require(controller.advance(110), "Deadline did not publish");
    require(controller.state() == IncidentState::Persisting, "Not persisting");

    // Completion may already be available, but pins belong to Collector until
    // acknowledgement. This also covers delayed completion under live eviction.
    append_events(recorder, pre + post, 12 * records_per_chunk);
    require(!trigger(controller, 111), "Unacknowledged incident accepted a trigger");

    const auto completion = await_completion(controller, 125);
    require(completion.metadata.id == 1, "Wrong incident ID");
    require(
        completion.metadata.end_reason == CaptureEndReason::DeadlineReached,
        "Wrong deadline reason"
    );
    require(completion.metadata.pre_event_count == pre, "Wrong pre count");
    require(completion.metadata.post_event_count == post, "Wrong post count");
    require(completion.metadata.accepted_at_ns == 100, "Wrong admission time");
    require(completion.metadata.deadline_ns == 110, "Wrong deadline");
    require(completion.metadata.finalized_at_ns == 110, "Wrong finalization time");
    require(completion.result.error == 0, "Worker rejected valid incident");
    require(completion.result.events == pre + post, "Wrong worker event count");
    require(
        completion.result.bytes == (pre + post) * sizeof(process_event),
        "Wrong byte count"
    );
    require(
        completion.result.checksum == expected_checksum(0, pre + post),
        "Wrong payload checksum"
    );

    verify_recycled(recorder, controller);
    require(
        controller.state() == IncidentState::Cooldown,
        "No cooldown after completion"
    );
    require(!trigger(controller, 154), "Accepted during cooldown");
    require(trigger(controller, 155), "Cooldown did not expire after completion");

    // Reuse the same descriptor and worker; no post events are necessary.
    require(controller.metadata().id == 2, "Incident ID did not advance");
    require(controller.finish_on_shutdown(156), "Shutdown did not publish");
    require(!controller.finish_on_shutdown(157), "Duplicate shutdown publication");

    const auto second = await_completion(controller, 158);
    require(
        second.metadata.end_reason == CaptureEndReason::Shutdown,
        "Wrong shutdown reason"
    );
    require(second.metadata.post_event_count == 0, "Unexpected post events");
    require(second.result.error == 0, "Worker rejected pre-only capture");

    verify_recycled(recorder, controller);

    const auto stats = controller.statistics();

    require(stats.triggers_received == 5, "Wrong observed trigger count");
    require(stats.triggers_accepted == 2, "Wrong admitted trigger count");
    require(stats.rejected_busy == 2, "Wrong busy rejection count");
    require(stats.rejected_cooldown == 1, "Wrong cooldown rejection count");
    require(stats.captures_completed == 2, "Wrong completed capture count");
    require(stats.captures_truncated == 1, "Wrong truncated capture count");
    require(stats.storage_completed == 2, "Wrong successful completion count");
    require(stats.storage_failed == 0, "Unexpected worker failure");

    controller.mailbox().stop();
    worker.join();
}

/// Validate an empty incident, including the FNV offset basis.
void test_empty_incident()
{
    ChunkedFlightRecorder recorder{history_chunks, pool_chunks};
    IncidentController controller{recorder, policy};
    StorageWorker worker{recorder, controller.mailbox()};

    require(!controller.finish_on_shutdown(0), "Idle shutdown published");
    require(trigger(controller, 1), "Empty history should permit capture");
    require(controller.advance(11), "Empty capture did not publish");

    const auto completion = await_completion(controller, 12);
    require(completion.metadata.pre_event_count == 0, "Unexpected pre events");
    require(completion.metadata.post_event_count == 0, "Unexpected post events");
    require(completion.result.error == 0, "Worker rejected empty capture");
    require(
        completion.result.events == 0 && completion.result.bytes == 0,
        "Wrong empty totals"
    );
    require(
        completion.result.checksum == expected_checksum(0, 0),
        "Wrong empty checksum"
    );

    verify_recycled(recorder, controller);
    controller.mailbox().stop();
    worker.join();
}

/// Stop a real worker that has never been given a descriptor.
void test_idle_worker_shutdown()
{
    ChunkedFlightRecorder recorder{history_chunks, pool_chunks};
    IncidentController controller{recorder, policy};
    StorageWorker worker{recorder, controller.mailbox()};

    require(!controller.finish_on_shutdown(1), "Idle shutdown published");
    require(!controller.complete(1), "Idle mailbox had a result");
    verify_recycled(recorder, controller);

    controller.mailbox().stop();
    worker.join();
}

/**
 * @brief Inject malformed incident metadata through the recorder's low-level API.
 *
 * The normal controller never publishes ID zero. Exercise the worker's actual
 * validation error path independently from the controller's injected I/O error.
 * The Collector must still release references only after acknowledgement.
 */
void test_worker_rejects_bad_metadata()
{
    ChunkedFlightRecorder recorder{history_chunks, pool_chunks};
    SnapshotMailbox mailbox;
    StorageWorker worker{recorder, mailbox};

    append_events(recorder, 0, 3);

    auto& snapshot = mailbox.writable_snapshot();
    IncidentMetadata metadata{}; // Deliberately leave ID zero.

    require(recorder.begin_incident(snapshot, metadata), "Capture rejected");
    recorder.finish_incident_capture();
    metadata.pre_event_count = snapshot.pre_history().event_count();
    metadata.post_event_count = snapshot.post_history().event_count();
    recorder.seal_incident(snapshot, metadata);

    mailbox.publish();
    mailbox.wait_for_completion();

    require(mailbox.result().error == EPROTO, "Worker accepted malformed metadata");

    recorder.release_incident(mailbox.completed_snapshot());
    mailbox.recycle();
    const auto stats = recorder.statistics();

    require(
        stats.pool_available + stats.history_chunks == stats.pool_capacity,
        "Invalid incident leaked references"
    );

    mailbox.stop();
    worker.join();
}

/// Pre-history can be empty without invalidating the first post sequence.
void test_post_only_incident()
{
    ChunkedFlightRecorder recorder{history_chunks, pool_chunks};
    IncidentController controller{recorder, policy};
    StorageWorker worker{recorder, controller.mailbox()};

    require(trigger(controller, 100), "Post-only trigger rejected");
    append_events(recorder, 42, 17);
    require(
        controller.finish_on_shutdown(101),
        "Post-only shutdown did not publish"
    );

    const auto completion = await_completion(controller, 102);
    require(completion.metadata.pre_event_count == 0, "Unexpected pre events");
    require(completion.metadata.post_event_count == 17, "Wrong post events");
    require(completion.result.error == 0, "Worker rejected post-only capture");
    require(
        completion.result.checksum == expected_checksum(42, 17),
        "Wrong post-only checksum"
    );

    verify_recycled(recorder, controller);
    controller.mailbox().stop();
    worker.join();
}

/**
 * @brief Reach capacity exactly or cross it within a batch.
 *
 * An exactly full last active chunk must be recognized without waiting for
 * the next event. Any extra events on the overshoot path stay in live history.
 * A synchronous consumer role injects an error to test the failure cleanup
 * path deterministically; the real threaded worker is exercised above.
 */
void test_capacity(bool overshoot)
{
    ChunkedFlightRecorder recorder{history_chunks, pool_chunks};
    IncidentController controller{recorder, policy};

    constexpr std::uint64_t maximum_post =
        incident_segment_capacity * records_per_chunk;

    require(trigger(controller, 1), "Capacity trigger rejected");
    append_events(recorder, 0, maximum_post + (overshoot ? 13 : 0));
    require(controller.advance(2), "Capacity not recognized");
    require(
        controller.state() == IncidentState::Persisting,
        "Capacity not published"
    );
    require(
        controller.metadata().end_reason == CaptureEndReason::CapacityReached,
        "Wrong capacity reason"
    );

    // No worker thread in this test: execute the consumer side sequentially
    // and inject a positive errno-style failure after inspecting the snapshot.
    auto& mailbox = controller.mailbox();
    const auto* snapshot = mailbox.wait_for_snapshot();

    require(
        snapshot != nullptr && snapshot->sealed(),
        "No sealed capacity snapshot"
    );
    require(
        snapshot->post_history().chunks().size() == incident_segment_capacity,
        "Wrong post chunk count"
    );
    require(
        snapshot->post_history().event_count() == maximum_post,
        "Wrong capacity event count"
    );

    require(
        recorder.statistics().written == maximum_post + (overshoot ? 13 : 0),
        "Live history lost overshoot events"
    );

    mailbox.complete(SnapshotResult{.error = EIO});
    const auto completion = await_completion(controller, 3);

    require(completion.result.error == EIO, "Failure result not forwarded");
    require(
        controller.state() == IncidentState::Cooldown,
        "Failure did not enter cooldown"
    );
    require(
        controller.statistics().storage_failed == 1,
        "Failure counter not updated"
    );
    require(
        controller.statistics().captures_truncated == 1,
        "Capacity not counted as truncated"
    );

    verify_recycled(recorder, controller);
    mailbox.stop();
}

/// A pool configured only for ordinary snapshots cannot admit an incident.
void test_admission_rollback()
{
    ChunkedFlightRecorder recorder{history_chunks, 2 * history_chunks};
    IncidentController controller{recorder, policy};

    append_events(recorder, 0, 5);
    require(!trigger(controller, 1), "Accepted with insufficient reserve");
    require(
        controller.state() == IncidentState::Idle,
        "Admission did not roll back"
    );
    require(
        controller.statistics().rejected_capture == 1,
        "Capture rejection not counted"
    );
    require(
        !controller.finish_on_shutdown(2),
        "Rejected capture published during shutdown"
    );

    verify_recycled(recorder, controller);
    controller.mailbox().stop();
}

} // namespace

/// Run all lifecycle scenarios without requiring kernel BPF access.
int main()
{
    test_deadline_and_cooldown();
    test_empty_incident();
    test_idle_worker_shutdown();
    test_worker_rejects_bad_metadata();
    test_post_only_incident();
    test_capacity(false);
    test_capacity(true);
    test_admission_rollback();

    std::puts("Incident controller tests passed");

    return EXIT_SUCCESS;
}
