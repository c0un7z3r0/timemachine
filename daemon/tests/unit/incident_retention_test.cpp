
/* SPDX-License-Identifier: BSD-2-Clause */

#include "timemachine/recorder/chunked_flight_recorder.hpp"
#include "timemachine/incident/incident_engine.hpp"

#include <cstdlib>
#include <cstdint>
#include <cstdio>

namespace {

using namespace timemachine;

/**
 * @brief Report a failed test invariant.
 *
 * Unlike assert(), this check remains active in
 * Release builds.
 */
void require(bool condition, const char* message)
{
    if (!condition) {
        std::fprintf(stderr, "%s\n", message);
        std::abort();
    }
}

/**
 * @brief Append deterministic events for retention testing.
 *
 * The timestamp acts as a unique payload marker, allowing
 * the test to detect premature chunk recycling.
 */
void append_events(
    ChunkedFlightRecorder& recorder,
    std::uint64_t first,
    std::uint64_t count
)
{
    for (std::uint64_t i = 0; i < count; ++i) {
        process_event event{};

        event.timestamp_ns = first + i;
        event.type = PROCESS_EVENT_FORK;

        recorder.append(&event);
    }
}

/**
 * @brief Verify the contents of a retained segment.
 *
 * Validation covers every event rather than only the
 * descriptor's metadata and aggregate event count.
 */
void verify_segment(
    const ChunkedFlightRecorder& recorder,
    const IncidentSegment& segment,
    std::uint64_t first
)
{
    auto expected = first;

    for (const ChunkId id : segment.chunks()) {
        const auto& chunk = recorder.chunk(id);

        for (const auto& record : chunk.view()) {
            require(
                record.event.timestamp_ns == expected,
                "Retained incident payload was modified"
            );

            ++expected;
        }
    }

    require(
        expected - first == segment.event_count(),
        "Incident segment event count mismatch"
    );
}

/**
 * @brief Verify incident lifetime across repeated eviction.
 *
 * Both incident segments must remain immutable while
 * the live recorder repeatedly recycles other chunks.
 */
void test_incident_retention()
{
    constexpr std::size_t history_chunks = 4;

    constexpr std::size_t pool_chunks =
        2 * history_chunks
        + incident_segment_capacity;

    constexpr std::uint64_t history_events =
        history_chunks * records_per_chunk;

    constexpr std::uint64_t post_events =
        3 * records_per_chunk + 17;

    ChunkedFlightRecorder recorder{
        history_chunks,
        pool_chunks
    };

    IncidentEngine engine;
    IncidentSnapshot incident;

    append_events(recorder, 0, history_events);

    require(
        engine.try_trigger(
            IncidentTrigger{
                .timestamp_ns = 100,
                .reason = TriggerReason::Manual
            },
            100
        ),
        "Incident trigger rejected"
    );

    require(
        recorder.begin_incident(
            incident,
            engine.metadata()
        ),
        "Incident capture rejected"
    );

    append_events(
        recorder,
        history_events,
        post_events
    );

    recorder.finish_incident_capture();

    engine.finalize(
        CaptureEndReason::DeadlineReached,
        engine.metadata().deadline_ns,
        incident.pre_history().event_count(),
        incident.post_history().event_count()
    );

    recorder.seal_incident(
        incident,
        engine.metadata()
    );

    require(incident.sealed(), "Incident not sealed");

    require(
        incident.pre_history().event_count()
            == history_events,
        "Unexpected pre-history size"
    );

    require(
        incident.post_history().event_count()
            == post_events,
        "Unexpected post-history size"
    );

    // Replace the entire live history several times.
    // Incident chunks must remain pinned throughout.
    append_events(
        recorder,
        history_events + post_events,
        history_events * 8
    );

    verify_segment(
        recorder,
        incident.pre_history(),
        0
    );

    verify_segment(
        recorder,
        incident.post_history(),
        history_events
    );

    require(
        recorder.statistics().dropped == 0,
        "Recorder dropped events during incident retention"
    );

    recorder.release_incident(incident);

    require(
        incident.state() == IncidentSnapshotState::Empty,
        "Incident descriptor was not recycled"
    );

    const auto stats = recorder.statistics();

    require(
        stats.pool_available + stats.history_chunks
            == stats.pool_capacity,
        "Chunk references leaked after incident release"
    );
}

} // namespace

int main()
{
    test_incident_retention();

    std::puts("Incident retention test passed");

    return EXIT_SUCCESS;
}
