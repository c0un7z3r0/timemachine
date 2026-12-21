/* SPDX-License-Identifier: BSD-2-Clause */

/** @file
 * @brief Produce a synthetic v1 incident through the real recorder and writer.
 *
 * No BPF attachment, privileges, real workload or alternative serializer.
 * The file exercises history eviction, segment ordering and raw record bytes.
 */

#include "timemachine/storage/incident_storage.hpp"

#include <cstddef>
#include <cstdint>
#include <cstdio>
#include <cstring>
#include <exception>

namespace {

using namespace timemachine;

/// Initialize every transport byte; callers customize the event-specific data.
template<std::size_t N>
process_event make_event(
    std::uint64_t time,
    std::uint16_t type,
    const char (&name)[N]
) noexcept
{
    process_event event{};
    event.timestamp_ns = time;
    event.start_time_ns = 123;
    event.cgroup_id = 99;
    event.tid = 42;
    event.tgid = 42;
    event.parent_tid = 7;
    event.cpu = 8;
    event.type = type;
    // Bound the copy at compile time, including the terminating NUL.
    static_assert(N <= sizeof(event.comm));
    std::memcpy(event.comm, name, N);
    return event;
}

/// Capture and persist on one thread; all chunks remain pinned until persist
/// returns. The test deliberately reuses production capture and storage APIs.
int produce(const char* directory)
{
    IncidentStorage storage{directory};
    ChunkedFlightRecorder recorder{1, 2 + incident_segment_capacity};
    IncidentSnapshot snapshot;

    // Fill and evict one history chunk, so sequence numbers do not start at 0.
    const auto discarded = make_event(1, PROCESS_EVENT_FORK, "discarded");
    for (std::size_t i = 0; i < records_per_chunk; ++i) {
        recorder.append(&discarded);
    }

    // Pre/post classification is by ingestion, not by timestamp comparison.
    const auto fork = make_event(1100, PROCESS_EVENT_FORK, "fork");
    auto exec = make_event(900, PROCESS_EVENT_EXEC, "exec");
    exec.data = 41;
    recorder.append(&fork);
    recorder.append(&exec);

    IncidentMetadata metadata{};
    metadata.id = 42;
    metadata.trigger.timestamp_ns = 1000;
    metadata.trigger.tid = 42;
    metadata.trigger.tgid = 42;
    metadata.trigger.task_start_time_ns = 123;
    metadata.accepted_at_ns = 1000;
    metadata.deadline_ns = 2000;

    if (!recorder.begin_incident(snapshot, metadata)) {
        std::fputs("fixture: incident admission failed\n", stderr);
        return 1;
    }

    auto exit = make_event(800, PROCESS_EVENT_EXIT, "exit");
    exit.data = 256;
    recorder.append(&exit);

    // Unknown discriminants and non-UTF-8 task bytes must survive disk I/O.
    auto unknown = make_event(1300, 0x1234, "");
    unknown.tid = 43;
    unknown.cpu = 16;
    unknown.flags = 0x55aa;
    unknown.data = 0xdeadbeef;
    std::memset(unknown.comm, 'x', sizeof(unknown.comm));
    unknown.comm[0] = '\x1b';
    unknown.comm[1] = static_cast<char>(0xff);
    recorder.append(&unknown);

    recorder.finish_incident_capture();
    metadata.pre_event_count = snapshot.pre_history().event_count();
    metadata.post_event_count = snapshot.post_history().event_count();
    metadata.finalized_at_ns = 2000;
    recorder.seal_incident(snapshot, metadata);

    const auto result = storage.persist(recorder, snapshot);
    recorder.release_incident(snapshot);

    if (!result.succeeded() || result.events != 4
        || metadata.pre_event_count != 2 || metadata.post_event_count != 2) {
        std::fprintf(stderr, "fixture: persistence failed (error=%d)\n", result.error);
        return 1;
    }

    // The basename is the only stdout output, allowing a shell test to locate it.
    std::printf("%s\n", result.filename.data());
    return 0;
}

/// Customize a fully initialized record with a specific observed task identity.
template<std::size_t N>
process_event task_event(
    std::uint64_t time,
    std::uint64_t start,
    std::uint32_t tid,
    std::uint32_t tgid,
    std::uint32_t creator_or_parent,
    std::uint16_t type,
    const char (&name)[N],
    std::uint32_t data = 0
) noexcept
{
    auto event = make_event(time, type, name);
    event.start_time_ns = start;
    event.tid = tid;
    event.tgid = tgid;
    event.parent_tid = creator_or_parent;
    event.data = data;
    return event;
}

/**
 * @brief Write a realistic, synthetic OOM-related task reconstruction fixture.
 *
 * The leader exits before a sibling execs; the exec adopts the leader's TID
 * and start_time. Later the numeric TID is reused by a different task.
 * Two timestamp inversions deliberately straddle independent observations.
 * No actual OOM or workload is invoked; only the real storage path is used.
 */
int produce_reconstruction(const char* directory)
{
    IncidentStorage storage{directory};
    ChunkedFlightRecorder recorder{1, 2 + incident_segment_capacity};
    IncidentSnapshot snapshot;

    const process_event pre[] = {
        task_event(100, 90, 100, 100, 1, PROCESS_EVENT_FORK, "root"),
        task_event(200, 190, 200, 200, 100, PROCESS_EVENT_FORK, "leader"),
        task_event(230, 225, 201, 200, 200, PROCESS_EVENT_FORK, "thread"),
        task_event(220, 210, 300, 300, 200, PROCESS_EVENT_FORK, "child"),
        task_event(300, 190, 200, 200, 100, PROCESS_EVENT_EXIT, "leader"),
        task_event(310, 190, 200, 200, 100, PROCESS_EVENT_EXEC, "new-image", 201)
    };

    for (const auto& event : pre) {
        recorder.append(&event);
    }

    IncidentMetadata metadata{};
    metadata.id = 43;
    metadata.trigger.timestamp_ns = 350;
    metadata.trigger.reason = TriggerReason::OutOfMemory;
    metadata.trigger.tid = 200;
    metadata.trigger.tgid = 200;
    metadata.trigger.task_start_time_ns = 190;
    metadata.accepted_at_ns = 360;
    metadata.deadline_ns = 500;

    if (!recorder.begin_incident(snapshot, metadata)) {
        std::fputs("reconstruction fixture: admission failed\n", stderr);
        return 1;
    }

    const process_event post[] = {
        task_event(400, 190, 200, 200, 100, PROCESS_EVENT_EXIT, "new-image", 9),
        task_event(440, 430, 200, 200, 100, PROCESS_EVENT_FORK, "reused"),
        task_event(370, 210, 300, 300, 200, PROCESS_EVENT_EXIT, "child"),
        task_event(450, 430, 200, 200, 100, 0x1234, "unknown")
    };

    for (const auto& event : post) {
        recorder.append(&event);
    }

    recorder.finish_incident_capture();
    metadata.pre_event_count = snapshot.pre_history().event_count();
    metadata.post_event_count = snapshot.post_history().event_count();
    metadata.finalized_at_ns = 500;
    recorder.seal_incident(snapshot, metadata);
    const auto result = storage.persist(recorder, snapshot);
    recorder.release_incident(snapshot);

    if (!result.succeeded() || result.events != 10
        || metadata.pre_event_count != 6 || metadata.post_event_count != 4) {
        std::fprintf(stderr, "reconstruction fixture: persistence failed (error=%d)\n",
            result.error);
        return 1;
    }

    std::printf("%s\n", result.filename.data());
    return 0;
}

} // namespace

/// Accept a pre-existing, privately owned mode-0700 directory and an optional
/// reconstruction scenario. Keep the original fixture invocation unchanged.
int main(int argc, char** argv)
{
    const bool reconstruction = argc == 3 && std::strcmp(argv[2], "--reconstruction") == 0;
    if (argc != 2 && !reconstruction) {
        std::fputs("usage: incident_fixture DIRECTORY [--reconstruction]\n", stderr);
        return 2;
    }
    try {
        return reconstruction ? produce_reconstruction(argv[1]) : produce(argv[1]);
    } catch (const std::exception& error) {
        std::fprintf(stderr, "fixture: %s\n", error.what());
        return 1;
    }
}
