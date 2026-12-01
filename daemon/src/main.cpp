
// SPDX-License-Identifier: BSD-2-Clause

/** @file
 * Daemon entry point: select recorder mode, own collector lifecycle,
 * route manual signal triggers and coordinate worker shutdown.
 */

#include "timemachine/storage/snapshot_mailbox.hpp"
#include "timemachine/storage/storage_worker.hpp"
#include "timemachine/collector/process_collector.hpp"
#include "timemachine/recorder/flight_recorder.hpp"
#include "timemachine/recorder/chunked_flight_recorder.hpp"
#include "process_event.h"

#include <optional>
#include <exception>
#include <cerrno>
#include <cinttypes>
#include <csignal>
#include <cstddef>
#include <cstdint>
#include <cstdio>
#include <cstring>
#include <string_view>

#include <pthread.h>

namespace {

using timemachine::CollectorStatistics;
using timemachine::ProcessCollector;

using timemachine::FlightRecorder;
using timemachine::RecorderStatistics;
using timemachine::ChunkedFlightRecorder;

using timemachine::MailboxState;
using timemachine::SnapshotMailbox;
using timemachine::StorageWorker;

/// Signal handlers only set flags; recorder and I/O operations run outside handlers.
volatile std::sig_atomic_t stop_requested = 0;

void handle_signal(int) noexcept
{
    stop_requested = 1;
}

volatile std::sig_atomic_t snapshot_requested = 0;

void handle_snapshot_signal(int) noexcept
{
    snapshot_requested = 1;
}

bool install_signal_handlers() noexcept
{
    struct sigaction snapshot_action{};

    snapshot_action.sa_handler =
        handle_snapshot_signal;
    
    if (sigemptyset(&snapshot_action.sa_mask) < 0) {
        return false;
    }
    
    if (sigaction(
            SIGUSR1,
            &snapshot_action,
            nullptr
        ) < 0) {
        return false;
    }

    struct sigaction action {};

    action.sa_handler = handle_signal;

    if (sigemptyset(&action.sa_mask) < 0) {
        return false;
    }

    return sigaction(SIGINT, &action, nullptr) == 0
        && sigaction(SIGTERM, &action, nullptr) == 0;
}

/// pthread_sigmask returns an error number directly, not negative errno.
int mask_control_signals(int how) noexcept
{
    sigset_t signals;

    sigemptyset(&signals);

    sigaddset(&signals, SIGINT);
    sigaddset(&signals, SIGTERM);
    sigaddset(&signals, SIGUSR1);

    return pthread_sigmask(
        how,
        &signals,
        nullptr
    );
}

/// Consume a coalescing signal flag with SIGUSR1 temporarily blocked.
/// Standard signals are not a reliable counted command queue.
bool take_snapshot_request() noexcept
{
    if (snapshot_requested == 0) {
        return false;
    }

    sigset_t signals;
    sigset_t previous;

    sigemptyset(&signals);
    sigaddset(&signals, SIGUSR1);

    if (pthread_sigmask(
            SIG_BLOCK,
            &signals,
            &previous
        ) != 0) {
        return false;
    }

    const bool requested =
        snapshot_requested != 0;

    snapshot_requested = 0;

    if (pthread_sigmask(
            SIG_SETMASK,
            &previous,
            nullptr
        ) != 0) {
        std::terminate();
    }

    return requested;
}

const char* event_name(__u16 type) noexcept
{
    switch (type) {
    case PROCESS_EVENT_FORK:
        return "FORK";

    case PROCESS_EVENT_EXEC:
        return "EXEC";

    case PROCESS_EVENT_EXIT:
        return "EXIT";

    default:
        return "UNKNOWN";
    }
}

/// Hot-path adapter; Collector has already checked payload size.
void record_event(
    void* context,
    const void* data,
    std::size_t
) noexcept
{
    auto& recorder =
        *static_cast<FlightRecorder*>(context);

    recorder.append(data);
}

/// Hot-path adapter for chunk storage; no mailbox access per event.
void record_chunked_event(
    void* context,
    const void* data,
    std::size_t
) noexcept
{
    auto& recorder =
        *static_cast<ChunkedFlightRecorder*>(context);

    recorder.append(data);
}

/// Diagnostic mode only: copy borrowed bytes and bound comm formatting.
void print_event(
    void*,
    const void* data,
    std::size_t
) noexcept
{
    process_event event;

    std::memcpy(
        &event,
        data,
        sizeof(event)
    );

    std::printf(
        "%-5s "
        "ts=%" PRIu64 " "
        "start=%" PRIu64 " "
        "cgroup=%" PRIu64 " "
        "tid=%u "
        "tgid=%u "
        "parent=%u "
        "cpu=%u "
        "data=%u "
        "comm=%.*s\n",
        event_name(event.type),
        static_cast<std::uint64_t>(
            event.timestamp_ns
        ),
        static_cast<std::uint64_t>(
            event.start_time_ns
        ),
        static_cast<std::uint64_t>(
            event.cgroup_id
        ),
        event.tid,
        event.tgid,
        event.parent_tid,
        event.cpu,
        event.data,
        static_cast<int>(sizeof(event.comm)),
        event.comm
    );
}

void print_error(
    const char* operation,
    int error
) noexcept
{
    std::fprintf(
        stderr,
        "%s: %s (%d)\n",
        operation,
        std::strerror(-error),
        error
    );
}

void print_statistics(
    const CollectorStatistics& stats
) noexcept
{
    const auto total =
        stats.submitted + stats.dropped;

    const double drop_rate =
        total == 0
            ? 0.0
            : 100.0
                * static_cast<double>(stats.dropped)
                / static_cast<double>(total);

    std::printf(
        "\n=== Collector statistics ===\n"
        "Submitted : %" PRIu64 "\n"
        "Dropped   : %" PRIu64 "\n"
        "Received  : %" PRIu64 "\n"
        "Malformed : %" PRIu64 "\n"
        "Drop rate : %.6f%%\n",
        stats.submitted,
        stats.dropped,
        stats.received,
        stats.malformed,
        drop_rate
    );

    if (stats.submitted !=
        stats.received + stats.malformed) {
        std::fprintf(
            stderr,
            "Warning: event accounting mismatch\n"
        );
    }
}

void print_recorder_statistics(
    const FlightRecorder& recorder
) noexcept
{
    const auto stats = recorder.statistics();
    const auto history = recorder.view();

    std::printf(
        "\n=== Flight Recorder statistics ===\n"
        "Capacity    : %zu events\n"
        "Memory      : %zu bytes\n"
        "Written     : %" PRIu64 "\n"
        "Retained    : %" PRIu64 "\n"
        "Overwritten : %" PRIu64 "\n"
        "First span  : %zu events\n"
        "Second span : %zu events\n",
        stats.capacity,
        stats.memory_bytes,
        stats.written,
        stats.retained,
        stats.overwritten,
        history.first.size(),
        history.second.size()
    );
}

void print_chunked_statistics(
    const ChunkedFlightRecorder& recorder
) noexcept
{
    const auto stats = recorder.statistics();

    std::printf(
        "\n=== Chunked Recorder statistics ===\n"
        "Written            : %" PRIu64 "\n"
        "Retained           : %" PRIu64 "\n"
        "Overwritten        : %" PRIu64 "\n"
        "Recorder drops     : %" PRIu64 "\n"
        "Chunk rotations    : %" PRIu64 "\n"
        "Snapshots created  : %" PRIu64 "\n"
        "Snapshots rejected : %" PRIu64 "\n"
        "History chunks     : %zu\n"
        "Pool capacity      : %zu\n"
        "Pool available     : %zu\n"
        "Pool memory        : %zu bytes\n",
        stats.written,
        stats.retained,
        stats.overwritten,
        stats.dropped,
        stats.rotations,
        stats.snapshots_created,
        stats.snapshots_rejected,
        stats.history_chunks,
        stats.pool_capacity,
        stats.pool_available,
        stats.memory_bytes
    );
}

/// Acquire completion before releasing pins; copy result before slot reuse.
void complete_snapshot(
    ChunkedFlightRecorder& recorder,
    SnapshotMailbox& mailbox
) noexcept
{
    if (mailbox.state() != MailboxState::Completed) {
        return;
    }

    const auto result = mailbox.result();

    recorder.release(
        mailbox.completed_snapshot()
    );

    mailbox.recycle();

    std::printf(
        "Snapshot completed: "
        "events=%" PRIu64 " "
        "bytes=%" PRIu64 " "
        "checksum=%016" PRIx64 " "
        "error=%d\n",
        result.events,
        result.bytes,
        result.checksum,
        result.error
    );

    std::fflush(stdout);
}

} // namespace

int main(int argc, char** argv)
{
    enum class Mode {
        Record,
        Chunked,
        CountOnly,
        Print
    };
    
    Mode mode = Mode::Record;
    
    if (argc > 2) {
        std::fprintf(
            stderr,
            "Usage: %s [--count-only | --print]\n",
            argv[0]
        );
        return 1;
    }
    
    if (argc == 2) {
        const std::string_view arg{argv[1]};
    
        if (arg == "--count-only") {
            mode = Mode::CountOnly;
        } else if (arg == "--print") {
            mode = Mode::Print;
        } else if (arg == "--chunked") {
            mode = Mode::Chunked;
        } else {
            std::fprintf(
                stderr,
                "Usage: %s [--count-only | --print]\n",
                argv[0]
            );
            return 1;
        }
    }

    if (!install_signal_handlers()) {
        std::perror("sigaction");
        return 1;
    }

    /// Allocate selected recorder before attaching BPF producers.
    std::optional<FlightRecorder> recorder;
    std::optional<ChunkedFlightRecorder> chunked_recorder;

    ProcessCollector::EventCallback callback = nullptr;
    void* context = nullptr;
    
    switch (mode) {
    case Mode::Record:
        try {
            recorder.emplace(
                FlightRecorder::default_memory_bytes
            );
        } catch (const std::exception& error) {
            std::fprintf(
                stderr,
                "Flight Recorder initialization: %s\n",
                error.what()
            );
            return 1;
        }
    
        callback = &record_event;
        context = &recorder.value();
        break;

    case Mode::Chunked:
        try {
            chunked_recorder.emplace();
        } catch (const std::exception& error) {
            std::fprintf(
                stderr,
                "Chunked Recorder initialization: %s\n",
                error.what()
            );
    
            return 1;
        }
    
        callback = &record_chunked_event;
        context = &chunked_recorder.value();
    
        break;
    
    case Mode::Print:
        callback = &print_event;
        break;
    
    case Mode::CountOnly:
        break;
    }
    
    ProcessCollector collector{
        callback,
        context
    };

    const int start_result = collector.start();

    if (start_result < 0) {
        print_error(
            "Collector start",
            start_result
        );

        return 1;
    }

    SnapshotMailbox mailbox;

    std::optional<StorageWorker> storage;

    /// Worker inherits blocked control signals; main handles them after unblocking.
    if (chunked_recorder) {
        const int mask_result =
            mask_control_signals(SIG_BLOCK);

        if (mask_result != 0) {
            print_error("Signal mask", -mask_result);
            (void)collector.stop();
            return 1;
        }

        try {
            storage.emplace(
                *chunked_recorder,
                mailbox
            );
        } catch (const std::exception& error) {
            std::fprintf(
                stderr,
                "Storage Worker: %s\n",
                error.what()
            );

            (void)mask_control_signals(SIG_UNBLOCK);
            (void)collector.stop();

            return 1;
        }

        if (mask_control_signals(SIG_UNBLOCK) != 0) {
            mailbox.stop();
            storage->join();

            (void)collector.stop();

            return 1;
        }
    }

    const char* mode_name =
        mode == Mode::Record    ? "record" :
        mode == Mode::Chunked   ? "chunked" :
        mode == Mode::Print     ? "print" :
                                  "count-only";

    std::printf(
        "Time Machine collector started (%s)\n",
        mode_name
    );

    /// Readiness must be visible when stdout is redirected by benchmark scripts.
    std::fflush(stdout);

    bool success = true;

    /// Control work runs between polls, not per event. EINTR still permits
    /// processing signal requests; sustained traffic may delay control handling.
    while (!stop_requested) {
        const int result = collector.poll(250);
    
        if (result < 0 && result != -EINTR) {
            print_error("Collector poll", result);
            success = false;
            break;
        }
    
        if (chunked_recorder) {
            complete_snapshot(
                *chunked_recorder,
                mailbox
            );
    
            if (take_snapshot_request()) {
                if (mailbox.state() == MailboxState::Idle
                    && chunked_recorder->capture(
                        mailbox.writable_snapshot()
                    )) {
    
                    mailbox.publish();
    
                    std::printf("Snapshot published\n");
                } else {
                    std::fprintf(
                        stderr,
                        "Snapshot request rejected\n"
                    );
                }
            }
        }
    }

    const int stop_result = collector.stop();

    if (stop_result < 0) {
        print_error(
            "Collector stop",
            stop_result
        );

        success = false;
    }

    /// Finish worker reads before releasing pins and destroying recorder memory.
    if (storage) {
        mailbox.wait_for_completion();
    
        complete_snapshot(
            *chunked_recorder,
            mailbox
        );
    
        mailbox.stop();
    
        storage->join();
    }

    CollectorStatistics stats{};

    const int stats_result =
        collector.statistics(stats);

    if (stats_result < 0) {
        print_error(
            "Collector statistics",
            stats_result
        );

        success = false;
    } else {
        print_statistics(stats);
    }

    if (recorder) {
        print_recorder_statistics(*recorder);
    
        if (stats_result == 0 &&
            recorder->statistics().written != stats.received) {
            std::fprintf(
                stderr,
                "Warning: recorder accounting mismatch\n"
            );
    
            success = false;
        }
    }

    if (chunked_recorder) {
        /// Temporary synchronous shutdown diagnostic; also changes snapshot counters.
        // Временное >
        timemachine::RecorderSnapshot snapshot;

        if (chunked_recorder->capture(snapshot)) {
            std::uint64_t counted_events = 0;

            for (const auto id : snapshot.chunks()) {
                const auto& chunk =
                    chunked_recorder->chunk(id);

                counted_events += chunk.view().size();
            }

            std::printf(
                "\n=== Snapshot ===\n"
                "Chunks         : %zu\n"
                "Events         : %" PRIu64 "\n"
                "Counted events : %" PRIu64 "\n"
                "First sequence : %" PRIu64 "\n"
                "End sequence   : %" PRIu64 "\n",
                snapshot.chunks().size(),
                snapshot.event_count(),
                counted_events,
                snapshot.first_sequence(),
                snapshot.end_sequence()
            );

            if (counted_events != snapshot.event_count()) {
                std::fprintf(stderr, "Snapshot size mismatch\n");
                success = false;
            }

            chunked_recorder->release(snapshot);
        }
        // Временное <
        print_chunked_statistics(*chunked_recorder);
    
        const auto recorder_stats =
            chunked_recorder->statistics();
    
        if (stats_result == 0 &&
            recorder_stats.written +
            recorder_stats.dropped != stats.received) {
    
            std::fprintf(
                stderr,
                "Warning: chunked recorder accounting mismatch\n"
            );
    
            success = false;
        }
    }

    return success ? 0 : 1;
}
