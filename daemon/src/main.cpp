
// SPDX-License-Identifier: BSD-2-Clause

/** @file
 * Daemon entry point: select recorder mode, own collector lifecycle,
 * route manual and optional OOM triggers and coordinate worker shutdown.
 */

#include "timemachine/incident/incident_controller.hpp"
#include "timemachine/storage/storage_worker.hpp"
#include "timemachine/collector/process_collector.hpp"
#include "timemachine/collector/oom_collector.hpp"
#include "timemachine/incident/oom_trigger_router.hpp"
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
#include <cstdlib>
#include <cstring>
#include <string_view>

#include <pthread.h>
#include <time.h>

namespace {

using timemachine::CollectorStatistics;
using timemachine::ProcessCollector;
using timemachine::OomCollector;
using timemachine::OomCollectorStatistics;
using timemachine::OomTriggerRouter;
using timemachine::OomRoutingStatistics;

using timemachine::FlightRecorder;
using timemachine::RecorderStatistics;
using timemachine::ChunkedFlightRecorder;

using timemachine::CaptureEndReason;
using timemachine::IncidentController;
using timemachine::IncidentMetadata;
using timemachine::IncidentTrigger;
using timemachine::TriggerReason;
using timemachine::StorageWorker;
using timemachine::IncidentStorage;
using timemachine::StorageStatus;

/// Signal handlers only set flags; recorder and I/O operations run outside handlers.
volatile std::sig_atomic_t stop_requested = 0;

/// Record a termination request without performing any non-signal-safe work.
void handle_signal(int) noexcept
{
    stop_requested = 1;
}

volatile std::sig_atomic_t incident_requested = 0;

/// Coalesce manual incident requests until the Collector reaches a boundary.
void handle_incident_signal(int) noexcept
{
    incident_requested = 1;
}

/// Install non-restarting control handlers so an interrupted wait can return.
bool install_signal_handlers() noexcept
{
    struct sigaction incident_action{};

    incident_action.sa_handler =
        handle_incident_signal;
    
    if (sigemptyset(&incident_action.sa_mask) < 0) {
        return false;
    }
    
    if (sigaction(
            SIGUSR1,
            &incident_action,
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
bool take_incident_request() noexcept
{
    if (incident_requested == 0) {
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
        incident_requested != 0;

    incident_requested = 0;

    if (pthread_sigmask(
            SIG_SETMASK,
            &previous,
            nullptr
        ) != 0) {
        std::terminate();
    }

    return requested;
}

/// Map the wire event type to a diagnostic name.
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

/// Report a negative errno-style result from Collector or pthread adapters.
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

/// Report kernel transport and Collector accounting after detach/drain.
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

/// Report the fixed-size recorder and its logical history spans.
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

/// Report live chunk history, recorder drops and pool accounting.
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

/// Read the same clock domain as bpf_ktime_get_ns(), once per control batch.
/// CLOCK_MONOTONIC is supported on the target Linux systems; failure is fatal
/// rather than silently evaluating deadlines in a different clock domain.
std::uint64_t monotonic_now_ns() noexcept
{
    timespec now{};

    if (clock_gettime(CLOCK_MONOTONIC, &now) != 0) {
        std::perror("clock_gettime(CLOCK_MONOTONIC)");
        std::abort();
    }

    return static_cast<std::uint64_t>(now.tv_sec) * 1'000'000'000ULL
        + static_cast<std::uint64_t>(now.tv_nsec);
}

/// Rare control-path callback; invoked only between process event batches.
/// Log after consume() returns so the borrowed ring record is released first.
void route_oom_trigger(void* context, const IncidentTrigger& trigger) noexcept
{
    auto& router = *static_cast<OomTriggerRouter*>(context);
    const bool stopping = stop_requested != 0;
    (void)router.dispatch(trigger, stopping ? 0 : monotonic_now_ns(), stopping);
}

/// Use one admission diagnostic for both sources; kernel and admission clocks
/// remain distinct. The trigger identifiers identify the victim for OOM.
void print_incident_accepted(const IncidentMetadata& metadata) noexcept
{
    const auto& trigger = metadata.trigger;

    std::printf(
        "Incident accepted: id=%" PRIu64 " deadline_ns=%" PRIu64 " "
        "source=%s trigger_ns=%" PRIu64 " accepted_ns=%" PRIu64 " "
        "tid=%" PRIu32 " tgid=%" PRIu32 " start_ns=%" PRIu64 "\n",
        metadata.id,
        metadata.deadline_ns,
        trigger.reason == TriggerReason::OutOfMemory ? "oom" : "manual",
        trigger.timestamp_ns,
        metadata.accepted_at_ns,
        trigger.tid,
        trigger.tgid,
        trigger.task_start_time_ns
    );

    std::fflush(stdout);
}

/// OOM transport and policy outcomes are not process-event loss counters.
void print_oom_statistics(
    const OomCollectorStatistics& transport,
    const OomRoutingStatistics& routing
) noexcept
{
    std::printf(
        "\n=== OOM trigger statistics ===\n"
        "Submitted        : %" PRIu64 "\n"
        "Dropped          : %" PRIu64 "\n"
        "Received         : %" PRIu64 "\n"
        "Malformed        : %" PRIu64 "\n"
        "Accepted         : %" PRIu64 "\n"
        "Rejected         : %" PRIu64 "\n"
        "Ignored shutdown : %" PRIu64 "\n",
        transport.submitted,
        transport.dropped,
        transport.received,
        transport.malformed,
        routing.accepted,
        routing.rejected,
        routing.ignored_shutdown + transport.ignored_on_stop
    );

    if (transport.submitted != transport.received + transport.malformed
        || transport.received != routing.accepted + routing.rejected
            + routing.ignored_shutdown + transport.ignored_on_stop) {
        std::fprintf(stderr, "Warning: OOM notification accounting mismatch\n");
    }
}

/// Stable diagnostic names for capture termination, not a persistent ABI.
const char* capture_end_name(CaptureEndReason reason) noexcept
{
    switch (reason) {
    case CaptureEndReason::DeadlineReached:
        return "deadline";
    case CaptureEndReason::CapacityReached:
        return "capacity";
    case CaptureEndReason::Shutdown:
        return "shutdown";
    }

    return "unknown";
}

/// Log publication only on the cold path; the worker reads pins concurrently.
void print_incident_published(const IncidentMetadata& metadata) noexcept
{
    std::printf(
        "Incident published: id=%" PRIu64 " reason=%s "
        "pre=%" PRIu64 " post=%" PRIu64 " "
        "deadline_ns=%" PRIu64 " finalized_ns=%" PRIu64 "\n",
        metadata.id,
        capture_end_name(metadata.end_reason),
        metadata.pre_event_count,
        metadata.post_event_count,
        metadata.deadline_ns,
        metadata.finalized_at_ns
    );

    std::fflush(stdout);
}

/// Distinguish a visible but unconfirmed file from a durable commit.
const char* storage_status_name(StorageStatus status) noexcept
{
    switch (status) {
    case StorageStatus::NotPublished:
        return "not-published";
    case StorageStatus::PublishedUnconfirmed:
        return "published-unconfirmed";
    case StorageStatus::Durable:
        return "durable";
    }

    return "unknown";
}

/// Acknowledge a ready result; report failure without abandoning live recording.
bool complete_incident(
    IncidentController& incidents,
    std::uint64_t now_ns
) noexcept
{
    const auto completion = incidents.complete(now_ns);

    if (!completion) {
        return true;
    }

    const auto& result = completion->result;

    // The basename refers to the directory opened before BPF attachment.
    std::printf(
        "Incident worker finished: id=%" PRIu64 " "
        "events=%" PRIu64 " bytes=%" PRIu64 " "
        "file_bytes=%" PRIu64 " crc32c=%08" PRIx32 " "
        "status=%s error=%d cleanup_error=%d file=%s\n",
        completion->metadata.id,
        result.events,
        result.bytes,
        result.file_bytes_written,
        result.checksum,
        storage_status_name(result.status),
        result.error,
        result.cleanup_error,
        result.filename[0] != '\0' ? result.filename.data() : "-"
    );

    std::fflush(stdout);

    return result.succeeded();
}

/// Expose policy rejections separately from transport and recorder loss.
void print_incident_statistics(const IncidentController& incidents) noexcept
{
    const auto stats = incidents.statistics();

    std::printf(
        "\n=== Incident statistics ===\n"
        "Triggers observed   : %" PRIu64 "\n"
        "Policy admissions  : %" PRIu64 "\n"
        "Rejected busy      : %" PRIu64 "\n"
        "Rejected cooldown  : %" PRIu64 "\n"
        "Rejected capture   : %" PRIu64 "\n"
        "Captures completed : %" PRIu64 "\n"
        "Captures truncated : %" PRIu64 "\n"
        "Worker completed   : %" PRIu64 "\n"
        "Worker failed      : %" PRIu64 "\n",
        stats.triggers_received,
        stats.triggers_accepted,
        stats.rejected_busy,
        stats.rejected_cooldown,
        stats.rejected_capture,
        stats.captures_completed,
        stats.captures_truncated,
        stats.storage_completed,
        stats.storage_failed
    );
}

} // namespace

/// Own the entire runtime; the worker is stopped and joined before recorder teardown.
int main(int argc, char** argv)
{
    enum class Mode {
        Record,
        Chunked,
        CountOnly,
        Print
    };
    
    Mode mode = Mode::Record;

    // Persistent storage is enabled only in the chunked incident mode.
    // The administrator provisions a private directory before startup.
    const char* storage_directory = "/var/lib/timemachine/incidents";

    // Keep previous benchmark and manual modes unchanged by default.
    bool oom_enabled = false;

    const auto usage = [&]() noexcept {
        std::fprintf(
            stderr,
            "Usage: %s [--chunked [--storage-dir DIR] [--oom] | --count-only | --print]\n",
            argv[0]
        );
    };

    if (argc > 1) {
        const std::string_view arg{argv[1]};

        if (arg == "--count-only" && argc == 2) {
            mode = Mode::CountOnly;
        } else if (arg == "--print" && argc == 2) {
            mode = Mode::Print;
        } else if (arg == "--chunked") {
            mode = Mode::Chunked;

            // Accept the two chunked-only options in either order; reject
            // duplicates and missing values rather than silently overriding.
            bool storage_specified = false;

            for (int i = 2; i < argc; ++i) {
                const std::string_view option{argv[i]};

                if (option == "--oom" && !oom_enabled) {
                    oom_enabled = true;
                } else if (option == "--storage-dir" && !storage_specified
                    && i + 1 < argc && !std::string_view{argv[i + 1]}.starts_with("--")) {
                    storage_directory = argv[++i];
                    storage_specified = true;
                } else {
                    usage();
                    return 1;
                }
            }
        } else {
            usage();
            return 1;
        }
    }

    if (!install_signal_handlers()) {
        std::perror("sigaction");
        return 1;
    }

    // A configured RLIMIT_FSIZE must be reported as a write failure (EFBIG),
    // not kill the daemon with SIGXFSZ during an incident.
    if (mode == Mode::Chunked) {
        struct sigaction action{};
        action.sa_handler = SIG_IGN;

        if (sigemptyset(&action.sa_mask) < 0
            || sigaction(SIGXFSZ, &action, nullptr) < 0) {
            std::perror("sigaction(SIGXFSZ)");
            return 1;
        }
    }

    /// Allocate selected recorder and open storage before attaching BPF producers.
    std::optional<FlightRecorder> recorder;
    std::optional<ChunkedFlightRecorder> chunked_recorder;
    std::optional<IncidentStorage> incident_storage;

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
            incident_storage.emplace(storage_directory);
            chunked_recorder.emplace();
        } catch (const std::exception& error) {
            std::fprintf(
                stderr,
                "Chunked Recorder / Storage initialization: %s\n",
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
    
    // Controller owns the stable mailbox descriptor; it and its borrowed
    // recorder must outlive the worker constructed below.
    std::optional<IncidentController> incidents;

    if (chunked_recorder) {
        incidents.emplace(*chunked_recorder);
    }

    // Context is immovable and outlives the optional OOM collector.
    // Allocate before attaching any producer; no OOM resources in baseline modes.
    std::optional<OomTriggerRouter> oom_router;
    std::optional<OomCollector> oom_collector;

    if (oom_enabled) {
        try {
            oom_router.emplace(*incidents);
            oom_collector.emplace(&route_oom_trigger, &oom_router.value());
        } catch (const std::exception& error) {
            std::fprintf(stderr, "OOM Collector initialization: %s\n", error.what());
            return 1;
        }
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

    std::optional<StorageWorker> storage;

    /// Worker inherits blocked control signals; main handles them after unblocking.
    if (incidents) {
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
                incidents->mailbox(),
                *incident_storage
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
            incidents->mailbox().stop();
            storage->join();

            (void)collector.stop();

            return 1;
        }
    }

    // Enable OOM only when the recorder, mailbox and storage worker are ready.
    // If the explicitly requested BTF hook cannot load/attach, fail startup
    // rather than advertise automatic incident capture that is not running.
    if (oom_collector) {
        const int oom_start = oom_collector->start();

        if (oom_start < 0) {
            print_error("OOM Collector start (tp_btf/mark_victim)", oom_start);
            incidents->mailbox().stop();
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

    if (incident_storage) {
        std::printf("Incident storage: %s\n", storage_directory);
    }

    if (oom_collector) {
        std::puts("OOM trigger enabled: tp_btf/mark_victim");
    }

    /// Readiness must be visible when stdout is redirected by benchmark scripts.
    std::fflush(stdout);

    bool success = true;

    // Keep the original poll path for baseline modes. In incident mode a
    // batch is at most one chunk of delivered records, so control checks do
    // not depend on the ring becoming empty under sustained producer traffic.
    constexpr int incident_poll_timeout_ms = 100;
    constexpr auto incident_batch_records = timemachine::records_per_chunk;

    while (!stop_requested) {
        bool oom_backlog = false;

        if (incidents) {
            const auto now_ns = monotonic_now_ns();

            if (!complete_incident(*incidents, now_ns)) {
                success = false;
            }

            if (incidents->advance(now_ns)) {
                print_incident_published(incidents->metadata());
            }

            // Check the separate control ring first. Pending OOM notifications
            // take precedence over a coalesced manual signal at this boundary;
            // both still use the same busy/cooldown policy.
            if (oom_collector && !stop_requested) {
                const auto before = oom_router->statistics().accepted;
                const int consumed = oom_collector->consume();

                // At most one incident can be admitted without advance/complete.
                if (oom_router->statistics().accepted != before) {
                    print_incident_accepted(incidents->metadata());
                }

                if (consumed < 0) {
                    print_error("OOM Collector consume", consumed);
                    success = false;
                    break;
                }

                oom_backlog = consumed == static_cast<int>(OomCollector::batch_limit);
            }

            if (!stop_requested && take_incident_request()) {
                // A manual trigger marks ingestion time, not signal delivery
                // time or the kernel timestamp of a particular event.
                const auto trigger_ns = monotonic_now_ns();

                if (incidents->trigger(
                        IncidentTrigger{
                            .timestamp_ns = trigger_ns,
                            .reason = TriggerReason::Manual
                        },
                        trigger_ns
                    )) {
                    print_incident_accepted(incidents->metadata());
                } else {
                    std::fprintf(stderr, "Incident request rejected\n");
                }
            }
        }

        // Do not start another wait if a termination signal arrived during
        // control processing. EINTR returns to the next control boundary.
        if (stop_requested) {
            break;
        }

        const int result = incidents
            ? collector.poll_bounded(
                // Retain a bounded process batch but avoid sleeping when
                // the OOM ring may still contain control notifications.
                oom_backlog ? 0 : incident_poll_timeout_ms,
                incident_batch_records
            )
            : collector.poll(250);

        if (result < 0 && result != -EINTR) {
            print_error("Collector poll", result);
            success = false;
            break;
        }
    }

    // Stop the control source first. Notifications drained after detach
    // are accounted but cannot create new captures during shutdown.
    if (oom_collector) {
        const int oom_stop = oom_collector->stop();
        if (oom_stop < 0) {
            print_error("OOM Collector stop", oom_stop);
            success = false;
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

    // Detach/drain first so a capture already in progress can retain the
    // remaining deliverable events. Never create a new incident on shutdown.
    if (storage) {
        if (incidents->finish_on_shutdown(monotonic_now_ns())) {
            print_incident_published(incidents->metadata());
        }

        auto& mailbox = incidents->mailbox();

        // If publication is outstanding, wait until all worker reads finish.
        // Only then release pins, recycle the slot, stop the worker and join.
        mailbox.wait_for_completion();

        if (!complete_incident(*incidents, monotonic_now_ns())) {
            success = false;
        }

        mailbox.stop();
        storage->join();

        print_incident_statistics(*incidents);
    }

    if (oom_collector) {
        OomCollectorStatistics oom_stats{};
        const int result = oom_collector->statistics(oom_stats);

        if (result < 0) {
            print_error("OOM Collector statistics", result);
            success = false;
        } else {
            print_oom_statistics(oom_stats, oom_router->statistics());
        }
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
        // A normal shutdown no longer creates a synthetic legacy snapshot:
        // only an explicitly admitted incident is handed to Storage.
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
