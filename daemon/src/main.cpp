
// SPDX-License-Identifier: BSD-2-Clause

#include <bpf/bpf.h>
#include <bpf/libbpf.h>

#include "process_event.h"
#include "process.skel.h"

#include <cerrno>
#include <cstddef>
#include <cstdint>
#include <cstdio>
#include <cstring>
#include <csignal>
#include <cinttypes>
#include <memory>
#include <string_view>
#include <type_traits>
#include <vector>

namespace {

static_assert(sizeof(process_event) == 64);
static_assert(alignof(process_event) == 8);
static_assert(sizeof(process_stats) == 16);

static_assert(
    std::is_standard_layout_v<process_event>
);

static_assert(
    std::is_trivially_copyable_v<process_event>
);

static_assert(
    offsetof(process_event, comm) == 48
);

volatile std::sig_atomic_t stop_requested = 0;

void handle_signal(int) noexcept
{
    stop_requested = 1;
}

struct CollectorState {
    std::uint64_t received = 0;
    std::uint64_t malformed = 0;

    bool print_events = false;
};

using ProcessSkeleton = std::unique_ptr<
    process_bpf,
    decltype(&process_bpf__destroy)
>;

using RingBuffer = std::unique_ptr<
    ring_buffer,
    decltype(&ring_buffer__free)
>;

[[nodiscard]]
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

int handle_event(
    void* context,
    void* data,
    std::size_t size
) noexcept
{
    auto& state =
        *static_cast<CollectorState*>(context);

    if (size != sizeof(process_event)) {
        ++state.malformed;
        return 0;
    }

    ++state.received;

    if (!state.print_events) {
        return 0;
    }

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

    return 0;
}

[[nodiscard]]
bool print_statistics(
    int map_fd,
    const CollectorState& state
)
{
    const int cpu_count =
        libbpf_num_possible_cpus();

    if (cpu_count <= 0) {
        std::fprintf(
            stderr,
            "Cannot determine possible CPUs\n"
        );

        return false;
    }

    std::vector<process_stats> per_cpu(
        static_cast<std::size_t>(cpu_count)
    );

    const __u32 key = 0;

    if (bpf_map_lookup_elem(
            map_fd,
            &key,
            per_cpu.data()
        ) != 0) {

        std::perror("bpf_map_lookup_elem");

        return false;
    }

    std::uint64_t submitted = 0;
    std::uint64_t dropped = 0;

    for (const auto& counters : per_cpu) {
        submitted += counters.submitted;
        dropped += counters.dropped;
    }

    std::printf(
        "\n=== Collector statistics ===\n"
        "Submitted:  %" PRIu64 "\n"
        "Dropped:    %" PRIu64 "\n"
        "Received:   %" PRIu64 "\n"
        "Malformed:  %" PRIu64 "\n",

        submitted,
        dropped,
        state.received,
        state.malformed
    );

    const auto total = submitted + dropped;

    if (total != 0) {
        const double loss_rate =
            100.0 *
            static_cast<double>(dropped) /
            static_cast<double>(total);

        std::printf(
            "Kernel drop rate: %.6f%%\n",
            loss_rate
        );
    }

    return true;
}

} // namespace

int main(int argc, char** argv)
{
    CollectorState state{};

    for (int i = 1; i < argc; ++i) {
        const std::string_view arg{argv[i]};

        if (arg == "--print") {
            state.print_events = true;
        } else {
            std::fprintf(
                stderr,
                "Unknown argument: %s\n"
                "Usage: timemachined [--print]\n",
                argv[i]
            );

            return 1;
        }
    }

    struct sigaction action{};

    action.sa_handler = handle_signal;

    sigemptyset(&action.sa_mask);

    if (sigaction(SIGINT, &action, nullptr) < 0 ||
        sigaction(SIGTERM, &action, nullptr) < 0) {

        std::perror("sigaction");
        return 1;
    }

    ProcessSkeleton skeleton{
        process_bpf__open_and_load(),
        &process_bpf__destroy
    };

    if (!skeleton) {
        std::fprintf(
            stderr,
            "Failed to open/load BPF skeleton\n"
        );

        return 1;
    }

    RingBuffer ring{
        ring_buffer__new(
            bpf_map__fd(skeleton->maps.events),
            handle_event,
            &state,
            nullptr
        ),
        &ring_buffer__free
    };

    if (!ring) {
        std::fprintf(
            stderr,
            "Failed to initialize ring buffer\n"
        );

        return 1;
    }

    const int attach_result =
        process_bpf__attach(skeleton.get());

    if (attach_result < 0) {
        std::fprintf(
            stderr,
            "BPF attach failed: %s\n",
            std::strerror(-attach_result)
        );

        return 1;
    }

    std::printf(
        "Time Machine: process monitor started\n"
        "Mode: %s\n"
        "Press Ctrl+C to stop\n",

        state.print_events
            ? "debug output"
            : "count-only"
    );

    bool success = true;

    while (!stop_requested) {
        const int result =
            ring_buffer__poll(ring.get(), 250);

        if (result == -EINTR) {
            continue;
        }

        if (result < 0) {
            std::fprintf(
                stderr,
                "Ring buffer poll failed: %s\n",
                std::strerror(-result)
            );

            success = false;
            break;
        }
    }

    // Stop producing new events before draining.
    process_bpf__detach(skeleton.get());

    // Consume pending records.
    for (;;) {
        const int result =
            ring_buffer__consume(ring.get());

        if (result < 0) {
            std::fprintf(
                stderr,
                "Ring buffer drain failed: %s\n",
                std::strerror(-result)
            );

            success = false;
            break;
        }

        if (result == 0) {
            break;
        }
    }

    const bool stats_ok = print_statistics(
        bpf_map__fd(skeleton->maps.stats),
        state
    );

    return success && stats_ok ? 0 : 1;
}
