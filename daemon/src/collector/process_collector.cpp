
/* SPDX-License-Identifier: BSD-2-Clause */

/** @file
 * RAII integration of generated libbpf skeleton and ring buffer consumer.
 */

#include "timemachine/collector/process_collector.hpp"

#include <bpf/bpf.h>
#include <bpf/libbpf.h>

#include "process_event.h"
#include "process.skel.h"

#include <cerrno>
#include <climits>
#include <cstddef>
#include <cstdint>
#include <memory>
#include <type_traits>
#include <vector>

#include <sys/epoll.h>

namespace timemachine {

namespace {

/// Check native ABI layout before interpreting kernel payloads.
static_assert(sizeof(process_event) == 64);
static_assert(alignof(process_event) == 8);
static_assert(sizeof(process_stats) == 16);

static_assert(
    std::is_standard_layout_v<process_event>
);

static_assert(
    std::is_trivially_copyable_v<process_event>
);

static_assert(offsetof(process_event, comm) == 48);

using ProcessSkeleton = std::unique_ptr<
    process_bpf,
    decltype(&process_bpf__destroy)
>;

using RingBuffer = std::unique_ptr<
    ring_buffer,
    decltype(&ring_buffer__free)
>;

enum class CollectorState : std::uint8_t {
    Created,
    Running,
    Stopped
};

} // namespace

/// Keep generated headers private and callback context at a stable address.
/// Member destruction order frees the ring before the skeleton.
struct ProcessCollector::Impl {
    ProcessSkeleton skeleton{
        nullptr,
        &process_bpf__destroy
    };

    RingBuffer ring{
        nullptr,
        &ring_buffer__free
    };

    EventCallback callback{};
    void* context{};

    std::uint64_t received{};
    std::uint64_t malformed{};

    CollectorState state{CollectorState::Created};

    Impl(
        EventCallback event_callback,
        void* event_context
    ) noexcept
        : callback{event_callback},
          context{event_context}
    {
    }

    /// libbpf owns the mapped record; validate size before forwarding without copying.
    static int handle_event(
        void* context,
        void* data,
        std::size_t size
    ) noexcept
    {
        auto& self = *static_cast<Impl*>(context);

        if (size != sizeof(process_event)) {
            ++self.malformed;
            return 0;
        }

        ++self.received;

        if (self.callback) {
            self.callback(
                self.context,
                data,
                size
            );
        }

        return 0;
    }
};

ProcessCollector::ProcessCollector(
    EventCallback callback,
    void* context
)
    : impl_{
        std::make_unique<Impl>(
            callback,
            context
        )
    }
{
}

ProcessCollector::~ProcessCollector()
{
    if (impl_->state == CollectorState::Running) {
        process_bpf__detach(
            impl_->skeleton.get()
        );
    }
}

int ProcessCollector::start() noexcept
{
    auto& self = *impl_;

    if (self.state != CollectorState::Created) {
        return -EALREADY;
    }

    /// Stage resources locally so failed initialization unwinds automatically.
    ProcessSkeleton skeleton{
        process_bpf__open(),
        &process_bpf__destroy
    };

    if (!skeleton) {
        return errno != 0 ? -errno : -EIO;
    }

    const int load_result =
        process_bpf__load(skeleton.get());

    if (load_result < 0) {
        return load_result;
    }

    const int events_fd =
        bpf_map__fd(skeleton->maps.events);

    if (events_fd < 0) {
        return events_fd;
    }

    /// Prepare the consumer before attaching producers.
    RingBuffer ring{
        ring_buffer__new(
            events_fd,
            &Impl::handle_event,
            &self,
            nullptr
        ),
        &ring_buffer__free
    };

    if (!ring) {
        return errno != 0 ? -errno : -EIO;
    }

    const int attach_result =
        process_bpf__attach(skeleton.get());

    if (attach_result < 0) {
        return attach_result;
    }

    /// Commit ownership only after successful attachment.
    self.skeleton = std::move(skeleton);
    self.ring = std::move(ring);

    self.state = CollectorState::Running;

    return 0;
}

int ProcessCollector::poll(
    int timeout_ms
) noexcept
{
    auto& self = *impl_;

    if (self.state != CollectorState::Running) {
        return -EINVAL;
    }

    return ring_buffer__poll(
        self.ring.get(),
        timeout_ms
    );
}

int ProcessCollector::poll_bounded(
    int timeout_ms,
    std::size_t max_records
) noexcept
{
    auto& self = *impl_;

    if (self.state != CollectorState::Running
        || timeout_ms < 0
        || max_records == 0
        || max_records > static_cast<std::size_t>(INT_MAX)) {
        return -EINVAL;
    }

    auto* ring = self.ring.get();

    // Never sleep with known backlog: reaching the previous batch limit
    // need not cause another kernel wakeup. A nonzero result uses this batch.
    const int consumed = ring_buffer__consume_n(ring, max_records);

    if (consumed != 0 || timeout_ms == 0) {
        return consumed;
    }

    // Wait on libbpf's existing epoll instance without letting its unbounded
    // poll() consume records. There is only one ring in this collector.
    const int epoll_fd = ring_buffer__epoll_fd(ring);

    if (epoll_fd < 0) {
        return epoll_fd;
    }

    epoll_event event{};
    const int ready = epoll_wait(
        epoll_fd,
        &event,
        1,
        timeout_ms
    );

    if (ready < 0) {
        return -errno;
    }

    // Even on timeout, look for records whose adaptive notification was
    // suppressed. A zero result is also valid after spurious readiness.
    return ring_buffer__consume_n(ring, max_records);
}

int ProcessCollector::stop() noexcept
{
    auto& self = *impl_;

    if (self.state == CollectorState::Stopped) {
        return 0;
    }

    if (self.state != CollectorState::Running) {
        return -EINVAL;
    }

    /// Stop new attachments before draining. This is not an explicit proof
    /// of quiescence for all in-flight kernel producers.
    process_bpf__detach(self.skeleton.get());

    self.state = CollectorState::Stopped;

    for (;;) {
        const int result =
            ring_buffer__consume(self.ring.get());

        if (result < 0) {
            return result;
        }

        if (result == 0) {
            break;
        }
    }

    return 0;
}

int ProcessCollector::statistics(
    CollectorStatistics& result
) const
{
    const auto& self = *impl_;

    if (!self.skeleton) {
        return -EINVAL;
    }

    /// Per-CPU map lookup requires storage for possible CPUs, not just online CPUs.
    /// The 16-byte value already satisfies the kernel eight-byte stride.
    const int cpu_count =
        libbpf_num_possible_cpus();

    if (cpu_count <= 0) {
        return cpu_count < 0 ? cpu_count : -EINVAL;
    }

    std::vector<process_stats> per_cpu(
        static_cast<std::size_t>(cpu_count)
    );

    const std::uint32_t key = 0;

    const int map_fd =
        bpf_map__fd(self.skeleton->maps.stats);

    if (map_fd < 0) {
        return map_fd;
    }

    const int lookup_result = bpf_map_lookup_elem(
        map_fd,
        &key,
        per_cpu.data()
    );

    if (lookup_result < 0) {
        return lookup_result;
    }

    CollectorStatistics snapshot{};

    for (const auto& stats : per_cpu) {
        snapshot.submitted += stats.submitted;
        snapshot.dropped += stats.dropped;
    }

    snapshot.received = self.received;
    snapshot.malformed = self.malformed;

    result = snapshot;

    return 0;
}

} // namespace timemachine
