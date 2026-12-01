
/* SPDX-License-Identifier: BSD-2-Clause */

#include "timemachine/collector/process_collector.hpp"

#include <bpf/bpf.h>
#include <bpf/libbpf.h>

#include "process_event.h"
#include "process.skel.h"

#include <cerrno>
#include <cstddef>
#include <cstdint>
#include <memory>
#include <type_traits>
#include <vector>

namespace timemachine {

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

int ProcessCollector::stop() noexcept
{
    auto& self = *impl_;

    if (self.state == CollectorState::Stopped) {
        return 0;
    }

    if (self.state != CollectorState::Running) {
        return -EINVAL;
    }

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
