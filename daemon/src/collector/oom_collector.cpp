/* SPDX-License-Identifier: BSD-2-Clause */

/** @file
 * @brief RAII ownership of the optional OOM skeleton and independent ring.
 */

#include "timemachine/collector/oom_collector.hpp"
#include "timemachine/collector/oom_trigger.hpp"

#include <bpf/bpf.h>
#include <bpf/libbpf.h>
#include "oom.skel.h"

#include <cerrno>
#include <utility>
#include <vector>

namespace timemachine {

namespace {

using OomSkeleton = std::unique_ptr<oom_bpf, decltype(&oom_bpf__destroy)>;
using RingBuffer = std::unique_ptr<ring_buffer, decltype(&ring_buffer__free)>;

/// No restart after successful attachment; failed staged startup remains Created.
enum class State : std::uint8_t { Created, Running, Stopped };

} // namespace

/// Stable callback context. Free the ring before the skeleton/map fds.
struct OomCollector::Impl {
    OomSkeleton skeleton{nullptr, &oom_bpf__destroy};
    RingBuffer ring{nullptr, &ring_buffer__free};
    TriggerCallback callback;
    void* context;
    State state{State::Created};
    OomCollectorStatistics local{};

    Impl(TriggerCallback trigger_callback, void* trigger_context) noexcept
        : callback{trigger_callback}, context{trigger_context}
    {
    }

    /// Decode before dispatch, count drain notifications without creating an incident.
    static int handle_event(void* context, void* data, std::size_t size) noexcept
    {
        auto& self = *static_cast<Impl*>(context);
        const auto trigger = decode_oom_trigger(data, size);

        if (!trigger) {
            ++self.local.malformed;
            return 0;
        }

        ++self.local.received;

        if (self.state == State::Stopped) {
            ++self.local.ignored_on_stop;
        } else {
            // The context remains valid for the synchronous callback.
            self.callback(self.context, *trigger);
        }

        return 0;
    }
};

OomCollector::OomCollector(TriggerCallback callback, void* context)
    : impl_{std::make_unique<Impl>(callback, context)}
{
}

OomCollector::~OomCollector()
{
    if (impl_->state == State::Running) {
        oom_bpf__detach(impl_->skeleton.get());
    }
}

int OomCollector::start() noexcept
{
    auto& self = *impl_;
    if (self.state != State::Created) {
        return -EALREADY;
    }
    if (self.callback == nullptr) {
        return -EINVAL;
    }

    // Stage both resources; partially attached links unwind with the skeleton.
    OomSkeleton skeleton{oom_bpf__open(), &oom_bpf__destroy};
    if (!skeleton) {
        return errno != 0 ? -errno : -EIO;
    }

    const int loaded = oom_bpf__load(skeleton.get());
    if (loaded < 0) {
        return loaded;
    }

    const int fd = bpf_map__fd(skeleton->maps.oom_events);
    if (fd < 0) {
        return fd;
    }

    RingBuffer ring{
        ring_buffer__new(fd, &Impl::handle_event, &self, nullptr),
        &ring_buffer__free
    };

    if (!ring) {
        return errno != 0 ? -errno : -EIO;
    }

    const int attached = oom_bpf__attach(skeleton.get());
    if (attached < 0) {
        return attached;
    }

    // Callbacks cannot run until the owner explicitly consumes this ring.
    self.skeleton = std::move(skeleton);
    self.ring = std::move(ring);
    self.state = State::Running;
    return 0;
}

int OomCollector::consume() noexcept
{
    auto& self = *impl_;
    if (self.state != State::Running) {
        return -EINVAL;
    }

    // Producers use NO_WAKEUP. A direct consume sees published records
    // without an epoll wait, including backlog from the previous boundary.
    return ring_buffer__consume_n(self.ring.get(), batch_limit);
}

int OomCollector::stop() noexcept
{
    auto& self = *impl_;
    if (self.state == State::Stopped) {
        return 0;
    }
    if (self.state != State::Running) {
        return -EINVAL;
    }

    oom_bpf__detach(self.skeleton.get());
    self.state = State::Stopped;

    // As with the process ring, detach/drain is not proof of kernel quiescence.
    for (;;) {
        const int result = ring_buffer__consume(self.ring.get());
        if (result <= 0) {
            return result;
        }
    }
}

int OomCollector::statistics(OomCollectorStatistics& result) const
{
    const auto& self = *impl_;
    if (!self.skeleton) {
        return -EINVAL;
    }

    const int count = libbpf_num_possible_cpus();
    if (count <= 0) {
        return count < 0 ? count : -EINVAL;
    }

    const int fd = bpf_map__fd(self.skeleton->maps.oom_counters);
    if (fd < 0) {
        return fd;
    }

    // Per-CPU lookup uses possible CPUs and an eight-byte-aligned value stride.
    std::vector<tm_oom_stats> values(static_cast<std::size_t>(count));
    const std::uint32_t key = 0;
    const int lookup = bpf_map_lookup_elem(fd, &key, values.data());
    if (lookup < 0) {
        return lookup;
    }

    auto snapshot = self.local;
    for (const auto& value : values) {
        snapshot.submitted += value.submitted;
        snapshot.dropped += value.dropped;
    }

    result = snapshot;
    return 0;
}

} // namespace timemachine
