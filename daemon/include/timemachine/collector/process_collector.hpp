
/* SPDX-License-Identifier: BSD-2-Clause */

#pragma once

#include <cstddef>
#include <cstdint>
#include <memory>

namespace timemachine {

struct CollectorStatistics {
    std::uint64_t submitted{};
    std::uint64_t dropped{};
    std::uint64_t received{};
    std::uint64_t malformed{};
};

class ProcessCollector final {
public:
    using EventCallback = void (*)(
        void* context,
        const void* data,
        std::size_t size
    ) noexcept;

    ProcessCollector(
        EventCallback callback,
        void* context
    );

    ~ProcessCollector();

    ProcessCollector(const ProcessCollector&) = delete;
    ProcessCollector& operator=(
        const ProcessCollector&
    ) = delete;

    ProcessCollector(ProcessCollector&&) = delete;
    ProcessCollector& operator=(
        ProcessCollector&&
    ) = delete;

    [[nodiscard]]
    int start() noexcept;

    [[nodiscard]]
    int poll(int timeout_ms) noexcept;

    [[nodiscard]]
    int stop() noexcept;

    [[nodiscard]]
    int statistics(
        CollectorStatistics& result
    ) const;

private:
    struct Impl;

    std::unique_ptr<Impl> impl_;
};

} // namespace timemachine
