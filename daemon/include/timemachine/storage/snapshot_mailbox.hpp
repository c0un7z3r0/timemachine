
/* SPDX-License-Identifier: BSD-2-Clause */

#pragma once

#include "timemachine/recorder/recorder_snapshot.hpp"

#include <atomic>
#include <cassert>
#include <cstdint>

namespace timemachine {

enum class MailboxState : std::uint32_t {
    Idle,
    Ready,
    Processing,
    Completed,
    Stopping
};

struct SnapshotResult {
    std::uint64_t events{};
    std::uint64_t bytes{};
    std::uint64_t checksum{};
    int error{};
};

class SnapshotMailbox final {
public:
    SnapshotMailbox() = default;

    SnapshotMailbox(const SnapshotMailbox&) = delete;
    SnapshotMailbox& operator=(
        const SnapshotMailbox&
    ) = delete;

    [[nodiscard]]
    MailboxState state() const noexcept
    {
        return state_.load(
            std::memory_order_acquire
        );
    }

    // Collector thread only.
    [[nodiscard]]
    RecorderSnapshot& writable_snapshot() noexcept
    {
        assert(state() == MailboxState::Idle);

        return snapshot_;
    }

    // Collector thread only.
    void publish() noexcept
    {
        assert(state() == MailboxState::Idle);
        assert(snapshot_.valid());

        state_.store(
            MailboxState::Ready,
            std::memory_order_release
        );

        state_.notify_one();
    }

    // Storage thread only.
    [[nodiscard]]
    const RecorderSnapshot* wait_for_snapshot() noexcept
    {
        for (;;) {
            const auto current = state();

            if (current == MailboxState::Stopping) {
                return nullptr;
            }

            if (current == MailboxState::Ready) {
                state_.store(
                    MailboxState::Processing,
                    std::memory_order_relaxed
                );

                return &snapshot_;
            }

            state_.wait(
                current,
                std::memory_order_acquire
            );
        }
    }

    // Storage thread only.
    void complete(SnapshotResult result) noexcept
    {
        assert(state() == MailboxState::Processing);

        result_ = result;

        state_.store(
            MailboxState::Completed,
            std::memory_order_release
        );

        state_.notify_one();
    }

    // Collector thread only.
    [[nodiscard]]
    const SnapshotResult& result() const noexcept
    {
        assert(state() == MailboxState::Completed);

        return result_;
    }

    // Collector thread only.
    [[nodiscard]]
    RecorderSnapshot& completed_snapshot() noexcept
    {
        assert(state() == MailboxState::Completed);

        return snapshot_;
    }

    // Collector thread only.
    void recycle() noexcept
    {
        assert(state() == MailboxState::Completed);
        assert(!snapshot_.valid());

        state_.store(
            MailboxState::Idle,
            std::memory_order_relaxed
        );
    }

    // Collector thread only.
    void wait_for_completion() noexcept
    {
        for (;;) {
            const auto current = state();

            if (current == MailboxState::Completed
                || current == MailboxState::Idle) {
                return;
            }

            state_.wait(
                current,
                std::memory_order_acquire
            );
        }
    }

    // Collector thread only.
    void stop() noexcept
    {
        assert(state() == MailboxState::Idle);

        state_.store(
            MailboxState::Stopping,
            std::memory_order_release
        );

        state_.notify_one();
    }

private:
    alignas(64)
    std::atomic<MailboxState> state_{
        MailboxState::Idle
    };

    alignas(64)
    RecorderSnapshot snapshot_;

    alignas(64)
    SnapshotResult result_{};
};

static_assert(
    std::atomic<MailboxState>::is_always_lock_free
);

} // namespace timemachine
