
/* SPDX-License-Identifier: BSD-2-Clause */

/** @file
 * Single-slot collector/worker handoff for one immutable snapshot.
 * Release/acquire transitions publish payload and acknowledge completion.
 */

#pragma once

#include "timemachine/recorder/recorder_snapshot.hpp"

#include <atomic>
#include <cassert>
#include <cstdint>

namespace timemachine {

/// Normal cycle: Idle -> Ready -> Processing -> Completed -> Idle.
/// Only Collector transitions Idle to Stopping; no concurrent producers.
enum class MailboxState : std::uint32_t {
    Idle,
    Ready,
    Processing,
    Completed,
    Stopping
};

/// Diagnostic worker result; error is a positive errno value or zero.
struct SnapshotResult {
    std::uint64_t events{};
    std::uint64_t bytes{};
    std::uint64_t checksum{};
    int error{};
};

/// One producer and one consumer with externally managed lifetimes.
/// Not a general queue; waits may block. State alone does not pin chunks.
class SnapshotMailbox final {
public:
    SnapshotMailbox() = default;

    SnapshotMailbox(const SnapshotMailbox&) = delete;
    SnapshotMailbox& operator=(
        const SnapshotMailbox&
    ) = delete;

    /// Acquire observes publication or completion when it reads the matching store.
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
    /// Publish captured descriptor and preceding payload writes to the worker.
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
    /// Wait for work or shutdown. Returned pointer is borrowed until complete().
    [[nodiscard]]
    const RecorderSnapshot* wait_for_snapshot() noexcept
    {
        for (;;) {
            const auto current = state();

            if (current == MailboxState::Stopping) {
                return nullptr;
            }

            if (current == MailboxState::Ready) {
                /// Only the worker performs this transition; the preceding acquire already
                /// observed Ready, so Processing needs no additional publication barrier.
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
    /// Publish result and completion of all payload reads before recycling.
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
    /// Return slot to Idle after releasing pins. Next Ready publication wakes worker.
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
    /// Shutdown-only blocking wait; caller must not invoke after Stopping.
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
    /// Request worker exit from Idle only; caller must subsequently join.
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
    /// Separate frequently observed state from descriptor and result storage.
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
