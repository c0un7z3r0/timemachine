/* SPDX-License-Identifier: BSD-2-Clause */

/** @file
 * @brief Incremental CRC32C (Castagnoli) for persistent incident files.
 */

#pragma once

#include <cstddef>
#include <cstdint>
#include <span>

namespace timemachine {

/**
 * @brief Streaming CRC32C with runtime-selected x86 SSE4.2 acceleration.
 *
 * Polynomial 0x82f63b78 (reflected), initial register 0xffffffff,
 * final XOR 0xffffffff. This is not a cryptographic integrity mechanism.
 * Selection happens once per object; no allocation or CPU-feature check
 * is performed per byte. Objects are local to the storage thread.
 */
class Crc32c final {
public:
    /// Set allow_hardware=false for deterministic portable-backend tests.
    explicit Crc32c(bool allow_hardware = true) noexcept;

    /// Extend the checksum over the next bytes, including an empty span.
    void update(std::span<const std::byte> bytes) noexcept;

    /// Return the current finalized CRC without resetting streaming state.
    [[nodiscard]]
    std::uint32_t value() const noexcept
    {
        return state_ ^ 0xffffffffU;
    }

private:
    using Update = std::uint32_t (*)(
        std::uint32_t,
        std::span<const std::byte>
    ) noexcept;

    Update update_;
    std::uint32_t state_{0xffffffffU};
};

} // namespace timemachine
