/* SPDX-License-Identifier: BSD-2-Clause */

/** @file
 * @brief Portable table-based and feature-dispatched hardware CRC32C.
 */

#include "timemachine/storage/crc32c.hpp"

#include <array>
#include <cstring>

#if defined(__x86_64__)
#include <nmmintrin.h>
#endif

namespace timemachine {

namespace {

/// Generate the reflected Castagnoli lookup table at compile time.
constexpr auto make_table() noexcept
{
    std::array<std::uint32_t, 256> table{};

    for (std::size_t i = 0; i < table.size(); ++i) {
        auto crc = static_cast<std::uint32_t>(i);

        for (int bit = 0; bit < 8; ++bit) {
            crc = (crc >> 1)
                ^ ((crc & 1U) != 0 ? 0x82f63b78U : 0U);
        }

        table[i] = crc;
    }

    return table;
}

constexpr auto table = make_table();

/// Process bytes without requiring an architecture-specific instruction.
std::uint32_t update_portable(
    std::uint32_t crc,
    std::span<const std::byte> bytes
) noexcept
{
    for (const auto byte : bytes) {
        const auto index =
            (crc ^ std::to_integer<std::uint8_t>(byte)) & 0xffU;

        crc = (crc >> 8) ^ table[index];
    }

    return crc;
}

#if defined(__x86_64__)

/// Compile only this function for SSE4.2, keeping generic x86-64 supported.
/// memcpy permits unaligned input without violating aliasing rules.
__attribute__((target("sse4.2")))
std::uint32_t update_hardware(
    std::uint32_t crc,
    std::span<const std::byte> bytes
) noexcept
{
    while (bytes.size() >= sizeof(std::uint64_t)) {
        std::uint64_t word;
        std::memcpy(&word, bytes.data(), sizeof(word));

        crc = static_cast<std::uint32_t>(_mm_crc32_u64(crc, word));
        bytes = bytes.subspan(sizeof(word));
    }

    for (const auto byte : bytes) {
        crc = _mm_crc32_u8(crc, std::to_integer<std::uint8_t>(byte));
    }

    return crc;
}

#endif

} // namespace

Crc32c::Crc32c(bool allow_hardware) noexcept
    : update_{&update_portable}
{
#if defined(__x86_64__)
    if (allow_hardware && __builtin_cpu_supports("sse4.2")) {
        update_ = &update_hardware;
    }
#else
    (void)allow_hardware;
#endif
}

void Crc32c::update(std::span<const std::byte> bytes) noexcept
{
    state_ = update_(state_, bytes);
}

} // namespace timemachine
