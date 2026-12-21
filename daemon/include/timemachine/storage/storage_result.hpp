/* SPDX-License-Identifier: BSD-2-Clause */

/** @file
 * @brief Immutable result passed from the storage worker to the Collector.
 */

#pragma once

#include <array>
#include <cstddef>
#include <cstdint>

namespace timemachine {

/// Publication and durability are distinct: a visible file may not be durable.
enum class StorageStatus : std::uint8_t {
    NotPublished,
    PublishedUnconfirmed,
    Durable
};

/// Maximum filename storage, including the terminating NUL.
inline constexpr std::size_t incident_filename_capacity = 80;

/**
 * @brief Outcome of one persistence attempt.
 *
 * events/bytes describe the fully validated payload (zero before validation).
 * file_bytes_written includes framing and may be partial on a write failure.
 * checksum is CRC32C of the encoded header and payload, not the trailer.
 * error and cleanup_error are positive errno values or zero. A cleanup
 * failure is recorded separately so the original storage error is preserved.
 * filename is the intended final basename, not an absolute path.
 */
struct SnapshotResult {
    std::uint64_t events{};
    std::uint64_t bytes{};
    std::uint64_t file_bytes_written{};
    std::uint32_t checksum{};
    StorageStatus status{StorageStatus::NotPublished};
    int error{};
    int cleanup_error{};
    std::array<char, incident_filename_capacity> filename{};

    /// Only a confirmed file and directory sync constitute successful storage.
    [[nodiscard]]
    bool succeeded() const noexcept
    {
        return status == StorageStatus::Durable && error == 0;
    }
};

} // namespace timemachine
