/* SPDX-License-Identifier: BSD-2-Clause */

/** @file
 * @brief Allocation-free startup option parsing, independent of libbpf.
 */

#pragma once

#include "timemachine/incident/incident_types.hpp"

#include <charconv>
#include <cstdint>
#include <string_view>
#include <system_error>

namespace timemachine {

/// Preserve the original benchmark modes; only Chunked supports incidents.
enum class DaemonMode {
    Record,
    Chunked,
    CountOnly,
    Print
};

/// All pointers borrow argv or static literals for the lifetime of main().
/// Incident durations are converted to nanoseconds exactly once at startup.
struct DaemonOptions {
    DaemonMode mode{DaemonMode::Record};
    const char* storage_directory{"/var/lib/timemachine/incidents"};
    bool oom_enabled{};
    IncidentPolicy policy{};
};

/// Help is a successful early exit, while an error must prevent BPF attachment.
enum class OptionStatus {
    Ready,
    Help,
    Error
};

/// Error messages are static literals; partial options on Error are unusable.
struct ParsedOptions {
    DaemonOptions options{};
    OptionStatus status{OptionStatus::Ready};
    const char* error{};
};

namespace detail {

/// Bound operational durations and reject partial, signed or overflowing input.
/// The bounded multiplication cannot overflow a 64-bit nanosecond duration.
[[nodiscard]]
inline bool parse_duration_seconds(
    std::string_view value,
    std::uint64_t minimum_seconds,
    std::uint64_t& duration_ns
) noexcept
{
    constexpr std::uint64_t maximum_seconds = 3600;
    constexpr std::uint64_t ns_per_second = 1'000'000'000ULL;
    if (value.empty()) {
        return false;
    }

    std::uint64_t seconds{};
    const auto* end = value.data() + value.size();
    const auto result = std::from_chars(value.data(), end, seconds);
    if (result.ec != std::errc{} || result.ptr != end
        || seconds < minimum_seconds || seconds > maximum_seconds) {
        return false;
    }

    duration_ns = seconds * ns_per_second;
    return true;
}

} // namespace detail

/**
 * @brief Parse command-line options before opening storage or loading BPF.
 *
 * Only --chunked permits incident options; duplicates and missing values
 * are rejected. No memory allocation, filesystem access or kernel calls.
 * @pre argc/argv follow the usual main() contract.
 */
[[nodiscard]]
inline ParsedOptions parse_daemon_options(
    int argc,
    const char* const* argv
) noexcept
{
    ParsedOptions result{};
    auto& options = result.options;
    const auto fail = [&](const char* error) noexcept {
        result.status = OptionStatus::Error;
        result.error = error;
        return result;
    };

    if (argc <= 1) {
        return result;
    }

    const std::string_view mode{argv[1]};
    if (argc == 2 && (mode == "--help" || mode == "-h")) {
        result.status = OptionStatus::Help;
        return result;
    }
    if (argc == 2 && mode == "--count-only") {
        options.mode = DaemonMode::CountOnly;
        return result;
    }
    if (argc == 2 && mode == "--print") {
        options.mode = DaemonMode::Print;
        return result;
    }
    if (mode != "--chunked") {
        return fail("expected --chunked, --count-only or --print");
    }

    options.mode = DaemonMode::Chunked;
    bool storage_specified = false;
    bool post_specified = false;
    bool cooldown_specified = false;

    // A strict one-pass grammar avoids silently overriding policy settings.
    for (int i = 2; i < argc; ++i) {
        const std::string_view flag{argv[i]};
        if (flag == "--oom" && !options.oom_enabled) {
            options.oom_enabled = true;
        } else if (flag == "--storage-dir" && !storage_specified) {
            if (i + 1 >= argc || std::string_view{argv[i + 1]}.empty()
                || std::string_view{argv[i + 1]}.starts_with("--")) {
                return fail("missing or empty storage directory");
            }
            options.storage_directory = argv[++i];
            storage_specified = true;
        } else if (flag == "--post-seconds" && !post_specified) {
            if (i + 1 >= argc || !detail::parse_duration_seconds(
                    argv[++i], 1, options.policy.post_duration_ns)) {
                return fail("--post-seconds requires an integer in [1, 3600]");
            }
            post_specified = true;
        } else if (flag == "--cooldown-seconds" && !cooldown_specified) {
            if (i + 1 >= argc || !detail::parse_duration_seconds(
                    argv[++i], 0, options.policy.cooldown_ns)) {
                return fail("--cooldown-seconds requires an integer in [0, 3600]");
            }
            cooldown_specified = true;
        } else {
            return fail("unknown or duplicate chunked option");
        }
    }

    return result;
}

} // namespace timemachine
