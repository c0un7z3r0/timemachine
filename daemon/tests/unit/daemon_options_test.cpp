/* SPDX-License-Identifier: BSD-2-Clause */

/** @file
 * Exercise the real startup grammar without storage, BPF or privileges.
 */

#include "timemachine/daemon_options.hpp"

#include <cstdio>
#include <cstdlib>
#include <initializer_list>
#include <string_view>

namespace {

using namespace timemachine;

/// Keep checks active under NDEBUG.
void require(bool condition, const char* message)
{
    if (!condition) {
        std::fprintf(stderr, "%s\n", message);
        std::abort();
    }
}

/// Borrow literal arguments; these outlive each returned options object.
ParsedOptions parse(std::initializer_list<const char*> args)
{
    return parse_daemon_options(static_cast<int>(args.size()), args.begin());
}

/// Ensure the existing defaults and benchmark invocations do not change.
void test_defaults()
{
    const auto record = parse({"tm"});
    require(record.status == OptionStatus::Ready, "default parse failed");
    require(record.options.mode == DaemonMode::Record, "default mode changed");

    require(parse({"tm", "--print"}).options.mode == DaemonMode::Print,
            "print mode changed");
    require(parse({"tm", "--count-only"}).options.mode == DaemonMode::CountOnly,
            "count mode changed");
    require(parse({"tm", "--help"}).status == OptionStatus::Help,
            "help was not handled before startup");

    const auto chunked = parse({"tm", "--chunked"});
    require(chunked.status == OptionStatus::Ready, "chunked parse failed");
    require(chunked.options.mode == DaemonMode::Chunked, "wrong chunked mode");
    require(!chunked.options.oom_enabled, "OOM unexpectedly enabled");
    require(std::string_view{chunked.options.storage_directory}
                == "/var/lib/timemachine/incidents",
            "storage default changed");
    require(chunked.options.policy.post_duration_ns == 10'000'000'000ULL,
            "post default changed");
    require(chunked.options.policy.cooldown_ns == 30'000'000'000ULL,
            "cooldown default changed");
}

/// Policy is independent of option order; explicit bounds remain representable.
void test_policy()
{
    const auto custom = parse({"tm", "--chunked", "--cooldown-seconds", "0",
        "--oom", "--post-seconds", "3600", "--storage-dir", "/tmp/private path"});
    require(custom.status == OptionStatus::Ready, "valid options rejected");
    require(custom.options.oom_enabled, "OOM flag lost");
    require(custom.options.policy.cooldown_ns == 0, "zero cooldown lost");
    require(custom.options.policy.post_duration_ns == 3'600'000'000'000ULL,
            "post seconds conversion failed");
    require(std::string_view{custom.options.storage_directory} == "/tmp/private path",
            "storage directory changed");

    const auto minimum = parse({"tm", "--chunked", "--post-seconds", "1",
        "--cooldown-seconds", "3600"});
    require(minimum.status == OptionStatus::Ready, "valid boundary rejected");
    require(minimum.options.policy.post_duration_ns == 1'000'000'000ULL,
            "minimum post duration changed");
    require(minimum.options.policy.cooldown_ns == 3'600'000'000'000ULL,
            "maximum cooldown changed");
}

/// Every rejected form must return an explicit diagnostic before attachment.
void test_invalid()
{
    const auto reject = [](std::initializer_list<const char*> args) {
        const auto result = parse(args);
        require(result.status == OptionStatus::Error && result.error != nullptr,
                "invalid options accepted");
    };

    reject({"tm", "--unknown"});
    reject({"tm", "--help", "--chunked"});
    reject({"tm", "--count-only", "--oom"});
    reject({"tm", "--print", "--post-seconds", "1"});
    reject({"tm", "--chunked", "--post-seconds"});
    reject({"tm", "--chunked", "--cooldown-seconds"});
    reject({"tm", "--chunked", "--storage-dir"});
    reject({"tm", "--chunked", "--storage-dir", ""});
    reject({"tm", "--chunked", "--storage-dir", "--oom"});
    reject({"tm", "--chunked", "--oom", "--oom"});
    reject({"tm", "--chunked", "--storage-dir", "/tmp/a", "--storage-dir", "/tmp/b"});
    reject({"tm", "--chunked", "--post-seconds", "1", "--post-seconds", "2"});
    reject({"tm", "--chunked", "--cooldown-seconds", "0", "--cooldown-seconds", "1"});
    reject({"tm", "--chunked", "--post-seconds", "0"});
    reject({"tm", "--chunked", "--post-seconds", "3601"});
    reject({"tm", "--chunked", "--cooldown-seconds", "3601"});

    // std::from_chars must consume every byte; unsigned wrap is not allowed.
    for (const char* value : {"", "-1", "+1", " 1", "1 ", "1.5", "1s",
                              "18446744073709551616"}) {
        reject({"tm", "--chunked", "--post-seconds", value});
        reject({"tm", "--chunked", "--cooldown-seconds", value});
    }
}

} // namespace

/// Entry point for the standalone CTest target.
int main()
{
    test_defaults();
    test_policy();
    test_invalid();
}
