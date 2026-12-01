
/* SPDX-License-Identifier: BSD-2-Clause */

#include <sys/types.h>
#include <sys/wait.h>
#include <unistd.h>

#include <cerrno>
#include <charconv>
#include <chrono>
#include <cinttypes>
#include <cstdint>
#include <cstdio>
#include <string_view>

namespace {

bool spawn_process(bool execute) noexcept
{
    const pid_t pid = fork();

    if (pid < 0) {
        return false;
    }

    if (pid == 0) {
        if (execute) {
            execl(
                "/bin/true",
                "true",
                static_cast<char*>(nullptr)
            );

            _exit(127);
        }

        _exit(0);
    }

    int status{};

    pid_t result;

    do {
        result = waitpid(pid, &status, 0);
    } while (result < 0 && errno == EINTR);

    return result == pid
        && WIFEXITED(status)
        && WEXITSTATUS(status) == 0;
}

} // namespace

int main(int argc, char** argv)
{
    std::uint64_t iterations = 100000;
    bool execute = false;

    if (argc > 3) {
        return 1;
    }

    if (argc >= 2) {
        const std::string_view value{argv[1]};

        const auto [ptr, ec] = std::from_chars(
            value.data(),
            value.data() + value.size(),
            iterations
        );

        if (ec != std::errc{}
            || ptr != value.data() + value.size()
            || iterations == 0) {
            std::fprintf(stderr, "Invalid iteration count\n");
            return 1;
        }
    }

    if (argc == 3) {
        const std::string_view mode{argv[2]};

        if (mode == "exec") {
            execute = true;
        } else if (mode != "fork") {
            std::fprintf(stderr, "Expected fork or exec\n");
            return 1;
        }
    }

    const auto start =
        std::chrono::steady_clock::now();

    for (std::uint64_t i = 0; i < iterations; ++i) {
        if (!spawn_process(execute)) {
            std::fprintf(
                stderr,
                "Process creation failed at iteration %" PRIu64 "\n",
                i
            );

            return 1;
        }
    }

    const auto end =
        std::chrono::steady_clock::now();

    const double seconds =
        std::chrono::duration<double>(end - start).count();

    const auto expected_events =
        static_cast<double>(iterations)
        * (execute ? 3.0 : 2.0);

    std::printf(
        "Iterations      : %" PRIu64 "\n"
        "Mode            : %s\n"
        "Elapsed         : %.6f s\n"
        "Processes/sec   : %.2f\n"
        "Expected events : %.0f\n"
        "Expected rate   : %.2f events/s\n",
        iterations,
        execute ? "exec" : "fork",
        seconds,
        static_cast<double>(iterations) / seconds,
        expected_events,
        expected_events / seconds
    );

    return 0;
}
