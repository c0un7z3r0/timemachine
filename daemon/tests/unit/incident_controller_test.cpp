/* SPDX-License-Identifier: BSD-2-Clause */

/** @file
 * @brief Exercise the real Collector-side controller and worker without BPF.
 *
 * Synthetic payloads and an explicitly controlled monotonic clock make
 * lifecycle tests independent of sleep durations and kernel privileges.
 */

#include "timemachine/incident/incident_controller.hpp"
#include "timemachine/incident/oom_trigger_router.hpp"
#include "timemachine/collector/oom_trigger.hpp"
#include "timemachine/storage/storage_worker.hpp"
#include "timemachine/storage/crc32c.hpp"

#include <array>
#include <atomic>
#include <cerrno>
#include <cstddef>
#include <cstdint>
#include <cstdio>
#include <cstdlib>
#include <cstring>
#include <csignal>
#include <filesystem>
#include <fstream>
#include <iterator>
#include <span>
#include <string_view>
#include <system_error>
#include <vector>

#include <sys/resource.h>
#include <sys/stat.h>
#include <sys/uio.h>

// GNU/LLD link wrapping is enabled only for this test target. Fault
// injection affects the actual writer without adding production branches.
namespace {

std::atomic<int> inject_write_stage{};
std::atomic<bool> inject_directory_sync_error{};

} // namespace

extern "C" ssize_t __real_writev(int, const iovec*, int);
extern "C" int __real_fsync(int);

/**
 * @brief Inject EINTR and a successful short write within the first iovec.
 *
 * The partial write is performed by the real kernel writev; subsequent
 * attempts run normally. Stage zero means pass-through.
 */
extern "C" ssize_t __wrap_writev(
    int fd,
    const iovec* vectors,
    int count
)
{
    const int stage = inject_write_stage.load(std::memory_order_relaxed);

    if (stage == 2) {
        inject_write_stage.store(1, std::memory_order_relaxed);
        errno = EINTR;
        return -1;
    }

    if (stage == 1) {
        inject_write_stage.store(0, std::memory_order_relaxed);

        iovec prefix = vectors[0];
        prefix.iov_len = 73; // Within the production 160-byte header.
        return __real_writev(fd, &prefix, 1);
    }

    return __real_writev(fd, vectors, count);
}

/// Inject a single sync error only for a directory fd; file I/O remains real.
extern "C" int __wrap_fsync(int fd)
{
    if (inject_directory_sync_error.load(std::memory_order_relaxed)) {
        struct stat status{};

        if (::fstat(fd, &status) == 0 && S_ISDIR(status.st_mode)) {
            inject_directory_sync_error.store(false, std::memory_order_relaxed);
            errno = EIO;
            return -1;
        }
    }

    return __real_fsync(fd);
}

namespace {

using namespace timemachine;

// Small live history forces eviction; preserve the full incident reserve.
constexpr std::size_t history_chunks = 4;
constexpr std::size_t pool_chunks =
    2 * history_chunks + incident_segment_capacity;

constexpr IncidentPolicy policy{
    .post_duration_ns = 10,
    .cooldown_ns = 30
};

/// Unlike assert(), test checks remain active in optimized builds.
void require(bool condition, const char* message)
{
    if (!condition) {
        std::fprintf(stderr, "%s\n", message);
        std::abort();
    }
}

/// Generate a deterministic initialized wire record with a unique marker.
process_event make_event(std::uint64_t marker) noexcept
{
    process_event event{};
    event.timestamp_ns = marker;
    event.type = PROCESS_EVENT_FORK;
    return event;
}

/// Append a deterministic contiguous input range through the real hot path.
void append_events(
    ChunkedFlightRecorder& recorder,
    std::uint64_t first,
    std::uint64_t count
)
{
    for (std::uint64_t i = 0; i < count; ++i) {
        const auto event = make_event(first + i);
        recorder.append(&event);
    }
}

/**
 * @brief Isolated, private test storage rooted in the test working directory.
 *
 * Tests create only their own directory and remove it after the worker joins.
 * Production storage never auto-removes files.
 */
class TestDirectory final {
public:
    TestDirectory()
    {
        require(::mkdtemp(path_) != nullptr, "mkdtemp failed");
    }

    ~TestDirectory()
    {
        std::error_code error;
        std::filesystem::remove_all(path_, error);
        require(!error, "Cannot remove test directory");
    }

    TestDirectory(const TestDirectory&) = delete;
    TestDirectory& operator=(const TestDirectory&) = delete;

    [[nodiscard]]
    const char* path() const noexcept { return path_; }

    /// Build a test-only pathname from the worker's final basename.
    [[nodiscard]]
    std::filesystem::path file(const SnapshotResult& result) const
    {
        return std::filesystem::path{path_} / result.filename.data();
    }

private:
    char path_[sizeof("./timemachine-test-XXXXXX")] =
        "./timemachine-test-XXXXXX";
};

/// Read a completed file independently of the production encoder.
std::vector<char> read_file(const std::filesystem::path& path)
{
    std::ifstream input{path, std::ios::binary};
    require(input.is_open(), "Cannot open incident file");

    std::vector<char> bytes{
        std::istreambuf_iterator<char>{input},
        std::istreambuf_iterator<char>{}
    };

    require(!input.bad(), "Cannot read incident file");
    return bytes;
}

/// Decode a little-endian number from a known, bounds-checked test span.
std::uint64_t read_le(
    std::span<const char> bytes,
    std::size_t offset,
    std::size_t width
)
{
    require(width <= 8 && offset <= bytes.size()
        && width <= bytes.size() - offset, "Test decoder out of bounds");

    std::uint64_t value = 0;

    for (std::size_t i = 0; i < width; ++i) {
        value |= static_cast<std::uint64_t>(
            static_cast<unsigned char>(bytes[offset + i])
        ) << (8 * i);
    }

    return value;
}

/// Independent bitwise CRC32C reference; not the production lookup/intrinsic.
std::uint32_t reference_crc(std::span<const char> bytes) noexcept
{
    std::uint32_t crc = 0xffffffffU;

    for (const char byte : bytes) {
        crc ^= static_cast<unsigned char>(byte);

        for (int bit = 0; bit < 8; ++bit) {
            crc = (crc >> 1) ^ ((crc & 1U) != 0 ? 0x82f63b78U : 0U);
        }
    }

    return crc ^ 0xffffffffU;
}

/**
 * @brief Minimal independent v1 framing check for test fixtures.
 *
 * Does not replace the future Rust analyzer. It deliberately uses literal
 * protocol offsets so tests can catch an accidental encoder layout change.
 */
bool valid_file(std::span<const char> bytes)
{
    if (bytes.size() < 176
        || std::memcmp(bytes.data(), "TMACHINC", 8) != 0
        || read_le(bytes, 8, 2) != 1
        || read_le(bytes, 10, 2) != 0
        || read_le(bytes, 12, 4) != 160
        || read_le(bytes, 16, 4) != 64
        || read_le(bytes, 20, 4) != 16) {
        return false;
    }

    const auto pre = read_le(bytes, 96, 8);
    const auto post = read_le(bytes, 104, 8);

    if (pre > 1'048'576 || post > 1'048'576
        || bytes.size() != 176 + (pre + post) * 64) {
        return false;
    }

    const auto trailer = bytes.size() - 16;

    return std::memcmp(bytes.data() + trailer, "TMACHEND", 8) == 0
        && read_le(bytes, trailer + 8, 4) == reference_crc(bytes.first(trailer))
        && read_le(bytes, trailer + 12, 4) == 0;
}

/// Verify both persisted segments, metadata, sequence interval and CRC.
std::vector<char> verify_file(
    const TestDirectory& directory,
    const IncidentCompletion& completion
)
{
    const auto& result = completion.result;
    const auto& metadata = completion.metadata;

    require(result.succeeded(), "File was not durably published");
    require(result.cleanup_error == 0, "Unexpected cleanup failure");
    const auto path = directory.file(result);
    auto bytes = read_file(path);

    require(valid_file(bytes), "Invalid v1 file framing or CRC");
    require(bytes.size() == result.file_bytes_written, "Wrong written bytes");
    require(bytes.size() == result.bytes + 176, "Wrong framed size");

    struct stat status{};
    require(::stat(path.c_str(), &status) == 0, "Cannot stat incident");
    require((status.st_mode & 0077U) == 0, "Incident permissions leaked");

    require(read_le(bytes, 24, 8) == metadata.id, "Wrong incident ID");
    require(read_le(bytes, 64, 8) == metadata.trigger.timestamp_ns, "Wrong trigger timestamp");
    require(read_le(bytes, 72, 8) == metadata.accepted_at_ns, "Wrong accepted timestamp");
    require(read_le(bytes, 80, 8) == metadata.deadline_ns, "Wrong deadline timestamp");
    require(read_le(bytes, 88, 8) == metadata.finalized_at_ns, "Wrong finalized timestamp");
    require(read_le(bytes, 96, 8) == metadata.pre_event_count, "Wrong pre-history count");
    require(read_le(bytes, 104, 8) == metadata.post_event_count, "Wrong post-history count");
    require(read_le(bytes, 128, 8) == metadata.trigger.task_start_time_ns, "Wrong task start");
    require(read_le(bytes, 136, 4) == metadata.trigger.tid, "Wrong TID");
    require(read_le(bytes, 140, 4) == metadata.trigger.tgid, "Wrong TGID");
    require(read_le(bytes, 144, 2) == static_cast<std::uint16_t>(metadata.trigger.reason), "Wrong trigger reason");
    require(read_le(bytes, 146, 1) == static_cast<std::uint8_t>(metadata.end_reason), "Wrong end reason");
    require(read_le(bytes, 147, 1) == 0 && read_le(bytes, 148, 8) == 0
        && read_le(bytes, 156, 4) == 0, "Nonzero reserved fields");

    const auto first = read_le(bytes, 112, 8);
    const auto end = read_le(bytes, 120, 8);

    require(end >= first && end - first == result.events, "Wrong sequence range");
    require(result.events != 0 || first == 0, "Noncanonical empty sequence range");
    require(read_le(bytes, bytes.size() - 8, 4) == result.checksum, "Wrong reported CRC");

    return bytes;
}

/// Compare persisted record bytes with original initialized wire records.
void verify_payload(
    std::span<const char> bytes,
    std::uint64_t first,
    std::uint64_t count
)
{
    require(bytes.size() == 176 + count * 64, "Wrong expected payload size");

    for (std::uint64_t i = 0; i < count; ++i) {
        const auto event = make_event(first + i);

        require(
            std::memcmp(bytes.data() + 160 + i * 64, &event, 64) == 0,
            "Persisted event differs from original input"
        );
    }
}

/// Admit a manual trigger at a deterministic clock boundary.
bool trigger(IncidentController& controller, std::uint64_t now)
{
    return controller.trigger(
        IncidentTrigger{
            .timestamp_ns = now,
            .reason = TriggerReason::Manual
        },
        now
    );
}

/// Check that only live history references remain after acknowledgement.
void verify_recycled(
    const ChunkedFlightRecorder& recorder,
    IncidentController& controller
)
{
    const auto stats = recorder.statistics();

    require(stats.dropped == 0, "Recorder unexpectedly dropped an event");
    require(
        stats.pool_available + stats.history_chunks == stats.pool_capacity,
        "An incident leaked pool references"
    );
    require(controller.mailbox().state() == MailboxState::Idle, "Mailbox not Idle");
}

/// Wait for a real worker and verify its completion can be consumed only once.
IncidentCompletion await_completion(
    IncidentController& controller,
    std::uint64_t now
)
{
    controller.mailbox().wait_for_completion();

    const auto completion = controller.complete(now);

    require(completion.has_value(), "Expected an incident completion");
    require(!controller.complete(now), "Completion consumed more than once");

    return *completion;
}

/**
 * @brief Exercise deadline, repeated admission and asynchronous worker read.
 *
 * Post-history contains both a full chunk and a partial chunk. While the
 * worker can read the pinned descriptor, the Collector rotates live history
 * repeatedly. Verify the persisted bytes on both sides of the boundary.
 */
void test_deadline_and_cooldown()
{
    ChunkedFlightRecorder recorder{history_chunks, pool_chunks};
    IncidentController controller{recorder, policy};
    TestDirectory directory;
    IncidentStorage storage{directory.path()};
    StorageWorker worker{recorder, controller.mailbox(), storage};

    constexpr std::uint64_t pre = 2 * records_per_chunk + 13;
    constexpr std::uint64_t post = records_per_chunk + 17;

    append_events(recorder, 0, pre);

    require(trigger(controller, 100), "First trigger rejected");
    require(controller.state() == IncidentState::Capturing, "Not capturing");
    require(controller.mailbox().state() == MailboxState::Idle, "Premature publish");
    require(!controller.complete(101), "Unpublished incident completed");
    require(!trigger(controller, 102), "Busy capture accepted a trigger");

    append_events(recorder, pre, post);

    require(!controller.advance(109), "Finalized before deadline");
    require(controller.advance(110), "Deadline did not publish");
    require(controller.state() == IncidentState::Persisting, "Not persisting");

    // Completion may already be available, but pins belong to Collector until
    // acknowledgement. This also covers delayed completion under live eviction.
    append_events(recorder, pre + post, 12 * records_per_chunk);
    require(!trigger(controller, 111), "Unacknowledged incident accepted a trigger");

    const auto completion = await_completion(controller, 125);
    require(completion.metadata.id == 1, "Wrong incident ID");
    require(
        completion.metadata.end_reason == CaptureEndReason::DeadlineReached,
        "Wrong deadline reason"
    );
    require(completion.metadata.pre_event_count == pre, "Wrong pre count");
    require(completion.metadata.post_event_count == post, "Wrong post count");
    require(completion.metadata.accepted_at_ns == 100, "Wrong admission time");
    require(completion.metadata.deadline_ns == 110, "Wrong deadline");
    require(completion.metadata.finalized_at_ns == 110, "Wrong finalization time");
    require(completion.result.error == 0, "Worker rejected valid incident");
    require(completion.result.events == pre + post, "Wrong worker event count");
    require(
        completion.result.bytes == (pre + post) * sizeof(process_event),
        "Wrong byte count"
    );
    const auto bytes = verify_file(directory, completion);
    verify_payload(bytes, 0, pre + post);
    require(read_le(bytes, 112, 8) == 0, "Wrong initial sequence");

    // A changed header or payload and truncated framing must fail the
    // independent reader, even if the filename still has the final suffix.
    auto corrupted = bytes;
    corrupted[24] ^= 1;
    require(!valid_file(corrupted), "Corrupted header accepted");
    corrupted = bytes;
    corrupted[160] ^= 1;
    require(!valid_file(corrupted), "Corrupted payload accepted");
    corrupted = bytes;
    corrupted.pop_back();
    require(!valid_file(corrupted), "Truncated file accepted");

    verify_recycled(recorder, controller);
    require(
        controller.state() == IncidentState::Cooldown,
        "No cooldown after completion"
    );
    require(!trigger(controller, 154), "Accepted during cooldown");
    require(trigger(controller, 155), "Cooldown did not expire after completion");

    // Reuse the same descriptor and worker; no post events are necessary.
    require(controller.metadata().id == 2, "Incident ID did not advance");
    require(controller.finish_on_shutdown(156), "Shutdown did not publish");
    require(!controller.finish_on_shutdown(157), "Duplicate shutdown publication");

    const auto second = await_completion(controller, 158);
    require(
        second.metadata.end_reason == CaptureEndReason::Shutdown,
        "Wrong shutdown reason"
    );
    require(second.metadata.post_event_count == 0, "Unexpected post events");
    require(second.result.error == 0, "Worker rejected pre-only capture");
    const auto second_bytes = verify_file(directory, second);
    require(read_le(second_bytes, 112, 8) > 0, "Expected evicted sequence prefix");
    require(std::memcmp(bytes.data() + 32, second_bytes.data() + 32, 16) == 0,
        "Session ID changed inside one daemon");

    verify_recycled(recorder, controller);

    const auto stats = controller.statistics();

    require(stats.triggers_received == 5, "Wrong observed trigger count");
    require(stats.triggers_accepted == 2, "Wrong admitted trigger count");
    require(stats.rejected_busy == 2, "Wrong busy rejection count");
    require(stats.rejected_cooldown == 1, "Wrong cooldown rejection count");
    require(stats.captures_completed == 2, "Wrong completed capture count");
    require(stats.captures_truncated == 1, "Wrong truncated capture count");
    require(stats.storage_completed == 2, "Wrong successful completion count");
    require(stats.storage_failed == 0, "Unexpected worker failure");

    controller.mailbox().stop();
    worker.join();
}

/// Persist an empty incident as a valid header and trailer without payload.
void test_empty_incident()
{
    ChunkedFlightRecorder recorder{history_chunks, pool_chunks};
    IncidentController controller{recorder, policy};
    TestDirectory directory;
    IncidentStorage storage{directory.path()};
    StorageWorker worker{recorder, controller.mailbox(), storage};

    require(!controller.finish_on_shutdown(0), "Idle shutdown published");
    require(trigger(controller, 1), "Empty history should permit capture");
    require(controller.advance(11), "Empty capture did not publish");

    const auto completion = await_completion(controller, 12);
    require(completion.metadata.pre_event_count == 0, "Unexpected pre events");
    require(completion.metadata.post_event_count == 0, "Unexpected post events");
    require(completion.result.error == 0, "Worker rejected empty capture");
    require(
        completion.result.events == 0 && completion.result.bytes == 0,
        "Wrong empty totals"
    );
    const auto bytes = verify_file(directory, completion);
    verify_payload(bytes, 0, 0);

    verify_recycled(recorder, controller);
    controller.mailbox().stop();
    worker.join();
}

/// Stop a real worker that has never been given a descriptor.
void test_idle_worker_shutdown()
{
    ChunkedFlightRecorder recorder{history_chunks, pool_chunks};
    IncidentController controller{recorder, policy};
    TestDirectory directory;
    IncidentStorage storage{directory.path()};
    StorageWorker worker{recorder, controller.mailbox(), storage};

    require(!controller.finish_on_shutdown(1), "Idle shutdown published");
    require(!controller.complete(1), "Idle mailbox had a result");
    verify_recycled(recorder, controller);

    controller.mailbox().stop();
    worker.join();
}

/**
 * @brief Inject malformed incident metadata through the recorder's low-level API.
 *
 * The normal controller never publishes ID zero. Exercise the worker's actual
 * validation error path independently from the controller's injected I/O error.
 * The Collector must still release references only after acknowledgement.
 */
void test_worker_rejects_bad_metadata()
{
    ChunkedFlightRecorder recorder{history_chunks, pool_chunks};
    SnapshotMailbox mailbox;
    TestDirectory directory;
    IncidentStorage storage{directory.path()};
    StorageWorker worker{recorder, mailbox, storage};

    append_events(recorder, 0, 3);

    auto& snapshot = mailbox.writable_snapshot();
    IncidentMetadata metadata{}; // Deliberately leave ID zero.

    require(recorder.begin_incident(snapshot, metadata), "Capture rejected");
    recorder.finish_incident_capture();
    metadata.pre_event_count = snapshot.pre_history().event_count();
    metadata.post_event_count = snapshot.post_history().event_count();
    recorder.seal_incident(snapshot, metadata);

    mailbox.publish();
    mailbox.wait_for_completion();

    require(mailbox.result().error == EPROTO, "Worker accepted malformed metadata");
    require(std::filesystem::is_empty(directory.path()), "Invalid incident created a file");

    recorder.release_incident(mailbox.completed_snapshot());
    mailbox.recycle();
    const auto stats = recorder.statistics();

    require(
        stats.pool_available + stats.history_chunks == stats.pool_capacity,
        "Invalid incident leaked references"
    );

    mailbox.stop();
    worker.join();
}

/// Pre-history can be empty without invalidating the first post sequence.
void test_post_only_incident()
{
    ChunkedFlightRecorder recorder{history_chunks, pool_chunks};
    IncidentController controller{recorder, policy};
    TestDirectory directory;
    IncidentStorage storage{directory.path()};
    StorageWorker worker{recorder, controller.mailbox(), storage};

    require(trigger(controller, 100), "Post-only trigger rejected");
    append_events(recorder, 42, 17);
    require(
        controller.finish_on_shutdown(101),
        "Post-only shutdown did not publish"
    );

    const auto completion = await_completion(controller, 102);
    require(completion.metadata.pre_event_count == 0, "Unexpected pre events");
    require(completion.metadata.post_event_count == 17, "Wrong post events");
    require(completion.result.error == 0, "Worker rejected post-only capture");
    const auto bytes = verify_file(directory, completion);
    verify_payload(bytes, 42, 17);

    verify_recycled(recorder, controller);
    controller.mailbox().stop();
    worker.join();
}

/**
 * @brief Reach capacity exactly or cross it within a batch.
 *
 * An exactly full last active chunk must be recognized without waiting for
 * the next event. Any extra events on the overshoot path stay in live history.
 * A synchronous consumer role injects an error to test the failure cleanup
 * path deterministically; the real threaded worker is exercised above.
 */
void test_capacity(bool overshoot)
{
    ChunkedFlightRecorder recorder{history_chunks, pool_chunks};
    IncidentController controller{recorder, policy};

    constexpr std::uint64_t maximum_post =
        incident_segment_capacity * records_per_chunk;

    require(trigger(controller, 1), "Capacity trigger rejected");
    append_events(recorder, 0, maximum_post + (overshoot ? 13 : 0));
    require(controller.advance(2), "Capacity not recognized");
    require(
        controller.state() == IncidentState::Persisting,
        "Capacity not published"
    );
    require(
        controller.metadata().end_reason == CaptureEndReason::CapacityReached,
        "Wrong capacity reason"
    );

    // No worker thread in this test: execute the consumer side sequentially
    // and inject a positive errno-style failure after inspecting the snapshot.
    auto& mailbox = controller.mailbox();
    const auto* snapshot = mailbox.wait_for_snapshot();

    require(
        snapshot != nullptr && snapshot->sealed(),
        "No sealed capacity snapshot"
    );
    require(
        snapshot->post_history().chunks().size() == incident_segment_capacity,
        "Wrong post chunk count"
    );
    require(
        snapshot->post_history().event_count() == maximum_post,
        "Wrong capacity event count"
    );

    require(
        recorder.statistics().written == maximum_post + (overshoot ? 13 : 0),
        "Live history lost overshoot events"
    );

    mailbox.complete(SnapshotResult{.error = EIO});
    const auto completion = await_completion(controller, 3);

    require(completion.result.error == EIO, "Failure result not forwarded");
    require(
        controller.state() == IncidentState::Cooldown,
        "Failure did not enter cooldown"
    );
    require(
        controller.statistics().storage_failed == 1,
        "Failure counter not updated"
    );
    require(
        controller.statistics().captures_truncated == 1,
        "Capacity not counted as truncated"
    );

    verify_recycled(recorder, controller);
    mailbox.stop();
}

/// A pool configured only for ordinary snapshots cannot admit an incident.
void test_admission_rollback()
{
    ChunkedFlightRecorder recorder{history_chunks, 2 * history_chunks};
    IncidentController controller{recorder, policy};

    append_events(recorder, 0, 5);
    require(!trigger(controller, 1), "Accepted with insufficient reserve");
    require(
        controller.state() == IncidentState::Idle,
        "Admission did not roll back"
    );
    require(
        controller.statistics().rejected_capture == 1,
        "Capture rejection not counted"
    );
    require(
        !controller.finish_on_shutdown(2),
        "Rejected capture published during shutdown"
    );

    verify_recycled(recorder, controller);
    controller.mailbox().stop();
}

/// Verify the standard CRC32C test vector with both dispatch paths.
void test_crc32c()
{
    constexpr std::string_view input = "123456789";
    const auto bytes = std::as_bytes(std::span{input.data(), input.size()});

    for (const bool allow_hardware : {false, true}) {
        Crc32c crc{allow_hardware};

        require(crc.value() == 0, "Wrong empty CRC");
        crc.update(bytes.first(2));
        crc.update({});
        crc.update(bytes.subspan(2));

        require(crc.value() == 0xe3069283U, "Wrong CRC32C check vector");

        Crc32c whole{allow_hardware};
        whole.update(bytes);
        require(whole.value() == crc.value(), "CRC changed across split updates");
    }
}

/// Reject insecurely permissioned or symlinked storage directories.
void test_directory_validation()
{
    TestDirectory directory;
    require(::chmod(directory.path(), 0755) == 0, "chmod failed");

    bool rejected = false;

    try {
        IncidentStorage invalid{directory.path()};
    } catch (const std::system_error& error) {
        rejected = error.code().value() == EACCES;
    }

    require(rejected, "Public storage directory accepted");
    require(::chmod(directory.path(), 0700) == 0, "Cannot restore permissions");

    TestDirectory other;
    const auto link = std::filesystem::path{other.path()} / "link";
    std::filesystem::create_directory_symlink(
        std::filesystem::absolute(directory.path()),
        link
    );

    rejected = false;

    try {
        IncidentStorage invalid{link.c_str()};
    } catch (const std::system_error&) {
        rejected = true;
    }

    require(rejected, "Symlink storage directory accepted");
}

/**
 * @brief Real short-write/error path using RLIMIT_FSIZE.
 *
 * The kernel first writes up to the limit and then returns EFBIG. The test
 * ignores SIGXFSZ as the daemon does and restores the original soft limit
 * before testing recovery. No fake filesystem or writer is used.
 */
void test_short_write_failure()
{
    TestDirectory directory;
    IncidentStorage storage{directory.path()};
    ChunkedFlightRecorder recorder{history_chunks, pool_chunks};
    IncidentController controller{recorder, policy};
    StorageWorker worker{recorder, controller.mailbox(), storage};

    append_events(recorder, 0, 16);
    require(trigger(controller, 1), "Failure test admission failed");

    struct rlimit original{};
    require(::getrlimit(RLIMIT_FSIZE, &original) == 0, "getrlimit failed");
    require(original.rlim_max >= 256, "RLIMIT_FSIZE hard limit too low");

    auto constrained = original;
    constrained.rlim_cur = 256;

    const auto previous_handler = std::signal(SIGXFSZ, SIG_IGN);
    require(previous_handler != SIG_ERR, "SIGXFSZ mask failed");
    require(::setrlimit(RLIMIT_FSIZE, &constrained) == 0, "setrlimit failed");

    require(controller.advance(11), "Failure test publication failed");
    const auto failed = await_completion(controller, 12);

    require(::setrlimit(RLIMIT_FSIZE, &original) == 0, "Cannot restore RLIMIT_FSIZE");
    require(std::signal(SIGXFSZ, previous_handler) != SIG_ERR, "Cannot restore SIGXFSZ");

    require(failed.result.error == EFBIG, "Expected EFBIG after a short write");
    require(failed.result.file_bytes_written == 256, "Short write accounting incorrect");
    require(failed.result.status == StorageStatus::NotPublished, "Partial file published");
    require(failed.result.cleanup_error == 0, "Partial file cleanup failed");
    require(std::filesystem::is_empty(directory.path()), "Partial file remains");
    require(controller.statistics().storage_failed == 1, "Failure not accounted");
    verify_recycled(recorder, controller);

    require(trigger(controller, 42), "Cannot capture after storage failure");
    require(controller.advance(52), "Recovery capture not published");
    const auto recovered = await_completion(controller, 53);
    const auto bytes = verify_file(directory, recovered);
    verify_payload(bytes, 0, 16);
    verify_recycled(recorder, controller);

    controller.mailbox().stop();
    worker.join();
}

/// A failed directory sync must preserve the renamed complete file.
void test_unconfirmed_publication()
{
    TestDirectory directory;
    IncidentStorage storage{directory.path()};
    ChunkedFlightRecorder recorder{history_chunks, pool_chunks};
    IncidentController controller{recorder, policy};
    StorageWorker worker{recorder, controller.mailbox(), storage};

    append_events(recorder, 5, 3);
    require(trigger(controller, 1), "Unconfirmed test admission failed");

    inject_directory_sync_error.store(true, std::memory_order_relaxed);
    require(controller.advance(11), "Unconfirmed test publication failed");
    const auto completion = await_completion(controller, 12);

    require(!inject_directory_sync_error.load(std::memory_order_relaxed),
        "Directory sync fault not exercised");
    require(completion.result.error == EIO, "Wrong directory-sync error");
    require(completion.result.status == StorageStatus::PublishedUnconfirmed,
        "Directory-sync failure misclassified");
    require(!completion.result.succeeded(), "Unconfirmed file counted as durable");

    const auto path = directory.file(completion.result);
    const auto bytes = read_file(path);
    require(valid_file(bytes), "Complete file was not preserved");
    verify_payload(bytes, 5, 3);

    auto temporary = path;
    temporary += ".part";
    require(!std::filesystem::exists(temporary), "Renamed temp still exists");
    require(controller.statistics().storage_failed == 1, "Failure not accounted");
    verify_recycled(recorder, controller);

    controller.mailbox().stop();
    worker.join();
}

/// Repeated persistence of one descriptor must never overwrite a final file.
void test_name_collision()
{
    TestDirectory directory;
    IncidentStorage storage{directory.path()};
    ChunkedFlightRecorder recorder{history_chunks, pool_chunks};
    IncidentSnapshot snapshot;

    append_events(recorder, 17, 3);

    IncidentMetadata metadata{
        .id = 7,
        .end_reason = CaptureEndReason::Shutdown
    };

    require(recorder.begin_incident(snapshot, metadata), "Collision admission failed");
    recorder.finish_incident_capture();
    metadata.pre_event_count = snapshot.pre_history().event_count();
    metadata.post_event_count = snapshot.post_history().event_count();
    recorder.seal_incident(snapshot, metadata);

    // The writer must recover from both EINTR and a successful partial
    // write that splits the header, not just from partial records.
    inject_write_stage.store(2, std::memory_order_relaxed);
    const auto first = storage.persist(recorder, snapshot);
    require(inject_write_stage.load(std::memory_order_relaxed) == 0,
        "Short-write fault not exercised");
    const auto bytes = verify_file(directory, IncidentCompletion{metadata, first});
    verify_payload(bytes, 17, 3);

    const auto collision = storage.persist(recorder, snapshot);

    require(collision.error == EEXIST, "Existing final file was overwritten");
    require(collision.status == StorageStatus::NotPublished, "Collision reported success");
    require(collision.cleanup_error == 0, "Collision temp cleanup failed");
    require(read_file(directory.file(first)) == bytes, "Existing file changed");

    // O_EXCL must not delete an existing .part that this attempt did not own.
    auto temporary = directory.file(first);
    temporary += ".part";

    {
        std::ofstream output{temporary};
        output << "previous attempt";
        require(output.good(), "Cannot create temp collision fixture");
    }

    const auto temporary_collision = storage.persist(recorder, snapshot);
    require(temporary_collision.error == EEXIST, "Existing temp was opened");
    require(std::filesystem::exists(temporary), "Existing temp was removed");

    // The same daemon-local ID on a different session produces a different
    // filename even when the previous session left a .part orphan.
    IncidentStorage restarted{directory.path()};
    const auto next_session = restarted.persist(recorder, snapshot);
    const auto next_bytes = verify_file(
        directory,
        IncidentCompletion{metadata, next_session}
    );

    require(next_session.filename != first.filename, "Session name collision");
    require(std::memcmp(bytes.data() + 32, next_bytes.data() + 32, 16) != 0,
        "Restart reused session identifier");
    require(std::memcmp(bytes.data() + 48, next_bytes.data() + 48, 16) == 0,
        "Boot identifier changed within one boot");

    recorder.release_incident(snapshot);
}

/**
 * @brief Exercise a decoded OOM notification through the actual capture pipeline.
 *
 * The fixture simulates a victim distinct from the caller and a delayed
 * control delivery. Verify policy rejections, stop semantics, immutable
 * trigger identity, header bytes and pin recycling without provoking OOM.
 */
void test_oom_trigger()
{
    ChunkedFlightRecorder recorder{history_chunks, pool_chunks};
    IncidentController controller{recorder, policy};
    OomTriggerRouter router{controller};
    TestDirectory directory;
    IncidentStorage storage{directory.path()};
    StorageWorker worker{recorder, controller.mailbox(), storage};

    // TID != TGID covers a non-leader victim. Start time identifies this task
    // incarnation; it must not be replaced with a userspace lookup by PID.
    tm_oom_event victim{
        .timestamp_ns = 70,
        .start_time_ns = 12,
        .tid = 4321,
        .tgid = 4300
    };

    // Exercise a deliberately unaligned input as well as invalid ABI sizes.
    alignas(8) std::array<std::byte, sizeof(victim) + 1> bytes{};
    std::memcpy(bytes.data() + 1, &victim, sizeof(victim));
    const auto decoded = decode_oom_trigger(bytes.data() + 1, sizeof(victim));
    require(decoded.has_value(), "Valid OOM notification rejected");
    require(!decode_oom_trigger(bytes.data() + 1, sizeof(victim) - 1),
        "Short OOM notification accepted");
    require(!decode_oom_trigger(bytes.data(), sizeof(bytes)),
        "Oversized OOM notification accepted");
    require(!decode_oom_trigger(nullptr, sizeof(victim)),
        "Null OOM notification accepted");

    auto invalid = victim;
    invalid.tid = 0;
    require(!decode_oom_trigger(&invalid, sizeof(invalid)), "Zero victim TID accepted");
    invalid = victim;
    invalid.tgid = 0;
    require(!decode_oom_trigger(&invalid, sizeof(invalid)), "Zero victim TGID accepted");

    require(decoded->timestamp_ns == 70
        && decoded->reason == TriggerReason::OutOfMemory
        && decoded->task_start_time_ns == 12
        && decoded->tid == 4321 && decoded->tgid == 4300,
        "Victim identity was not preserved");

    // A shutdown notification is counted separately and cannot change Idle.
    require(!router.dispatch(*decoded, 95, true), "Shutdown admitted an OOM");
    require(controller.state() == IncidentState::Idle, "Shutdown changed policy state");

    // Kernel timestamps straddle the trigger in the opposite order from the
    // ingestion split. The control ring does not define global event ordering.
    append_events(recorder, 80, 2);
    require(router.dispatch(*decoded, 100, false), "OOM admission failed");
    require(controller.metadata().accepted_at_ns == 100
        && controller.metadata().deadline_ns == 110,
        "Deadline used kernel timestamp instead of admission clock");
    require(!trigger(controller, 101), "Manual trigger replaced active OOM");

    auto other = victim;
    other.tid = 4322;
    other.start_time_ns = 15;
    const auto second = decode_oom_trigger(&other, sizeof(other));
    require(second.has_value(), "Second OOM was malformed");
    require(!router.dispatch(*second, 102, false), "Busy OOM admitted");
    append_events(recorder, 60, 2);
    require(!controller.advance(109), "OOM finalized early");
    require(controller.advance(110), "OOM deadline did not publish");
    require(!router.dispatch(*second, 111, false), "Persisting OOM admitted");

    const auto completion = await_completion(controller, 120);
    const auto persisted = verify_file(directory, completion);
    require(read_le(persisted, 64, 8) == 70
        && read_le(persisted, 72, 8) == 100
        && read_le(persisted, 128, 8) == 12
        && read_le(persisted, 136, 4) == 4321
        && read_le(persisted, 140, 4) == 4300
        && read_le(persisted, 144, 2) == 2,
        "Persisted OOM header lost the original trigger");
    require(read_le(persisted, 96, 8) == 2
        && read_le(persisted, 104, 8) == 2,
        "OOM segment counts are incorrect");
    require(read_le(persisted, 160, 8) == 80
        && read_le(persisted, 160 + 2 * 64, 8) == 60,
        "OOM segment ordering was changed");
    verify_recycled(recorder, controller);

    require(!router.dispatch(*second, 149, false), "Cooldown OOM admitted");
    require(router.dispatch(*second, 150, false), "OOM at cooldown expiry rejected");
    require(controller.finish_on_shutdown(151), "Second OOM not finalized on shutdown");
    const auto second_completion = await_completion(controller, 152);
    require(second_completion.metadata.trigger.tid == 4322
        && second_completion.metadata.end_reason == CaptureEndReason::Shutdown,
        "Second OOM identity or shutdown reason was lost");
    (void)verify_file(directory, second_completion);
    verify_recycled(recorder, controller);

    const auto routing = router.statistics();
    const auto engine = controller.statistics();
    require(routing.accepted == 2 && routing.rejected == 3
        && routing.ignored_shutdown == 1, "Wrong OOM routing counts");
    require(engine.triggers_received == 6 && engine.triggers_accepted == 2
        && engine.rejected_busy == 3 && engine.rejected_cooldown == 1,
        "Wrong shared policy accounting");

    controller.mailbox().stop();
    worker.join();
}

/// Exercise the largest legal 514-iovec write plan on a real file.
void test_full_vector_plan()
{
    TestDirectory directory;
    IncidentStorage storage{directory.path()};

    // Default configuration reserves two full incident segments plus live history.
    ChunkedFlightRecorder recorder;
    IncidentSnapshot snapshot;
    constexpr std::uint64_t segment_events =
        incident_segment_capacity * records_per_chunk;

    append_events(recorder, 0, segment_events);

    IncidentMetadata metadata{
        .id = 1,
        .end_reason = CaptureEndReason::CapacityReached
    };

    require(recorder.begin_incident(snapshot, metadata), "Full plan admission failed");
    append_events(recorder, segment_events, segment_events);
    require(recorder.incident_capacity_reached(), "Full plan capacity not reached");

    recorder.finish_incident_capture();
    metadata.pre_event_count = snapshot.pre_history().event_count();
    metadata.post_event_count = snapshot.post_history().event_count();

    require(snapshot.pre_history().chunks().size() == 256, "Wrong pre vector count");
    require(snapshot.post_history().chunks().size() == 256, "Wrong post vector count");

    recorder.seal_incident(snapshot, metadata);

    const auto result = storage.persist(recorder, snapshot);
    require(result.succeeded(), "Maximum incident write failed");
    require(result.events == 2 * segment_events, "Wrong full-plan record count");
    require(result.file_bytes_written == 134'217'904, "Wrong maximum file size");
    require(std::filesystem::file_size(directory.file(result))
        == result.file_bytes_written, "Maximum file truncated");

    // Inspect the segment boundary without allocating a second 128 MiB buffer.
    std::ifstream input{directory.file(result), std::ios::binary};
    require(input.is_open(), "Cannot open maximum incident");

    input.seekg(static_cast<std::streamoff>(160 + segment_events * 64));
    std::array<char, 64> record{};
    input.read(record.data(), static_cast<std::streamsize>(record.size()));

    const auto expected = make_event(segment_events);
    require(input.good() && std::memcmp(record.data(), &expected, 64) == 0,
        "Maximum file segment boundary corrupt");

    input.seekg(-16, std::ios::end);
    std::array<char, 16> trailer{};
    input.read(trailer.data(), static_cast<std::streamsize>(trailer.size()));
    require(input.good() && std::memcmp(trailer.data(), "TMACHEND", 8) == 0,
        "Maximum file trailer missing");
    require(read_le(trailer, 8, 4) == result.checksum, "Maximum file CRC missing");

    recorder.release_incident(snapshot);
    const auto stats = recorder.statistics();
    require(stats.dropped == 0
        && stats.pool_available + stats.history_chunks == stats.pool_capacity,
        "Full plan failed to recycle pins");
}

} // namespace

/// Run all lifecycle scenarios without requiring kernel BPF access.
int main()
{
    test_deadline_and_cooldown();
    test_empty_incident();
    test_idle_worker_shutdown();
    test_worker_rejects_bad_metadata();
    test_post_only_incident();
    test_capacity(false);
    test_capacity(true);
    test_admission_rollback();
    test_crc32c();
    test_directory_validation();
    test_short_write_failure();
    test_name_collision();
    test_unconfirmed_publication();
    test_oom_trigger();
    test_full_vector_plan();

    std::puts("Incident controller tests passed");

    return EXIT_SUCCESS;
}
