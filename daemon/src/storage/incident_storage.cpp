/* SPDX-License-Identifier: BSD-2-Clause */

/** @file
 * @brief Encode and commit an incident v1 file using borrowed chunk payloads.
 *
 * The wire contract is specified in protocol/disk/incident-v1.md. File
 * construction happens entirely on the Storage Worker, which retains its
 * read access until the persistence attempt returns.
 */

#include "timemachine/storage/incident_storage.hpp"
#include "timemachine/storage/crc32c.hpp"

#include <array>
#include <bit>
#include <cassert>
#include <cerrno>
#include <climits>
#include <cstdio>
#include <cstring>
#include <limits>
#include <span>
#include <string>
#include <system_error>
#include <type_traits>
#include <utility>

#include <fcntl.h>
#include <sys/random.h>
#include <sys/stat.h>
#include <sys/uio.h>
#include <unistd.h>

namespace timemachine {

namespace {

constexpr std::size_t header_size = 160;
constexpr std::size_t trailer_size = 16;
constexpr std::size_t wire_record_size = 64;
constexpr std::size_t filename_length = 9 + 32 + 1 + 16 + 4;
constexpr std::size_t vector_capacity = 2 * incident_segment_capacity + 2;
// Freeze the v1 disk limit independently of future recorder configurations.
constexpr std::uint64_t max_segment_events = 1'048'576;
static_assert(incident_segment_capacity * records_per_chunk <= max_segment_events);

// The file format is independent of native C++ structs. Zero-copy payload
// encoding is enabled only while the kernel ABI exactly matches disk v1.
static_assert(std::endian::native == std::endian::little);
static_assert(sizeof(process_event) == wire_record_size);
static_assert(sizeof(ChunkRecord) == wire_record_size);
static_assert(offsetof(ChunkRecord, event) == 0);
static_assert(std::is_standard_layout_v<process_event>);
static_assert(std::is_trivially_copyable_v<process_event>);
static_assert(offsetof(process_event, timestamp_ns) == 0);
static_assert(offsetof(process_event, start_time_ns) == 8);
static_assert(offsetof(process_event, cgroup_id) == 16);
static_assert(offsetof(process_event, tid) == 24);
static_assert(offsetof(process_event, tgid) == 28);
static_assert(offsetof(process_event, parent_tid) == 32);
static_assert(offsetof(process_event, cpu) == 36);
static_assert(offsetof(process_event, type) == 40);
static_assert(offsetof(process_event, flags) == 42);
static_assert(offsetof(process_event, data) == 44);
static_assert(offsetof(process_event, comm) == 48);
static_assert(sizeof(process_event::comm) == 16);
static_assert(sizeof(process_event::timestamp_ns) == 8);
static_assert(sizeof(process_event::start_time_ns) == 8);
static_assert(sizeof(process_event::cgroup_id) == 8);
static_assert(sizeof(process_event::tid) == 4);
static_assert(sizeof(process_event::tgid) == 4);
static_assert(sizeof(process_event::parent_tid) == 4);
static_assert(sizeof(process_event::cpu) == 4);
static_assert(sizeof(process_event::type) == 2);
static_assert(sizeof(process_event::flags) == 2);
static_assert(sizeof(process_event::data) == 4);
static_assert(PROCESS_EVENT_FORK == 1);
static_assert(PROCESS_EVENT_EXEC == 2);
static_assert(PROCESS_EVENT_EXIT == 3);
static_assert(static_cast<std::uint16_t>(TriggerReason::Manual) == 1);
static_assert(static_cast<std::uint16_t>(TriggerReason::OutOfMemory) == 2);
static_assert(static_cast<std::uint8_t>(CaptureEndReason::DeadlineReached) == 1);
static_assert(static_cast<std::uint8_t>(CaptureEndReason::CapacityReached) == 2);
static_assert(static_cast<std::uint8_t>(CaptureEndReason::Shutdown) == 3);
static_assert(vector_capacity <= IOV_MAX);
static_assert(
    header_size + 2 * max_segment_events * wire_record_size + trailer_size
        <= static_cast<std::uint64_t>(SSIZE_MAX)
);

using Header = std::array<std::byte, header_size>;
using Trailer = std::array<std::byte, trailer_size>;
using Identifier = std::array<std::byte, 16>;

/// Own a Linux fd and permit one checked close before publication.
class ScopedFd final {
public:
    explicit ScopedFd(int fd) noexcept : fd_{fd} {}

    ~ScopedFd()
    {
        if (fd_ >= 0) {
            (void)::close(fd_);
        }
    }

    ScopedFd(const ScopedFd&) = delete;
    ScopedFd& operator=(const ScopedFd&) = delete;

    [[nodiscard]]
    int get() const noexcept { return fd_; }

    [[nodiscard]]
    int release() noexcept { return std::exchange(fd_, -1); }

    /// Linux close releases the fd even on EINTR; never retry the same number.
    [[nodiscard]]
    int close_checked() noexcept
    {
        return ::close(release()) == 0 ? 0 : errno;
    }

private:
    int fd_;
};

/// Propagate startup errors without retaining partially initialized resources.
[[noreturn]]
void throw_error(int error, const char* operation)
{
    throw std::system_error(error, std::generic_category(), operation);
}

/// Fill a session identifier from the kernel CSPRNG; startup may block.
Identifier random_session_id()
{
    Identifier id{};
    std::size_t offset = 0;

    while (offset < id.size()) {
        const auto count = getrandom(
            id.data() + offset,
            id.size() - offset,
            0
        );

        if (count < 0 && errno == EINTR) {
            continue;
        }

        if (count <= 0) {
            throw_error(count < 0 ? errno : EIO, "getrandom");
        }

        offset += static_cast<std::size_t>(count);
    }

    return id;
}

/// Decode a single hexadecimal digit of the kernel boot UUID.
int hex_digit(char value) noexcept
{
    if (value >= '0' && value <= '9') {
        return value - '0';
    }

    if (value >= 'a' && value <= 'f') {
        return value - 'a' + 10;
    }

    if (value >= 'A' && value <= 'F') {
        return value - 'A' + 10;
    }

    return -1;
}

/// Read the kernel boot identifier in UUID text order, with no host-endian fields.
Identifier read_boot_id()
{
    ScopedFd fd{
        ::open("/proc/sys/kernel/random/boot_id", O_RDONLY | O_CLOEXEC)
    };

    if (fd.get() < 0) {
        throw_error(errno, "open boot_id");
    }

    std::array<char, 38> text{};
    std::size_t used = 0;

    while (used < text.size()) {
        const auto size = ::read(fd.get(), text.data() + used, text.size() - used);

        if (size < 0 && errno == EINTR) {
            continue;
        }

        if (size < 0) {
            throw_error(errno, "read boot_id");
        }

        if (size == 0) {
            break;
        }

        used += static_cast<std::size_t>(size);
    }

    if (used != 36 && !(used == 37 && text[36] == '\n')) {
        throw_error(EPROTO, "boot_id length");
    }

    Identifier id{};
    std::size_t position = 0;

    for (auto& byte : id) {
        if (position == 8 || position == 13
            || position == 18 || position == 23) {
            if (text[position++] != '-') {
                throw_error(EPROTO, "boot_id delimiter");
            }
        }

        const int hi = hex_digit(text[position++]);
        const int lo = hex_digit(text[position++]);

        if (hi < 0 || lo < 0) {
            throw_error(EPROTO, "boot_id digit");
        }

        byte = static_cast<std::byte>((hi << 4) | lo);
    }

    return id;
}

/// Encode unsigned fields explicitly; no compiler padding is written to disk.
template<typename T, std::size_t N>
void put_le(
    std::array<std::byte, N>& buffer,
    std::size_t offset,
    T value
) noexcept
{
    static_assert(std::is_unsigned_v<T>);
    assert(offset <= N && sizeof(T) <= N - offset);

    for (std::size_t i = 0; i < sizeof(T); ++i) {
        buffer[offset + i] = static_cast<std::byte>(
            (value >> (i * 8)) & static_cast<T>(0xffU)
        );
    }
}

/// Encode the versioned framing independently of userspace struct layout.
Header encode_header(
    const IncidentMetadata& metadata,
    const Identifier& session_id,
    const Identifier& boot_id,
    std::uint64_t first_sequence,
    std::uint64_t end_sequence
) noexcept
{
    Header header{}; // Reserved bytes must remain zero.

    std::memcpy(header.data(), "TMACHINC", 8);
    put_le(header, 8, std::uint16_t{1});
    put_le(header, 10, std::uint16_t{0});
    put_le(header, 12, static_cast<std::uint32_t>(header_size));
    put_le(header, 16, static_cast<std::uint32_t>(wire_record_size));
    put_le(header, 20, static_cast<std::uint32_t>(trailer_size));
    put_le(header, 24, metadata.id);
    std::memcpy(header.data() + 32, session_id.data(), session_id.size());
    std::memcpy(header.data() + 48, boot_id.data(), boot_id.size());
    put_le(header, 64, metadata.trigger.timestamp_ns);
    put_le(header, 72, metadata.accepted_at_ns);
    put_le(header, 80, metadata.deadline_ns);
    put_le(header, 88, metadata.finalized_at_ns);
    put_le(header, 96, metadata.pre_event_count);
    put_le(header, 104, metadata.post_event_count);
    put_le(header, 112, first_sequence);
    put_le(header, 120, end_sequence);
    put_le(header, 128, metadata.trigger.task_start_time_ns);
    put_le(header, 136, metadata.trigger.tid);
    put_le(header, 140, metadata.trigger.tgid);
    put_le(header, 144, static_cast<std::uint16_t>(metadata.trigger.reason));
    put_le(header, 146, static_cast<std::uint8_t>(metadata.end_reason));

    return header;
}

/// Build a fixed-size scatter/gather plan containing only immutable prefixes.
struct WritePlan {
    std::array<iovec, vector_capacity> vectors;
    std::size_t count{1}; // Reserve slot zero for the encoded header.
    std::uint64_t first_sequence{};
    std::uint64_t end_sequence{};
    std::uint64_t events{};

    /// POSIX writev has a non-const base pointer but does not mutate write buffers.
    void append(std::span<const std::byte> bytes) noexcept
    {
        assert(count < vectors.size());
        vectors[count++] = {
            const_cast<std::byte*>(bytes.data()),
            bytes.size()
        };
    }

    /// Validate continuity across both segments and precompute the exclusive end.
    bool add_segment(
        const ChunkedFlightRecorder& recorder,
        const IncidentSegment& segment
    ) noexcept
    {
        std::uint64_t segment_events = 0;

        for (const ChunkId id : segment.chunks()) {
            const auto& chunk = recorder.chunk(id);
            const auto count_in_chunk = chunk.metadata.count;

            if (events == 0) {
                first_sequence = chunk.metadata.first_sequence;
                end_sequence = first_sequence;
            }

            if (count_in_chunk == 0
                || count_in_chunk > records_per_chunk
                || chunk.metadata.first_sequence != end_sequence
                || count_in_chunk > std::numeric_limits<std::uint64_t>::max()
                    - end_sequence
                || count >= vectors.size() - 1) {
                return false;
            }

            append(std::as_bytes(chunk.view()));
            events += count_in_chunk;
            segment_events += count_in_chunk;
            end_sequence += count_in_chunk;
        }

        return segment_events == segment.event_count();
    }
};

/// Reject internally inconsistent metadata before creating any file.
bool valid_metadata(const IncidentSnapshot& snapshot) noexcept
{
    if (!snapshot.sealed()) {
        return false;
    }

    const auto& metadata = snapshot.metadata();

    if (metadata.id == 0
        || metadata.pre_event_count > max_segment_events
        || metadata.post_event_count > max_segment_events
        || metadata.pre_event_count != snapshot.pre_history().event_count()
        || metadata.post_event_count != snapshot.post_history().event_count()
        || metadata.deadline_ns < metadata.accepted_at_ns
        || metadata.finalized_at_ns < metadata.accepted_at_ns
        || (metadata.trigger.reason != TriggerReason::Manual
            && metadata.trigger.reason != TriggerReason::OutOfMemory)) {
        return false;
    }

    switch (metadata.end_reason) {
    case CaptureEndReason::DeadlineReached:
        return metadata.finalized_at_ns >= metadata.deadline_ns;

    case CaptureEndReason::CapacityReached:
    case CaptureEndReason::Shutdown:
        return true;
    }

    return false;
}

/// Construct a basename containing the full session identifier and incident ID.
void make_filename(
    SnapshotResult& result,
    const Identifier& session_id,
    std::uint64_t id
) noexcept
{
    constexpr char digits[] = "0123456789abcdef";
    auto* out = result.filename.data();

    std::memcpy(out, "incident-", 9);
    out += 9;

    for (const auto byte : session_id) {
        const auto value = std::to_integer<unsigned>(byte);
        *out++ = digits[value >> 4];
        *out++ = digits[value & 0xfU];
    }

    *out++ = '-';

    for (int shift = 60; shift >= 0; shift -= 4) {
        *out++ = digits[(id >> shift) & 0xfU];
    }

    // Include terminating NUL. The filename is bounded by the fixed format.
    static_assert(filename_length + sizeof(".part") <= incident_filename_capacity);
    std::memcpy(out, ".tmi", sizeof(".tmi"));
}

/**
 * @brief Write all vectors, handling short writes and EINTR.
 *
 * Only iovec positions/lengths are adjusted. Payload buffers are not copied.
 * A zero-byte return on a nonempty write is treated as EIO. Caller owns the
 * fd and cannot reuse the mutated plan afterwards.
 */
int write_all(int fd, WritePlan& plan, std::uint64_t& written) noexcept
{
    std::size_t first = 0;

    while (first < plan.count) {
        const auto size = ::writev(
            fd,
            plan.vectors.data() + first,
            static_cast<int>(plan.count - first)
        );

        if (size < 0 && errno == EINTR) {
            continue;
        }

        if (size <= 0) {
            return size < 0 ? errno : EIO;
        }

        auto consumed = static_cast<std::size_t>(size);
        written += consumed;

        while (first < plan.count
            && consumed >= plan.vectors[first].iov_len) {
            consumed -= plan.vectors[first++].iov_len;
        }

        if (consumed != 0) {
            assert(first < plan.count);
            auto& current = plan.vectors[first];

            current.iov_base = static_cast<std::byte*>(current.iov_base) + consumed;
            current.iov_len -= consumed;
        }
    }

    return 0;
}

/// Synchronize file data or directory metadata; retry only interrupted calls.
int sync_fd(int fd, bool data_only) noexcept
{
    for (;;) {
        const int status = data_only ? ::fdatasync(fd) : ::fsync(fd);

        if (status == 0) {
            return 0;
        }

        if (errno != EINTR) {
            return errno;
        }
    }
}

/// Remove only a temporary file created by this attempt; retain original error.
void cleanup_temp(
    int directory_fd,
    const char* name,
    SnapshotResult& result
) noexcept
{
    if (::unlinkat(directory_fd, name, 0) < 0) {
        result.cleanup_error = errno;
    }
}

} // namespace

IncidentStorage::IncidentStorage(const char* directory)
{
    // Remove trailing slashes so O_NOFOLLOW applies to the actual last name.
    // Parent components must be trusted by the process administrator.
    if (directory == nullptr) {
        throw_error(EINVAL, "null storage directory");
    }

    std::string path{directory};

    if (path.empty()) {
        throw_error(EINVAL, "empty storage directory");
    }

    while (path.size() > 1 && path.back() == '/') {
        path.pop_back();
    }

    ScopedFd fd{
        ::open(path.c_str(), O_RDONLY | O_DIRECTORY | O_CLOEXEC | O_NOFOLLOW)
    };

    if (fd.get() < 0) {
        throw_error(errno, "open storage directory");
    }

    struct stat status{};

    if (::fstat(fd.get(), &status) < 0) {
        throw_error(errno, "fstat storage directory");
    }

    if (!S_ISDIR(status.st_mode)
        || status.st_uid != ::geteuid()
        || (status.st_mode & 0777U) != 0700U) {
        throw_error(EACCES, "storage directory must be owned by euid and mode 0700");
    }

    session_id_ = random_session_id();
    boot_id_ = read_boot_id();

    directory_fd_ = fd.release();
}

IncidentStorage::~IncidentStorage()
{
    // Caller has already joined the worker. No outstanding operations remain.
    (void)::close(directory_fd_);
}

SnapshotResult IncidentStorage::persist(
    const ChunkedFlightRecorder& recorder,
    const IncidentSnapshot& snapshot
) const noexcept
{
    SnapshotResult result{};
    WritePlan plan;

    if (!valid_metadata(snapshot)
        || !plan.add_segment(recorder, snapshot.pre_history())
        || !plan.add_segment(recorder, snapshot.post_history())
        || plan.events != snapshot.event_count()) {
        result.error = EPROTO;
        return result;
    }

    const auto& metadata = snapshot.metadata();

    result.events = plan.events;
    result.bytes = plan.events * wire_record_size;
    make_filename(result, session_id_, metadata.id);

    auto header = encode_header(
        metadata,
        session_id_,
        boot_id_,
        plan.first_sequence,
        plan.end_sequence
    );

    plan.vectors[0] = {header.data(), header.size()};

    // CRC is over the framing plus original initialized payload bytes, not
    // chunk metadata, unused capacity, or trailer. Nothing is serialized per
    // record on the compatible little-endian host.
    Crc32c crc;

    for (std::size_t i = 0; i < plan.count; ++i) {
        const auto& vector = plan.vectors[i];

        crc.update({
            static_cast<const std::byte*>(vector.iov_base),
            vector.iov_len
        });
    }

    result.checksum = crc.value();

    Trailer trailer{};
    std::memcpy(trailer.data(), "TMACHEND", 8);
    put_le(trailer, 8, result.checksum);
    plan.append(trailer);

    std::array<char, incident_filename_capacity> temporary_name{};
    std::memcpy(
        temporary_name.data(),
        result.filename.data(),
        filename_length
    );
    std::memcpy(
        temporary_name.data() + filename_length,
        ".part",
        sizeof(".part")
    );

    // A previous crash can leave a .part file; never truncate or unlink a
    // file we did not create successfully in this attempt.
    ScopedFd fd{
        ::openat(
            directory_fd_,
            temporary_name.data(),
            O_WRONLY | O_CREAT | O_EXCL | O_CLOEXEC | O_NOFOLLOW,
            0600
        )
    };

    if (fd.get() < 0) {
        result.error = errno;
        return result;
    }

    result.error = write_all(fd.get(), plan, result.file_bytes_written);

    if (result.error == 0) {
        result.error = sync_fd(fd.get(), true);
    }

    const int close_error = fd.close_checked();

    if (result.error == 0) {
        result.error = close_error;
    }

    if (result.error != 0) {
        cleanup_temp(directory_fd_, temporary_name.data(), result);
        return result;
    }

    // The local filesystem must support RENAME_NOREPLACE. No fallback to a
    // replacing rename is permitted, even in the event of an ID collision.
    if (::renameat2(
            directory_fd_,
            temporary_name.data(),
            directory_fd_,
            result.filename.data(),
            RENAME_NOREPLACE
        ) < 0) {
        result.error = errno;
        cleanup_temp(directory_fd_, temporary_name.data(), result);
        return result;
    }

    // The final name is already visible. If directory fsync fails, leave it
    // intact and report uncertainty rather than deleting a complete file.
    result.status = StorageStatus::PublishedUnconfirmed;
    result.error = sync_fd(directory_fd_, false);

    if (result.error == 0) {
        result.status = StorageStatus::Durable;
    }

    return result;
}

} // namespace timemachine
