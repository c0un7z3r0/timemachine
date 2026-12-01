
/* SPDX-License-Identifier: BSD-2-Clause */

/** @file
 * Capacity selection and chronological view construction for the fixed ring.
 */

#include "timemachine/recorder/flight_recorder.hpp"

#include <algorithm>
#include <bit>
#include <cstddef>
#include <cstdint>
#include <stdexcept>
#include <type_traits>

namespace timemachine {

namespace {

static_assert(
    std::is_trivially_copyable_v<RecorderSlot>
);

static_assert(
    std::is_standard_layout_v<RecorderSlot>
);

static_assert(
    offsetof(RecorderSlot, event) == 0
);

std::size_t calculate_capacity(
    std::size_t memory_bytes
)
{
    const auto requested_slots =
        memory_bytes / sizeof(RecorderSlot);

    if (requested_slots == 0) {
        throw std::invalid_argument{
            "Flight Recorder memory budget is too small"
        };
    }

    /// Round down to honor the budget and enable mask-based wraparound.
    return std::bit_floor(requested_slots);
}

} // namespace

FlightRecorder::FlightRecorder(
    std::size_t memory_bytes
)
    : capacity_{calculate_capacity(memory_bytes)},
      mask_{capacity_ - 1},
      slots_{
          std::make_unique<RecorderSlot[]>(capacity_)
      }
{
}

RecorderStatistics FlightRecorder::statistics()
    const noexcept
{
    const auto retained = std::min(
        write_sequence_,
        static_cast<std::uint64_t>(capacity_)
    );

    return RecorderStatistics{
        .written = write_sequence_,
        .retained = retained,
        .overwritten = write_sequence_ - retained,
        .capacity = capacity_,
        .memory_bytes = capacity_ * sizeof(RecorderSlot)
    };
}

RecorderView FlightRecorder::view() const noexcept
{
    const auto retained = static_cast<std::size_t>(
        std::min(
            write_sequence_,
            static_cast<std::uint64_t>(capacity_)
        )
    );

    const auto first_sequence =
        write_sequence_ - retained;

    const auto start_index =
        static_cast<std::size_t>(first_sequence) & mask_;

    /// Split at the physical end of the array without copying any records.
    const auto first_count = std::min(
        retained,
        capacity_ - start_index
    );

    const auto second_count =
        retained - first_count;

    return RecorderView{
        .first = std::span<const RecorderSlot>{
            slots_.get() + start_index,
            first_count
        },
        .second = std::span<const RecorderSlot>{
            slots_.get(),
            second_count
        },
        .first_sequence = first_sequence,
        .end_sequence = write_sequence_
    };
}

} // namespace timemachine
