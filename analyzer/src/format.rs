// SPDX-License-Identifier: BSD-2-Clause

//! Fixed v1.0 wire offsets and validated metadata, never native struct casts.

use crate::ReadError;
use std::fmt;

pub(crate) const HEADER_SIZE: usize = 160;
pub(crate) const RECORD_SIZE: usize = 64;
pub(crate) const TRAILER_SIZE: usize = 16;
pub(crate) const MIN_FILE_SIZE: u64 = (HEADER_SIZE + TRAILER_SIZE) as u64;
pub(crate) const MAX_SEGMENT_EVENTS: u64 = 1_048_576;
pub(crate) const MAX_FILE_SIZE: u64 =
    MIN_FILE_SIZE + 2 * MAX_SEGMENT_EVENTS * RECORD_SIZE as u64;

/// Load a fixed-width field from a previously length-validated framing or record.
///
/// Offsets are compile-time protocol constants at all call sites, not values
/// taken from a file. A bad offset here would be an implementation bug.
pub(crate) fn field<const N: usize>(bytes: &[u8], offset: usize) -> [u8; N] {
    bytes[offset..offset + N]
        .try_into()
        .expect("fixed protocol field")
}

/// Decode a fixed little-endian 16-bit field.
pub(crate) fn u16_at(bytes: &[u8], offset: usize) -> u16 {
    u16::from_le_bytes(field(bytes, offset))
}

/// Decode a fixed little-endian 32-bit field.
pub(crate) fn u32_at(bytes: &[u8], offset: usize) -> u32 {
    u32::from_le_bytes(field(bytes, offset))
}

/// Decode a fixed little-endian 64-bit field.
pub(crate) fn u64_at(bytes: &[u8], offset: usize) -> u64 {
    u64::from_le_bytes(field(bytes, offset))
}

/// Known v1 trigger reasons. Unlike event types, unknown metadata reasons fail validation.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum TriggerReason {
    /// A user requested capture.
    Manual,
    /// Kernel out-of-memory trigger, reserved by the original v1 writer.
    OutOfMemory,
}

impl fmt::Display for TriggerReason {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(match self {
            Self::Manual => "manual",
            Self::OutOfMemory => "oom",
        })
    }
}

/// Why the post-history capture stopped.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum CaptureEndReason {
    /// The configured deadline elapsed.
    Deadline,
    /// The post-history capacity was reached.
    Capacity,
    /// The daemon stopped while capture was active.
    Shutdown,
}

impl fmt::Display for CaptureEndReason {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(match self {
            Self::Deadline => "deadline",
            Self::Capacity => "capacity",
            Self::Shutdown => "shutdown",
        })
    }
}

/// Decoded metadata, valid only within the incident's session and boot.
///
/// This value has no stable native layout. Readers expose it by shared
/// reference and use checked v1 arithmetic rather than its memory layout.
#[derive(Debug, PartialEq, Eq)]
#[non_exhaustive]
pub struct Header {
    /// Nonzero session-local incident ID.
    pub incident_id: u64,
    /// Opaque 128-bit daemon session identifier.
    pub session_id: [u8; 16],
    /// Linux boot identifier in textual UUID byte order.
    pub boot_id: [u8; 16],
    /// Monotonic timestamp of the trigger, in nanoseconds.
    pub trigger_timestamp_ns: u64,
    /// Admission timestamp in the same clock domain.
    pub accepted_at_ns: u64,
    /// Requested end of post-history capture.
    pub deadline_ns: u64,
    /// Actual finalization timestamp.
    pub finalized_at_ns: u64,
    /// Number of records captured before admission, by ingestion order.
    pub pre_event_count: u64,
    /// Number of records captured after admission, by ingestion order.
    pub post_event_count: u64,
    /// Sequence number of the first retained record, or zero when empty.
    pub first_sequence: u64,
    /// Exclusive sequence end, or zero when empty.
    pub end_sequence: u64,
    /// Trigger task creation timestamp, or zero if unspecified.
    pub trigger_task_start_time_ns: u64,
    /// Kernel TID of the trigger task, or zero if unspecified.
    pub trigger_tid: u32,
    /// Kernel TGID of the trigger task, or zero if unspecified.
    pub trigger_tgid: u32,
    /// Reason the incident began.
    pub trigger_reason: TriggerReason,
    /// Reason post-history retention ended.
    pub capture_end_reason: CaptureEndReason,
}

impl Header {
    /// Decode header fields only after confirming the supported framing.
    pub(crate) fn decode(bytes: &[u8; HEADER_SIZE]) -> Result<Self, ReadError> {
        if &bytes[..8] != b"TMACHINC" {
            return Err(ReadError::Invalid("header magic"));
        }

        let major = u16_at(bytes, 8);
        let minor = u16_at(bytes, 10);
        if (major, minor) != (1, 0) {
            return Err(ReadError::UnsupportedVersion { major, minor });
        }

        if u32_at(bytes, 12) != HEADER_SIZE as u32
            || u32_at(bytes, 16) != RECORD_SIZE as u32
            || u32_at(bytes, 20) != TRAILER_SIZE as u32
        {
            return Err(ReadError::Invalid("framing sizes"));
        }

        if bytes[147..].iter().any(|&byte| byte != 0) {
            return Err(ReadError::Invalid("nonzero reserved header bytes"));
        }

        let trigger_reason = match u16_at(bytes, 144) {
            1 => TriggerReason::Manual,
            2 => TriggerReason::OutOfMemory,
            _ => return Err(ReadError::Invalid("unknown trigger reason")),
        };
        let capture_end_reason = match bytes[146] {
            1 => CaptureEndReason::Deadline,
            2 => CaptureEndReason::Capacity,
            3 => CaptureEndReason::Shutdown,
            _ => return Err(ReadError::Invalid("unknown capture end reason")),
        };

        let header = Self {
            incident_id: u64_at(bytes, 24),
            session_id: field(bytes, 32),
            boot_id: field(bytes, 48),
            trigger_timestamp_ns: u64_at(bytes, 64),
            accepted_at_ns: u64_at(bytes, 72),
            deadline_ns: u64_at(bytes, 80),
            finalized_at_ns: u64_at(bytes, 88),
            pre_event_count: u64_at(bytes, 96),
            post_event_count: u64_at(bytes, 104),
            first_sequence: u64_at(bytes, 112),
            end_sequence: u64_at(bytes, 120),
            trigger_task_start_time_ns: u64_at(bytes, 128),
            trigger_tid: u32_at(bytes, 136),
            trigger_tgid: u32_at(bytes, 140),
            trigger_reason,
            capture_end_reason,
        };
        header.validate()?;
        Ok(header)
    }

    /// Check cross-field invariants before calculating allocation sizes.
    fn validate(&self) -> Result<(), ReadError> {
        if self.incident_id == 0 {
            return Err(ReadError::Invalid("zero incident ID"));
        }
        if self.pre_event_count > MAX_SEGMENT_EVENTS || self.post_event_count > MAX_SEGMENT_EVENTS {
            return Err(ReadError::Invalid("segment count exceeds v1 capacity"));
        }
        if self.deadline_ns < self.accepted_at_ns || self.finalized_at_ns < self.accepted_at_ns {
            return Err(ReadError::Invalid("timestamp precedes admission"));
        }
        if self.capture_end_reason == CaptureEndReason::Deadline
            && self.finalized_at_ns < self.deadline_ns
        {
            return Err(ReadError::Invalid("deadline capture finalized early"));
        }

        let count = self.pre_event_count
            .checked_add(self.post_event_count)
            .ok_or(ReadError::Invalid("event count overflow"))?;

        if count == 0 {
            if self.first_sequence != 0 || self.end_sequence != 0 {
                return Err(ReadError::Invalid("noncanonical empty sequence range"));
            }
        } else if self.first_sequence.checked_add(count) != Some(self.end_sequence) {
            return Err(ReadError::Invalid("sequence range mismatch or overflow"));
        }

        Ok(())
    }

    /// Compute the expected payload length using checked arithmetic.
    pub(crate) fn payload_size(&self) -> Result<u64, ReadError> {
        self.pre_event_count
            .checked_add(self.post_event_count)
            .and_then(|count| count.checked_mul(RECORD_SIZE as u64))
            .ok_or(ReadError::Invalid("payload size overflow"))
    }
}

/// Check the trailer before allocating or reading a potentially large payload.
pub(crate) fn decode_trailer(bytes: &[u8; TRAILER_SIZE]) -> Result<u32, ReadError> {
    if &bytes[..8] != b"TMACHEND" {
        return Err(ReadError::Invalid("trailer magic"));
    }
    if bytes[12..].iter().any(|&byte| byte != 0) {
        return Err(ReadError::Invalid("nonzero reserved trailer bytes"));
    }
    Ok(u32_at(bytes, 8))
}
