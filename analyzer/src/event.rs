// SPDX-License-Identifier: BSD-2-Clause

//! Borrowed event views; no per-event allocation or transmute is needed.

use crate::format::{RECORD_SIZE, u16_at, u32_at, u64_at};
use std::fmt;

/// Ingestion-side segment, independent of the kernel timestamp.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Segment {
    /// History retained at admission.
    Pre,
    /// History retained after admission.
    Post,
}

impl fmt::Display for Segment {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(match self {
            Self::Pre => "pre",
            Self::Post => "post",
        })
    }
}

/// Event discriminants from disk v1. Unknown numeric values remain representable.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum EventKind {
    /// Task creation.
    Fork,
    /// Task exec.
    Exec,
    /// Task exit.
    Exit,
    /// Unrecognized type; retain the raw value rather than failing or casting.
    Unknown(u16),
}

impl fmt::Display for EventKind {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Fork => f.write_str("fork"),
            Self::Exec => f.write_str("exec"),
            Self::Exit => f.write_str("exit"),
            Self::Unknown(value) => write!(f, "unknown({value})"),
        }
    }
}

/// One 64-byte immutable record borrowed from an already verified incident.
///
/// The reference cannot outlive the owning Incident. Fields are decoded by
/// offset on demand, so a filter need not decode fields it does not inspect.
#[derive(Debug, Clone, Copy)]
pub struct EventRef<'a> {
    /// Sequence reconstructed from payload position.
    pub sequence: u64,
    /// Original ingestion-side segment.
    pub segment: Segment,
    bytes: &'a [u8; RECORD_SIZE],
}

impl<'a> EventRef<'a> {
    /// Construct from one exact record belonging to a verified payload.
    pub(crate) fn new(sequence: u64, segment: Segment, bytes: &'a [u8; RECORD_SIZE]) -> Self {
        Self { sequence, segment, bytes }
    }

    /// Kernel monotonic event timestamp.
    pub fn timestamp_ns(&self) -> u64 {
        u64_at(self.bytes, 0)
    }

    /// Kernel task creation timestamp, useful for distinguishing PID reuse.
    pub fn start_time_ns(&self) -> u64 {
        u64_at(self.bytes, 8)
    }

    /// Cgroup ID of the executing task at the kernel hook.
    pub fn cgroup_id(&self) -> u64 {
        u64_at(self.bytes, 16)
    }

    /// Kernel task ID.
    pub fn tid(&self) -> u32 {
        u32_at(self.bytes, 24)
    }

    /// Kernel thread-group ID.
    pub fn tgid(&self) -> u32 {
        u32_at(self.bytes, 28)
    }

    /// Creator TID on fork, real parent on exec/exit.
    pub fn parent_tid(&self) -> u32 {
        u32_at(self.bytes, 32)
    }

    /// CPU executing the hook.
    pub fn cpu(&self) -> u32 {
        u32_at(self.bytes, 36)
    }

    /// Preserve the underlying event type even when it is unfamiliar.
    pub fn raw_type(&self) -> u16 {
        u16_at(self.bytes, 40)
    }

    /// Decode known types without assuming all u16 values are valid enums.
    pub fn kind(&self) -> EventKind {
        match self.raw_type() {
            1 => EventKind::Fork,
            2 => EventKind::Exec,
            3 => EventKind::Exit,
            value => EventKind::Unknown(value),
        }
    }

    /// Raw flags, reserved by the current producer but preserved by the reader.
    pub fn flags(&self) -> u16 {
        u16_at(self.bytes, 42)
    }

    /// Fork: zero; exec: old PID; exit: raw kernel exit_code.
    pub fn data(&self) -> u32 {
        u32_at(self.bytes, 44)
    }

    /// All 16 original comm bytes, including any bytes after the first NUL.
    pub fn comm_raw(&self) -> &'a [u8; 16] {
        self.bytes[48..64].try_into().expect("fixed comm width")
    }

    /// Bounded name bytes before the first NUL (not necessarily valid UTF-8).
    pub fn comm_name(&self) -> &'a [u8] {
        let raw = self.comm_raw();
        let length = raw.iter().position(|&byte| byte == 0).unwrap_or(raw.len());
        &raw[..length]
    }

    /// Signed offset from the trigger, with no u64 underflow or i64 overflow.
    pub fn relative_ns(&self, trigger_timestamp_ns: u64) -> i128 {
        i128::from(self.timestamp_ns()) - i128::from(trigger_timestamp_ns)
    }
}
