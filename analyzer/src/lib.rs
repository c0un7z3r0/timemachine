// SPDX-License-Identifier: BSD-2-Clause

//! Offline, bounded-memory reader for the Time Machine incident v1 protocol.
//!
//! The on-disk contract lives in protocol/disk/incident-v1.md. This crate
//! neither links to libbpf nor shares native C++ structures with the daemon.
//! An incident is exposed only after framing, metadata, length and CRC checks.

#![deny(unsafe_code)]
#![deny(unsafe_op_in_unsafe_fn)]

// The only unsafe operation is feature-gated CPU instruction dispatch.
// Parsing, file I/O, allocation and event access remain safe Rust.
#[allow(unsafe_code)]
mod crc32c;
mod error;
mod event;
mod format;
mod reader;
mod reconstruction;

pub use error::ReadError;
pub use event::{EventKind, EventRef, Segment};
pub use format::{CaptureEndReason, Header, TriggerReason};
pub use reader::{Incident, Summary, inspect, inspect_reader};

pub use reconstruction::{
    EpochState, Reconstruction, ReconstructionStats, TaskEpoch, TaskId, TaskKey,
    TriggerMatch, TriggerPosition, TriggerVictim, TreeEntry,
};
