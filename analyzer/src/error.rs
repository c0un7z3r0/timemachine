// SPDX-License-Identifier: BSD-2-Clause

//! Errors returned by validation and bounded file loading.

use std::{collections::TryReserveError, error::Error, fmt, io};

/// A corrupt, unsupported or unreadable incident, including allocation failure.
#[derive(Debug)]
pub enum ReadError {
    /// An operating-system or reader error, including unexpected EOF.
    Io(io::Error),
    /// Temporary files are deliberately excluded from normal analysis.
    TemporaryFile,
    /// Only regular files are supported by the path-based API.
    NotRegularFile,
    /// The observed length is outside the format's minimum/maximum bounds.
    SizeOutOfRange(u64),
    /// The version is not supported by this reader.
    UnsupportedVersion { major: u16, minor: u16 },
    /// A fixed field or metadata invariant is invalid.
    Invalid(&'static str),
    /// The observed file length differs from the validated metadata.
    LengthMismatch { expected: u64, actual: u64 },
    /// The file grew or its trailer changed while loading.
    ChangedDuringRead,
    /// Stored CRC32C differs from the computed checksum.
    ChecksumMismatch { expected: u32, actual: u32 },
    /// The declared, bounded payload could not be allocated.
    Allocation(TryReserveError),
}

impl fmt::Display for ReadError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Io(error) => write!(f, "I/O: {error}"),
            Self::TemporaryFile => f.write_str("temporary .part files are not incidents"),
            Self::NotRegularFile => f.write_str("expected a regular file"),
            Self::SizeOutOfRange(length) => write!(f, "file size {length} is outside v1 bounds"),
            Self::UnsupportedVersion { major, minor } => {
                write!(f, "unsupported format version {major}.{minor}")
            }
            Self::Invalid(reason) => write!(f, "invalid incident: {reason}"),
            Self::LengthMismatch { expected, actual } => {
                write!(f, "file length mismatch: expected {expected}, got {actual}")
            }
            Self::ChangedDuringRead => f.write_str("file length or trailer changed while reading"),
            Self::ChecksumMismatch { expected, actual } => {
                write!(f, "CRC32C mismatch: stored {expected:08x}, computed {actual:08x}")
            }
            Self::Allocation(error) => write!(f, "cannot reserve payload buffer: {error}"),
        }
    }
}

impl Error for ReadError {
    fn source(&self) -> Option<&(dyn Error + 'static)> {
        match self {
            Self::Io(error) => Some(error),
            Self::Allocation(error) => Some(error),
            _ => None,
        }
    }
}

impl From<io::Error> for ReadError {
    fn from(error: io::Error) -> Self {
        Self::Io(error)
    }
}

impl From<TryReserveError> for ReadError {
    fn from(error: TryReserveError) -> Self {
        Self::Allocation(error)
    }
}
