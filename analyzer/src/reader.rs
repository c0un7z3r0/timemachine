// SPDX-License-Identifier: BSD-2-Clause

//! Common validation pipeline for streaming inspection and owned event access.

use crate::crc32c::Crc32c;
use crate::format::{
    HEADER_SIZE, MAX_FILE_SIZE, MIN_FILE_SIZE, RECORD_SIZE, TRAILER_SIZE, decode_trailer,
};
use crate::{EventRef, Header, ReadError, Segment};
use std::ffi::OsStr;
use std::fs::{File, OpenOptions};
use std::io::{self, Read, Seek, SeekFrom};
use std::path::Path;

/// The streaming path uses constant memory regardless of incident size.
const BUFFER_SIZE: usize = 64 * 1024;

/// Metadata from a fully validated file, without retaining its payload.
#[derive(Debug, PartialEq, Eq)]
pub struct Summary {
    header: Header,
    checksum: u32,
    file_size: u64,
}

impl Summary {
    /// Borrow the decoded and validated header.
    pub fn header(&self) -> &Header {
        &self.header
    }

    /// Verified CRC32C over the original framing and payload.
    pub fn checksum(&self) -> u32 {
        self.checksum
    }

    /// Exact validated length, including framing.
    pub fn file_size(&self) -> u64 {
        self.file_size
    }

    /// Total number of retained events; both counts were bounded at validation.
    pub fn event_count(&self) -> u64 {
        self.header.pre_event_count + self.header.post_event_count
    }

    /// Payload size without header or trailer.
    pub fn payload_bytes(&self) -> u64 {
        self.event_count() * RECORD_SIZE as u64
    }
}

/// A verified incident with one owned, immutable payload buffer.
///
/// Event references borrow this buffer. No additional read of the source file
/// is needed to decode an event after verification.
#[derive(Debug)]
pub struct Incident {
    summary: Summary,
    payload: Vec<u8>,
}

impl Incident {
    /// Open a published regular file and retain its verified payload.
    ///
    /// Allocation is bounded by the v1 maximum of 128 MiB. The caller should
    /// keep the file immutable throughout verification.
    pub fn open(path: impl AsRef<Path>) -> Result<Self, ReadError> {
        let (file, length) = open_file(path.as_ref())?;
        Self::read_from(file, length)
    }

    /// Decode from a seekable input with its observed complete length.
    ///
    /// The reader must refer to the same immutable bytes across seeks.
    pub fn read_from(reader: impl Read + Seek, length: u64) -> Result<Self, ReadError> {
        let (summary, payload) = read_validated(reader, length, true)?;
        Ok(Self { summary, payload })
    }

    /// Expose the same validated metadata available through inspect().
    pub fn summary(&self) -> &Summary {
        &self.summary
    }

    /// Borrow a record by its zero-based payload index, independent of sequence.
    ///
    /// The checked range is constant-time and does not allocate or copy bytes.
    /// Reconstruction can order indices without modifying the verified payload.
    pub fn event_at(&self, index: usize) -> Option<EventRef<'_>> {
        let start = index.checked_mul(RECORD_SIZE)?;
        let end = start.checked_add(RECORD_SIZE)?;
        let bytes = self.payload.get(start..end)?;
        Some(self.event_ref(index, bytes))
    }

    /// Iterate in ingestion order, borrowing records without allocation.
    pub fn events(&self) -> impl ExactSizeIterator<Item = EventRef<'_>> + '_ {
        self.payload
            .chunks_exact(RECORD_SIZE)
            .enumerate()
            .map(move |(index, bytes)| self.event_ref(index, bytes))
    }

    /// Derive the original sequence and ingestion segment for a proven record.
    fn event_ref<'a>(&'a self, index: usize, bytes: &'a [u8]) -> EventRef<'a> {
        let header = self.summary.header();
        let index = index as u64;
        let segment = if index < header.pre_event_count {
            Segment::Pre
        } else {
            Segment::Post
        };
        // Header validation proved first_sequence + event_count fits u64.
        EventRef::new(
            header.first_sequence + index,
            segment,
            bytes.try_into().expect("exact record"),
        )
    }
}

/// Verify a regular file with a fixed-size buffer and return metadata only.
pub fn inspect(path: impl AsRef<Path>) -> Result<Summary, ReadError> {
    let (file, length) = open_file(path.as_ref())?;
    inspect_reader(file, length)
}

/// Streaming verification for arbitrary seekable input, including test fixtures.
pub fn inspect_reader(reader: impl Read + Seek, length: u64) -> Result<Summary, ReadError> {
    let (summary, _) = read_validated(reader, length, false)?;
    Ok(summary)
}

/// Validate the opened object rather than trusting pre-open path metadata.
fn open_file(path: &Path) -> Result<(File, u64), ReadError> {
    if path.extension() == Some(OsStr::new("part")) {
        return Err(ReadError::TemporaryFile);
    }

    let mut options = OpenOptions::new();
    options.read(true);
    // On the supported Linux x86-64 platform O_NONBLOCK prevents waiting on
    // a FIFO before fstat can reject it. It has no effect on regular-file I/O.
    #[cfg(all(target_os = "linux", target_arch = "x86_64"))]
    {
        use std::os::unix::fs::OpenOptionsExt;
        const O_NONBLOCK: i32 = 0o4000;
        options.custom_flags(O_NONBLOCK);
    }
    let file = options.open(path)?;
    let metadata = file.metadata()?;
    if !metadata.is_file() {
        return Err(ReadError::NotRegularFile);
    }
    Ok((file, metadata.len()))
}

/// Shared validation: cheap structural checks first, then a single CRC pass.
///
/// Trailer is checked before allocation and again after reading payload. This
/// detects some concurrent modifications, not an atomic filesystem snapshot.
fn read_validated(
    mut reader: impl Read + Seek,
    length: u64,
    retain: bool,
) -> Result<(Summary, Vec<u8>), ReadError> {
    if !(MIN_FILE_SIZE..=MAX_FILE_SIZE).contains(&length) {
        return Err(ReadError::SizeOutOfRange(length));
    }

    reader.seek(SeekFrom::Start(0))?;
    let mut header_bytes = [0; HEADER_SIZE];
    reader.read_exact(&mut header_bytes)?;
    let header = Header::decode(&header_bytes)?;

    let payload_size = header.payload_size()?;
    let expected = MIN_FILE_SIZE
        .checked_add(payload_size)
        .ok_or(ReadError::Invalid("file size overflow"))?;
    if expected != length {
        return Err(ReadError::LengthMismatch { expected, actual: length });
    }

    // Framing and declared size are now consistent and bounded.
    reader.seek(SeekFrom::Start(length - TRAILER_SIZE as u64))?;
    let mut trailer = [0; TRAILER_SIZE];
    reader.read_exact(&mut trailer)?;
    let checksum = decode_trailer(&trailer)?;

    reader.seek(SeekFrom::Start(HEADER_SIZE as u64))?;
    let mut crc = Crc32c::new();
    crc.update(&header_bytes);

    let mut payload = Vec::new();
    if retain {
        let size = usize::try_from(payload_size)
            .map_err(|_| ReadError::SizeOutOfRange(length))?;
        payload.try_reserve_exact(size)?;
        // Safe initialized storage; no native struct casts or uninitialized
        // buffer contracts. The zero-fill is a cold-path cost of owned loading.
        payload.resize(size, 0);
        reader.read_exact(&mut payload)?;
        crc.update(&payload);
    } else {
        update_streaming(&mut reader, payload_size, &mut crc)?;
    }

    let mut observed_trailer = [0; TRAILER_SIZE];
    reader.read_exact(&mut observed_trailer)?;
    if observed_trailer != trailer || !at_eof(&mut reader)? {
        return Err(ReadError::ChangedDuringRead);
    }

    let actual = crc.value();
    if actual != checksum {
        return Err(ReadError::ChecksumMismatch { expected: checksum, actual });
    }

    Ok((Summary { header, checksum, file_size: length }, payload))
}

/// Stream large payloads in bounded blocks; CRC covers the precise wire bytes.
fn update_streaming(
    reader: &mut impl Read,
    mut remaining: u64,
    crc: &mut Crc32c,
) -> Result<(), ReadError> {
    let mut buffer = [0; BUFFER_SIZE];
    while remaining != 0 {
        let size = remaining.min(BUFFER_SIZE as u64) as usize;
        reader.read_exact(&mut buffer[..size])?;
        crc.update(&buffer[..size]);
        remaining -= size as u64;
    }
    Ok(())
}

/// Reject extra bytes even if the source grew after its initial length check.
fn at_eof(reader: &mut impl Read) -> io::Result<bool> {
    let mut byte = [0];
    loop {
        match reader.read(&mut byte) {
            Ok(count) => return Ok(count == 0),
            Err(error) if error.kind() == io::ErrorKind::Interrupted => continue,
            Err(error) => return Err(error),
        }
    }
}
