// SPDX-License-Identifier: BSD-2-Clause

//! Malformed-input tests with independently encoded metadata and checksum.

use std::io::Cursor;
use timemachine::{Incident, ReadError, TriggerReason, inspect_reader};

/// Reference bitwise CRC, intentionally not shared with the optimized reader.
fn crc32c(bytes: &[u8]) -> u32 {
    let mut crc = u32::MAX;
    for &byte in bytes {
        crc ^= u32::from(byte);
        for _ in 0..8 {
            crc = (crc >> 1) ^ if crc & 1 != 0 { 0x82f6_3b78 } else { 0 };
        }
    }
    !crc
}

/// Recompute the trailer checksum after mutating a structurally valid file.
fn reseal(bytes: &mut [u8]) {
    let trailer = bytes.len() - 16;
    let crc = crc32c(&bytes[..trailer]);
    bytes[trailer + 8..trailer + 12].copy_from_slice(&crc.to_le_bytes());
}

/// Write an independent minimal v1 empty incident with valid clock constraints.
fn empty() -> Vec<u8> {
    let mut bytes = vec![0; 176];
    bytes[..8].copy_from_slice(b"TMACHINC");
    bytes[8..10].copy_from_slice(&1u16.to_le_bytes());
    bytes[12..16].copy_from_slice(&160u32.to_le_bytes());
    bytes[16..20].copy_from_slice(&64u32.to_le_bytes());
    bytes[20..24].copy_from_slice(&16u32.to_le_bytes());
    bytes[24..32].copy_from_slice(&1u64.to_le_bytes());
    bytes[144..146].copy_from_slice(&1u16.to_le_bytes());
    bytes[146] = 1;
    bytes[160..168].copy_from_slice(b"TMACHEND");
    reseal(&mut bytes);
    bytes
}

/// The actual C++ writer fixture is also used as corruption-test input.
fn golden() -> Vec<u8> {
    include_bytes!("fixtures/cpp-v1.bin").to_vec()
}

/// Call the streaming API with an independently observed file size.
fn verify(bytes: &[u8]) -> Result<timemachine::Summary, ReadError> {
    inspect_reader(Cursor::new(bytes), bytes.len() as u64)
}

/// Both empty segments are legal and must produce an empty iterator.
#[test]
fn empty_incident() {
    let bytes = empty();
    let summary = verify(&bytes).unwrap();
    assert_eq!(summary.event_count(), 0);
    let incident = Incident::read_from(Cursor::new(&bytes), bytes.len() as u64).unwrap();
    assert_eq!(incident.events().len(), 0);
    assert_eq!(&summary, incident.summary());
}

/// Check structural errors even when CRC is correct.
#[test]
fn metadata_constraints() {
    for offset in [0, 12, 16, 20, 147, 144, 146] {
        let mut bytes = empty();
        bytes[offset] = 0xff;
        reseal(&mut bytes);
        assert!(matches!(verify(&bytes), Err(ReadError::Invalid(_))), "offset {offset}");
    }

    let mut bytes = empty();
    bytes[10] = 1;
    reseal(&mut bytes);
    assert!(matches!(verify(&bytes), Err(ReadError::UnsupportedVersion { .. })));

    let mut bytes = empty();
    bytes[24] = 0;
    reseal(&mut bytes);
    assert!(matches!(verify(&bytes), Err(ReadError::Invalid(_))));

    // Count cap, empty sequence misuse, bad clock relations and overflow.
    for (offset, value) in [
        (96, 1_048_577u64),
        (104, u64::MAX),
        (112, 1),
        (120, 1),
        (72, 1),
        (80, 1),
    ] {
        let mut bytes = empty();
        bytes[offset..offset + 8].copy_from_slice(&value.to_le_bytes());
        reseal(&mut bytes);
        assert!(matches!(verify(&bytes), Err(ReadError::Invalid(_))), "offset {offset}");
    }

    let mut bytes = golden();
    bytes[112..120].copy_from_slice(&u64::MAX.to_le_bytes());
    reseal(&mut bytes);
    assert!(matches!(verify(&bytes), Err(ReadError::Invalid(_))));
}

/// A valid count limit alone does not permit allocation from a short file.
#[test]
fn declared_length_mismatch() {
    let mut bytes = empty();
    bytes[96..104].copy_from_slice(&1_048_576u64.to_le_bytes());
    bytes[120..128].copy_from_slice(&1_048_576u64.to_le_bytes());
    reseal(&mut bytes);
    assert!(matches!(verify(&bytes), Err(ReadError::LengthMismatch { .. })));
}

/// Check exact length, reserved bytes and payload corruption separately.
#[test]
fn framing_and_crc() {
    let bytes = golden();
    for cut in [0, 159, 175, 176, bytes.len() - 1] {
        assert!(verify(&bytes[..cut]).is_err());
    }
    let mut extra = bytes.clone();
    extra.push(0);
    assert!(matches!(verify(&extra), Err(ReadError::LengthMismatch { .. })));

    let mut bad_crc = bytes.clone();
    bad_crc[160] ^= 1;
    assert!(matches!(verify(&bad_crc), Err(ReadError::ChecksumMismatch { .. })));

    let mut bad_magic = bytes.clone();
    let trailer = bytes.len() - 16;
    bad_magic[trailer] ^= 1;
    assert!(matches!(verify(&bad_magic), Err(ReadError::Invalid(_))));

    let mut bad_reserved = bytes.clone();
    bad_reserved[trailer + 12] = 1;
    assert!(matches!(verify(&bad_reserved), Err(ReadError::Invalid(_))));

    // Input length can change following its initial observation.
    assert!(matches!(
        inspect_reader(Cursor::new(&extra), bytes.len() as u64),
        Err(ReadError::ChangedDuringRead)
    ));
}

/// Cross the streaming buffer boundary and preserve the full u64 clock range.
#[test]
fn streaming_blocks_and_signed_delta() {
    let count = 1025u64;
    let mut bytes = empty();
    bytes.truncate(160);
    bytes[96..104].copy_from_slice(&count.to_le_bytes());
    bytes[120..128].copy_from_slice(&count.to_le_bytes());
    bytes[64..72].copy_from_slice(&u64::MAX.to_le_bytes());
    bytes.resize(160 + (count as usize) * 64, 0);
    bytes.extend_from_slice(b"TMACHEND");
    bytes.extend_from_slice(&[0; 8]);
    reseal(&mut bytes);
    let length = bytes.len() as u64;
    let info = verify(&bytes).unwrap();
    let incident = Incident::read_from(Cursor::new(bytes), length).unwrap();
    assert_eq!(&info, incident.summary());
    assert_eq!(incident.events().len(), 1025);
    assert_eq!(
        incident.events().next().unwrap().relative_ns(u64::MAX),
        -i128::from(u64::MAX)
    );
}

/// The activated OOM trigger uses the existing v1 fields, not a new disk ABI.
#[test]
fn oom_metadata() {
    let mut bytes = golden();
    bytes[128..136].copy_from_slice(&12u64.to_le_bytes());
    bytes[136..140].copy_from_slice(&4321u32.to_le_bytes());
    bytes[140..144].copy_from_slice(&4300u32.to_le_bytes());
    bytes[144..146].copy_from_slice(&2u16.to_le_bytes());
    reseal(&mut bytes);

    let summary = verify(&bytes).unwrap();
    let header = summary.header();
    assert_eq!(header.trigger_reason, TriggerReason::OutOfMemory);
    assert_eq!(header.trigger_task_start_time_ns, 12);
    assert_eq!(header.trigger_tid, 4321);
    assert_eq!(header.trigger_tgid, 4300);
}
