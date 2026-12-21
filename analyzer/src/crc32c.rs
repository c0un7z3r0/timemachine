// SPDX-License-Identifier: BSD-2-Clause

//! Streaming Castagnoli CRC32C, compatible with the C++ incident writer.

/// Reflected Castagnoli polynomial.
const POLYNOMIAL: u32 = 0x82f6_3b78;

/// Build a portable table at compile time, with no runtime allocation.
const fn make_table() -> [u32; 256] {
    let mut table = [0; 256];
    let mut index = 0;
    while index < table.len() {
        let mut crc = index as u32;
        let mut bit = 0;
        while bit < 8 {
            crc = (crc >> 1) ^ if crc & 1 != 0 { POLYNOMIAL } else { 0 };
            bit += 1;
        }
        table[index] = crc;
        index += 1;
    }
    table
}

const TABLE: [u32; 256] = make_table();

/// Extend an unfinalized CRC on any architecture.
fn update_portable(mut crc: u32, bytes: &[u8]) -> u32 {
    for &byte in bytes {
        let index = ((crc ^ u32::from(byte)) & 0xff) as usize;
        crc = (crc >> 8) ^ TABLE[index];
    }
    crc
}

/// Extend the CRC using SSE4.2 instructions on x86-64.
///
/// # Safety
///
/// The caller must establish SSE4.2 support before entering this function.
/// Byte conversion itself is safe and does not require aligned loads.
#[cfg(target_arch = "x86_64")]
#[target_feature(enable = "sse4.2")]
#[allow(unused_unsafe)] // Also support toolchains with unsafe intrinsic signatures.
unsafe fn update_hardware(crc: u32, bytes: &[u8]) -> u32 {
    use std::arch::x86_64::{_mm_crc32_u8, _mm_crc32_u64};

    let mut state = u64::from(crc);
    let mut words = bytes.chunks_exact(8);

    for word in &mut words {
        let word = u64::from_le_bytes(word.try_into().expect("exact 8-byte chunk"));

        // SAFETY: this function is entered only with SSE4.2 available.
        state = unsafe { _mm_crc32_u64(state, word) };
    }

    let mut state = state as u32;
    for &byte in words.remainder() {
        // SAFETY: same feature requirement as above.
        state = unsafe { _mm_crc32_u8(state, byte) };
    }
    state
}

/// Per-stream checksum; feature detection runs at construction, not per byte.
pub(crate) struct Crc32c {
    state: u32,
    #[cfg(target_arch = "x86_64")]
    hardware: bool,
}

impl Crc32c {
    /// Select the fastest supported backend without a global native CPU target.
    pub(crate) fn new() -> Self {
        Self {
            state: u32::MAX,
            #[cfg(target_arch = "x86_64")]
            hardware: std::is_x86_feature_detected!("sse4.2"),
        }
    }

    /// The portable implementation is explicitly selectable in backend tests.
    #[cfg(test)]
    fn portable() -> Self {
        Self {
            state: u32::MAX,
            #[cfg(target_arch = "x86_64")]
            hardware: false,
        }
    }

    /// Append the next ordered slice to the checksum.
    pub(crate) fn update(&mut self, bytes: &[u8]) {
        #[cfg(target_arch = "x86_64")]
        if self.hardware {
            // SAFETY: runtime detection in new() established SSE4.2 support.
            self.state = unsafe { update_hardware(self.state, bytes) };
            return;
        }

        self.state = update_portable(self.state, bytes);
    }

    /// Apply the final XOR without consuming the checksum.
    pub(crate) fn value(&self) -> u32 {
        self.state ^ u32::MAX
    }
}

#[cfg(test)]
mod tests {
    use super::Crc32c;

    /// A known independent check vector covers empty input and split updates.
    #[test]
    fn known_check_vector() {
        for mut crc in [Crc32c::portable(), Crc32c::new()] {
            assert_eq!(crc.value(), 0);
            crc.update(b"123");
            crc.update(b"");
            crc.update(b"456789");
            assert_eq!(crc.value(), 0xe306_9283);
        }
    }

    /// Exercise word and tail paths, including a slice at an unaligned offset.
    #[test]
    fn backend_equivalence() {
        let bytes: Vec<u8> = (0..4099).map(|i| (i * 37) as u8).collect();
        for length in [0, 1, 7, 8, 9, 15, 16, 17, 4097] {
            let input = &bytes[1..1 + length];
            let mut portable = Crc32c::portable();
            let mut automatic = Crc32c::new();
            portable.update(input);
            automatic.update(input);
            assert_eq!(portable.value(), automatic.value());
        }
    }
}
