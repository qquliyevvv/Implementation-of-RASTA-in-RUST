//! Safety-code support for the Safety and Retransmission layer.
//
// RaSTA allows three safety-code modes:
// - no safety code (availability only, not safe communication),
// - the lower 8 bytes of MD4,
// - the full 16 bytes of MD4.
//
// The RaSTA network separation value is modeled as the MD4 initial value.
// That keeps the protocol code portable and avoids tying it to a particular
// operating system, cryptographic provider, or allocator.

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
/// Safety-code representation appended to each Safety and Retransmission PDU.
pub enum SafetyCodeMode {
    /// No safety code; suitable only where safety integrity is not required.
    None,
    /// Lower eight bytes of the MD4 digest required by the common RaSTA profile.
    Md4Low8,
    /// Complete sixteen-byte MD4 digest.
    Md4Full16,
}

#[derive(Clone, Copy, Debug)]
/// Safety-code mode and network-specific MD4 initial value.
///
/// The initial value participates in network separation and must come from
/// validated project data; it is not a secret key.
pub struct SafetyCodeConfig {
    /// Digest representation placed on the wire.
    pub mode: SafetyCodeMode,
    /// Four little-endian MD4 state words used instead of the standard IV.
    pub md4_initial_value: [u8; 16],
}

impl SafetyCodeConfig {
    /// Standard MD4 initial state serialized as little-endian words.
    pub const STANDARD_MD4_INITIAL_VALUE: [u8; 16] = [
        0x01, 0x23, 0x45, 0x67, 0x89, 0xab, 0xcd, 0xef, 0xfe, 0xdc, 0xba, 0x98, 0x76, 0x54, 0x32,
        0x10,
    ];

    /// Builds the standard eight-byte RaSTA safety-code profile with `md4_initial_value`.
    pub fn md4_low8(md4_initial_value: [u8; 16]) -> Self {
        Self {
            mode: SafetyCodeMode::Md4Low8,
            md4_initial_value,
        }
    }

    /// Returns the number of safety-code bytes appended to each PDU.
    pub fn len(&self) -> usize {
        match self.mode {
            SafetyCodeMode::None => 0,
            SafetyCodeMode::Md4Low8 => 8,
            SafetyCodeMode::Md4Full16 => 16,
        }
    }

    /// Returns `true` when the selected mode appends no safety-code bytes.
    pub fn is_empty(&self) -> bool {
        self.len() == 0
    }

    /// Calculates the configured digest over a serialized PDU without its code.
    ///
    /// The returned array always has sixteen bytes. Callers append only the
    /// prefix selected by [`Self::len`]; `None` mode returns all zeros.
    pub fn calculate(&self, pdu_without_safety_code: &[u8]) -> [u8; 16] {
        match self.mode {
            SafetyCodeMode::None => [0; 16],
            SafetyCodeMode::Md4Low8 | SafetyCodeMode::Md4Full16 => {
                let mut md4 = Md4::with_initial_value(self.md4_initial_value);
                md4.update(pdu_without_safety_code);
                md4.finalize()
            }
        }
    }
}

impl Default for SafetyCodeConfig {
    fn default() -> Self {
        Self::md4_low8(Self::STANDARD_MD4_INITIAL_VALUE)
    }
}

/// Incremental, allocation-free MD4 digest state.
///
/// This implementation exists for the RaSTA safety code and supports a
/// project-specific initial state. MD4 is not appropriate for modern general
/// cryptographic authentication.
pub struct Md4 {
    state: [u32; 4],
    buffer: [u8; 64],
    count: u64,
}

impl Default for Md4 {
    fn default() -> Self {
        Self::new()
    }
}

impl Md4 {
    /// Creates an MD4 state with the algorithm's standard initial value.
    pub fn new() -> Self {
        Self::with_state([0x67452301, 0xefcdab89, 0x98badcfe, 0x10325476])
    }

    /// Creates an MD4 state from four little-endian 32-bit state words.
    pub fn with_initial_value(initial_value: [u8; 16]) -> Self {
        let mut state = [0u32; 4];
        for (value, bytes) in state.iter_mut().zip(initial_value.chunks_exact(4)) {
            if let Ok(bytes) = <[u8; 4]>::try_from(bytes) {
                *value = u32::from_le_bytes(bytes);
            }
        }
        Self::with_state(state)
    }

    fn with_state(state: [u32; 4]) -> Self {
        Self {
            state,
            buffer: [0; 64],
            count: 0,
        }
    }

    /// Absorbs bytes into the digest state.
    ///
    /// The bit count uses wrapping arithmetic, matching MD4's modulo-`2^64`
    /// length encoding and avoiding overflow panics.
    pub fn update(&mut self, data: &[u8]) {
        for &byte in data {
            let index = (self.count >> 3) as usize & 0x3f;
            if let Some(buf_byte) = self.buffer.get_mut(index) {
                *buf_byte = byte;
            }
            self.count = self.count.wrapping_add(8);
            if index == 63 {
                self.transform_internal();
            }
        }
    }

    /// Applies MD4 padding and returns the sixteen-byte little-endian digest.
    pub fn finalize(mut self) -> [u8; 16] {
        let count_bytes = self.count.to_le_bytes();
        let index = (self.count >> 3) as usize & 0x3f;
        let pad_len = if index < 56 { 56 - index } else { 120 - index };

        let mut padding = [0u8; 120];
        if let Some(p) = padding.get_mut(0) {
            *p = 0x80;
        }

        if let Some(p_slice) = padding.get(..pad_len) {
            self.update(p_slice);
        }
        self.update(&count_bytes);

        let mut out = [0u8; 16];
        for (destination, value) in out.chunks_exact_mut(4).zip(self.state) {
            destination.copy_from_slice(&value.to_le_bytes());
        }
        out
    }

    fn transform_internal(&mut self) {
        let mut x = [0u32; 16];
        for (xi, chunk) in x.iter_mut().zip(self.buffer.chunks_exact(4)) {
            if let Ok(bytes) = <[u8; 4]>::try_from(chunk) {
                *xi = u32::from_le_bytes(bytes);
            }
        }

        let [mut a, mut b, mut c, mut d] = self.state;

        #[inline]
        fn f(x: u32, y: u32, z: u32) -> u32 {
            (x & y) | (!x & z)
        }
        #[inline]
        fn g(x: u32, y: u32, z: u32) -> u32 {
            (x & y) | (x & z) | (y & z)
        }
        #[inline]
        fn h(x: u32, y: u32, z: u32) -> u32 {
            x ^ y ^ z
        }
        #[inline]
        fn rot(x: u32, s: u32) -> u32 {
            x.rotate_left(s)
        }
        #[inline]
        fn word(words: &[u32; 16], index: usize) -> u32 {
            match words.get(index) {
                Some(value) => *value,
                None => 0,
            }
        }
        #[inline]
        fn permuted_word(words: &[u32; 16], permutation: &[usize; 16], index: usize) -> u32 {
            match permutation
                .get(index)
                .and_then(|word_index| words.get(*word_index))
            {
                Some(value) => *value,
                None => 0,
            }
        }

        // Round 1
        for i in 0..4 {
            a = rot(a.wrapping_add(f(b, c, d)).wrapping_add(word(&x, i * 4)), 3);
            d = rot(
                d.wrapping_add(f(a, b, c)).wrapping_add(word(&x, i * 4 + 1)),
                7,
            );
            c = rot(
                c.wrapping_add(f(d, a, b)).wrapping_add(word(&x, i * 4 + 2)),
                11,
            );
            b = rot(
                b.wrapping_add(f(c, d, a)).wrapping_add(word(&x, i * 4 + 3)),
                19,
            );
        }

        // Round 2
        for i in 0..4 {
            a = rot(
                a.wrapping_add(g(b, c, d))
                    .wrapping_add(word(&x, i))
                    .wrapping_add(0x5a827999),
                3,
            );
            d = rot(
                d.wrapping_add(g(a, b, c))
                    .wrapping_add(word(&x, i + 4))
                    .wrapping_add(0x5a827999),
                5,
            );
            c = rot(
                c.wrapping_add(g(d, a, b))
                    .wrapping_add(word(&x, i + 8))
                    .wrapping_add(0x5a827999),
                9,
            );
            b = rot(
                b.wrapping_add(g(c, d, a))
                    .wrapping_add(word(&x, i + 12))
                    .wrapping_add(0x5a827999),
                13,
            );
        }

        // Round 3
        let indices: [usize; 16] = [0, 8, 4, 12, 2, 10, 6, 14, 1, 9, 5, 13, 3, 11, 7, 15];
        for i in 0..4 {
            a = rot(
                a.wrapping_add(h(b, c, d))
                    .wrapping_add(permuted_word(&x, &indices, i * 4))
                    .wrapping_add(0x6ed9eba1),
                3,
            );
            d = rot(
                d.wrapping_add(h(a, b, c))
                    .wrapping_add(permuted_word(&x, &indices, i * 4 + 1))
                    .wrapping_add(0x6ed9eba1),
                9,
            );
            c = rot(
                c.wrapping_add(h(d, a, b))
                    .wrapping_add(permuted_word(&x, &indices, i * 4 + 2))
                    .wrapping_add(0x6ed9eba1),
                11,
            );
            b = rot(
                b.wrapping_add(h(c, d, a))
                    .wrapping_add(permuted_word(&x, &indices, i * 4 + 3))
                    .wrapping_add(0x6ed9eba1),
                15,
            );
        }

        for (state, delta) in self.state.iter_mut().zip([a, b, c, d]) {
            *state = state.wrapping_add(delta);
        }
    }
}

#[cfg(test)]
mod tests {
    use super::Md4;

    #[test]
    fn md4_bit_count_wraps_without_panicking() {
        let mut md4 = Md4::new();
        md4.count = u64::MAX - 7;

        md4.update(&[0]);

        assert_eq!(md4.count, 0);
    }
}
