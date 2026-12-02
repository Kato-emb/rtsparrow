//! The pseudorandom numbers of a session: xoshiro256++, seeded by the caller.

/// The xoshiro256++ generator of David Blackman and Sebastiano Vigna.
#[derive(Debug, Clone)]
pub(super) struct Xoshiro256PlusPlus {
    state: [u64; 4],
}

impl Xoshiro256PlusPlus {
    /// The generator whose state is `seed`, read as four 64-bit words in
    /// network byte order.
    pub(super) fn from_seed(seed: [u8; 32]) -> Self {
        let mut state = [0; 4];
        for (word, octets) in state.iter_mut().zip(seed.chunks_exact(8)) {
            // `chunks_exact(8)` of 32 octets yields only chunks of 8.
            *word = u64::from_be_bytes(octets.try_into().unwrap_or_default());
        }
        Self { state }
    }

    /// The next 64 bits.
    pub(super) fn next_u64(&mut self) -> u64 {
        let [first, second, third, fourth] = self.state;
        let result = first
            .wrapping_add(fourth)
            .rotate_left(23)
            .wrapping_add(first);
        let shifted = second << 17;
        let third = third ^ first;
        let fourth = fourth ^ second;
        let second = second ^ third;
        let first = first ^ fourth;
        self.state = [first, second, third ^ shifted, fourth.rotate_left(45)];
        result
    }

    /// The upper 32 bits of the next 64.
    pub(super) fn next_u32(&mut self) -> u32 {
        let [high @ .., _, _, _, _] = self.next_u64().to_be_bytes();
        u32::from_be_bytes(high)
    }
}

#[cfg(test)]
mod tests {
    use alloc::vec::Vec;

    use super::*;

    #[test]
    fn the_outputs_are_those_of_the_reference_implementation() {
        // Output of the reference implementation in C; see
        // tests/fixtures/xoshiro/README.md.
        let mut seed = [0; 32];
        for (octet, value) in seed.iter_mut().zip(1..) {
            *octet = value;
        }
        let mut generator = Xoshiro256PlusPlus::from_seed(seed);
        let outputs: Vec<u64> = (0..6).map(|_| generator.next_u64()).collect();
        assert_eq!(outputs, REFERENCE);
    }

    const REFERENCE: [u64; 6] = [
        0x1113_1517_1913_1517,
        0x9c1d_9f20_b21f_a342,
        0xc0d4_a0f1_18d0_e160,
        0x1879_eace_d913_65cf,
        0xb927_d06f_f624_8b86,
        0xeaa3_6dee_a9c8_90be,
    ];
}
