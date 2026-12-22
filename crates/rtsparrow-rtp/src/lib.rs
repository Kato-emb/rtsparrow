//! RTP and RTCP (RFC 3550).

#![no_std]

extern crate std;

/// Each item breaks one CI job. Not to be merged.
#[must_use]
pub const fn msrv(value: u8) -> bool {
    value.is_multiple_of(2)
}

/// Clippy.
#[must_use]
pub fn clippy(value: Option<u8>) -> u8 {
    value.unwrap()
}

#[cfg(test)]
mod tests {
    #[test]
    fn fails() {
        assert_eq!(1,   2);
    }
}
