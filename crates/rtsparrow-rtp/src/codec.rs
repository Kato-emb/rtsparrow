//! Reading and writing the fields of a packet. Integer fields are carried in
//! network byte order, most significant octet first (RFC 3550 §4).

use core::fmt;

/// The octets of a packet that are yet to be read.
pub(crate) struct Reader<'a>(&'a [u8]);

impl<'a> Reader<'a> {
    /// The reader of `octets`, from the first.
    pub(crate) fn new(octets: &'a [u8]) -> Self {
        Self(octets)
    }

    /// The next `N` octets, or `None` if fewer are left.
    fn read_array<const N: usize>(&mut self) -> Option<[u8; N]> {
        let (array, rest) = self.0.split_first_chunk::<N>()?;
        self.0 = rest;
        Some(*array)
    }

    /// The next octet, or `None` if none is left.
    pub(crate) fn read_u8(&mut self) -> Option<u8> {
        self.read_array().map(u8::from_be_bytes)
    }

    /// The next 16-bit integer field, or `None` if fewer than two octets are
    /// left.
    pub(crate) fn read_u16(&mut self) -> Option<u16> {
        self.read_array().map(u16::from_be_bytes)
    }

    /// The next 32-bit integer field, or `None` if fewer than four octets are
    /// left.
    pub(crate) fn read_u32(&mut self) -> Option<u32> {
        self.read_array().map(u32::from_be_bytes)
    }

    /// The next `count` octets, or `None` if fewer are left.
    pub(crate) fn read_slice(&mut self, count: usize) -> Option<&'a [u8]> {
        let (slice, rest) = self.0.split_at_checked(count)?;
        self.0 = rest;
        Some(slice)
    }

    /// The octets that are left.
    pub(crate) fn rest(self) -> &'a [u8] {
        self.0
    }
}

/// The part of a buffer that is yet to be written.
pub(crate) struct Writer<'a>(&'a mut [u8]);

impl<'a> Writer<'a> {
    /// The writer of `output`, from its first octet.
    pub(crate) fn new(output: &'a mut [u8]) -> Self {
        Self(output)
    }

    /// Writes `N` octets, or returns `None` if fewer are left.
    fn write_array<const N: usize>(&mut self, octets: [u8; N]) -> Option<()> {
        let (array, rest) = core::mem::take(&mut self.0).split_first_chunk_mut::<N>()?;
        *array = octets;
        self.0 = rest;
        Some(())
    }

    /// Writes an octet, or returns `None` if none is left.
    pub(crate) fn write_u8(&mut self, value: u8) -> Option<()> {
        self.write_array(value.to_be_bytes())
    }

    /// Writes a 16-bit integer field, or returns `None` if fewer than two
    /// octets are left.
    pub(crate) fn write_u16(&mut self, value: u16) -> Option<()> {
        self.write_array(value.to_be_bytes())
    }

    /// Writes a 32-bit integer field, or returns `None` if fewer than four
    /// octets are left.
    pub(crate) fn write_u32(&mut self, value: u32) -> Option<()> {
        self.write_array(value.to_be_bytes())
    }

    /// Writes `octets`, or returns `None` if fewer are left.
    pub(crate) fn write_slice(&mut self, octets: &[u8]) -> Option<()> {
        let (slice, rest) = core::mem::take(&mut self.0).split_at_mut_checked(octets.len())?;
        slice.copy_from_slice(octets);
        self.0 = rest;
        Some(())
    }
}

/// A buffer too short for what was to be written into it.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub struct OutputTooShort {
    pub(crate) needed: usize,
    pub(crate) available: usize,
}

impl OutputTooShort {
    /// The number of octets that were to be written.
    pub fn needed(&self) -> usize {
        self.needed
    }

    /// The length of the buffer that was given.
    pub fn available(&self) -> usize {
        self.available
    }
}

impl fmt::Display for OutputTooShort {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(
            formatter,
            "output of {} octets is too short for {} octets",
            self.available, self.needed
        )
    }
}

impl core::error::Error for OutputTooShort {}

#[cfg(test)]
mod tests {
    use super::*;

    extern crate alloc;
    use alloc::string::ToString;

    #[test]
    fn a_short_output_names_its_length_and_the_octets_to_write() {
        let error = OutputTooShort {
            needed: 172,
            available: 8,
        };
        assert_eq!(
            (error.needed(), error.available(), error.to_string()),
            (
                172,
                8,
                "output of 8 octets is too short for 172 octets".to_string()
            )
        );
    }
}
