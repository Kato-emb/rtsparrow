//! Reading and writing the fields of a packet. Integer fields are carried in
//! network byte order, most significant octet first (RFC 3550 §4).

use core::fmt;

/// The octets of a packet that are yet to be read, and the number already
/// read.
pub(crate) struct Reader<'a> {
    octets: &'a [u8],
    position: usize,
}

impl<'a> Reader<'a> {
    /// The reader of `octets`, from the first.
    pub(crate) fn new(octets: &'a [u8]) -> Self {
        Self {
            octets,
            position: 0,
        }
    }

    /// The next `N` octets, or an error if fewer are left.
    fn read_array<const N: usize>(&mut self) -> Result<[u8; N], UnexpectedEnd> {
        let (array, rest) = self.octets.split_first_chunk::<N>().ok_or(UnexpectedEnd {
            position: self.position,
            requested: N,
            available: self.octets.len(),
        })?;
        self.octets = rest;
        // The position counts octets of one slice, which never exceed
        // isize::MAX, so the sum never saturates.
        self.position = self.position.saturating_add(N);
        Ok(*array)
    }

    /// The next octet, or an error if none is left.
    pub(crate) fn read_u8(&mut self) -> Result<u8, UnexpectedEnd> {
        self.read_array().map(u8::from_be_bytes)
    }

    /// The next 16-bit integer field, or an error if fewer than two octets
    /// are left.
    pub(crate) fn read_u16(&mut self) -> Result<u16, UnexpectedEnd> {
        self.read_array().map(u16::from_be_bytes)
    }

    /// The next 32-bit integer field, or an error if fewer than four octets
    /// are left.
    pub(crate) fn read_u32(&mut self) -> Result<u32, UnexpectedEnd> {
        self.read_array().map(u32::from_be_bytes)
    }

    /// The next `count` octets, or an error if fewer are left.
    pub(crate) fn read_slice(&mut self, count: usize) -> Result<&'a [u8], UnexpectedEnd> {
        let (slice, rest) = self.octets.split_at_checked(count).ok_or(UnexpectedEnd {
            position: self.position,
            requested: count,
            available: self.octets.len(),
        })?;
        self.octets = rest;
        // The position counts octets of one slice, which never exceed
        // isize::MAX, so the sum never saturates.
        self.position = self.position.saturating_add(count);
        Ok(slice)
    }

    /// The octets that are left.
    pub(crate) fn rest(self) -> &'a [u8] {
        self.octets
    }
}

/// The part of a buffer that is yet to be written, and the number of octets
/// already written.
pub(crate) struct Writer<'a> {
    buffer: &'a mut [u8],
    position: usize,
}

impl<'a> Writer<'a> {
    /// The writer of `buffer`, from its first octet.
    pub(crate) fn new(buffer: &'a mut [u8]) -> Self {
        Self {
            buffer,
            position: 0,
        }
    }

    /// Writes `N` octets, or returns an error if fewer are left.
    fn write_array<const N: usize>(&mut self, octets: [u8; N]) -> Result<(), BufferTooSmall> {
        // Taking the rest empties the buffer, so the error is built before.
        let too_small = BufferTooSmall {
            position: self.position,
            requested: N,
            available: self.buffer.len(),
        };
        let (array, rest) = core::mem::take(&mut self.buffer)
            .split_first_chunk_mut::<N>()
            .ok_or(too_small)?;
        *array = octets;
        self.buffer = rest;
        // The position counts octets of one slice, which never exceed
        // isize::MAX, so the sum never saturates.
        self.position = self.position.saturating_add(N);
        Ok(())
    }

    /// Writes an octet, or returns an error if none is left.
    pub(crate) fn write_u8(&mut self, value: u8) -> Result<(), BufferTooSmall> {
        self.write_array(value.to_be_bytes())
    }

    /// Writes a 16-bit integer field, or returns an error if fewer than two
    /// octets are left.
    pub(crate) fn write_u16(&mut self, value: u16) -> Result<(), BufferTooSmall> {
        self.write_array(value.to_be_bytes())
    }

    /// Writes a 32-bit integer field, or returns an error if fewer than four
    /// octets are left.
    pub(crate) fn write_u32(&mut self, value: u32) -> Result<(), BufferTooSmall> {
        self.write_array(value.to_be_bytes())
    }

    /// Writes `octets`, or returns an error if fewer are left.
    pub(crate) fn write_slice(&mut self, octets: &[u8]) -> Result<(), BufferTooSmall> {
        // Taking the rest empties the buffer, so the error is built before.
        let too_small = BufferTooSmall {
            position: self.position,
            requested: octets.len(),
            available: self.buffer.len(),
        };
        let (slice, rest) = core::mem::take(&mut self.buffer)
            .split_at_mut_checked(octets.len())
            .ok_or(too_small)?;
        slice.copy_from_slice(octets);
        self.buffer = rest;
        // The position counts octets of one slice, which never exceed
        // isize::MAX, so the sum never saturates.
        self.position = self.position.saturating_add(octets.len());
        Ok(())
    }
}

/// The end of the octets, reached before a field that was to be read.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub struct UnexpectedEnd {
    position: usize,
    requested: usize,
    available: usize,
}

impl UnexpectedEnd {
    /// The number of octets before the field, from the first octet.
    pub fn position(&self) -> usize {
        self.position
    }

    /// The number of octets that the field takes.
    pub fn requested(&self) -> usize {
        self.requested
    }

    /// The number of octets that were left for the field, fewer than
    /// [`UnexpectedEnd::requested`].
    pub fn available(&self) -> usize {
        self.available
    }
}

impl fmt::Display for UnexpectedEnd {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(
            formatter,
            "{} octets requested at octet {}, {} available",
            self.requested, self.position, self.available
        )
    }
}

impl core::error::Error for UnexpectedEnd {}

/// A buffer that ended before a field that was to be written into it.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub struct BufferTooSmall {
    pub(crate) position: usize,
    pub(crate) requested: usize,
    pub(crate) available: usize,
}

impl BufferTooSmall {
    /// The number of octets before the field, from the first octet of the
    /// buffer.
    pub fn position(&self) -> usize {
        self.position
    }

    /// The number of octets that the field takes.
    pub fn requested(&self) -> usize {
        self.requested
    }

    /// The number of octets that were left in the buffer for the field, fewer
    /// than [`BufferTooSmall::requested`].
    pub fn available(&self) -> usize {
        self.available
    }
}

impl fmt::Display for BufferTooSmall {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(
            formatter,
            "{} octets requested at octet {}, {} available",
            self.requested, self.position, self.available
        )
    }
}

impl core::error::Error for BufferTooSmall {}

#[cfg(test)]
mod tests {
    use super::*;

    extern crate alloc;
    use alloc::string::ToString;

    #[test]
    fn an_unexpected_end_names_the_octets_requested_where_and_those_available() {
        let error = UnexpectedEnd {
            position: 12,
            requested: 4,
            available: 2,
        };
        assert_eq!(
            error.to_string(),
            "4 octets requested at octet 12, 2 available"
        );
    }

    #[test]
    fn a_buffer_too_small_names_the_octets_requested_where_and_those_available() {
        let error = BufferTooSmall {
            position: 8,
            requested: 4,
            available: 0,
        };
        assert_eq!(
            error.to_string(),
            "4 octets requested at octet 8, 0 available"
        );
    }
}
