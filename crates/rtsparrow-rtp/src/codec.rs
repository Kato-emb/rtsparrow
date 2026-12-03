//! Reading and writing the fields of a packet. Integer fields are carried in
//! network byte order, most significant octet first (RFC 3550 §4).

use core::fmt;

/// The octets of a packet, and how many of them were read.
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
        let end = self
            .position
            .checked_add(N)
            .ok_or_else(|| self.unexpected_end(N))?;
        let array = *self
            .octets
            .get(self.position..end)
            .and_then(<[u8]>::first_chunk::<N>)
            .ok_or_else(|| self.unexpected_end(N))?;
        self.position = end;
        Ok(array)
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
        let end = self
            .position
            .checked_add(count)
            .ok_or_else(|| self.unexpected_end(count))?;
        let slice = self
            .octets
            .get(self.position..end)
            .ok_or_else(|| self.unexpected_end(count))?;
        self.position = end;
        Ok(slice)
    }

    /// The octets not yet read.
    pub(crate) fn rest(self) -> &'a [u8] {
        self.unread()
    }

    /// The octets after the position.
    fn unread(&self) -> &'a [u8] {
        #[expect(
            clippy::indexing_slicing,
            reason = "the position only moves to the end of octets that were read, so it never passes the end"
        )]
        &self.octets[self.position..]
    }

    /// The end of the octets, reached before a field of `requested` octets at
    /// the position.
    fn unexpected_end(&self, requested: usize) -> UnexpectedEnd {
        UnexpectedEnd {
            position: self.position,
            requested,
            available: self.unread().len(),
        }
    }
}

/// A buffer, and how many of its octets were written.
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
        self.write_slice(&octets)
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
        let end = self
            .position
            .checked_add(octets.len())
            .ok_or(BufferTooSmall)?;
        self.buffer
            .get_mut(self.position..end)
            .ok_or(BufferTooSmall)?
            .copy_from_slice(octets);
        self.position = end;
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
            "unexpected end at octet {}, requested {}, available {}",
            self.position, self.requested, self.available
        )
    }
}

impl core::error::Error for UnexpectedEnd {}

/// A buffer too small for what was to be written into it.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
#[non_exhaustive]
pub struct BufferTooSmall;

impl fmt::Display for BufferTooSmall {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter.write_str("buffer too small")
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
            "unexpected end at octet 12, requested 4, available 2"
        );
    }

    #[test]
    fn a_buffer_too_small_says_so() {
        assert_eq!(BufferTooSmall.to_string(), "buffer too small");
    }

    #[test]
    fn the_rest_is_the_octets_after_those_read_and_empty_once_all_are_read() {
        let octets = [1, 2, 3, 4, 5, 6, 7, 8];
        let mut reader = Reader::new(&octets);
        let fields = (reader.read_u8(), reader.read_u16(), reader.read_slice(1));
        assert_eq!(
            (fields, reader.rest()),
            (
                (Ok(1), Ok(0x0203), Ok([4].as_slice())),
                [5, 6, 7, 8].as_slice()
            )
        );

        let mut reader = Reader::new(&octets);
        let fields = (reader.read_u32(), reader.read_u32());
        assert_eq!(
            (fields, reader.rest()),
            ((Ok(0x0102_0304), Ok(0x0506_0708)), [].as_slice())
        );
    }

    #[test]
    fn a_writer_writes_the_fields_in_order_from_the_first_octet_and_leaves_the_octets_after_them() {
        let mut buffer = [0xee; 12];
        let mut writer = Writer::new(&mut buffer);
        let results = [
            writer.write_u8(1),
            writer.write_u16(0x0203),
            writer.write_u32(0x0405_0607),
            writer.write_slice(&[8, 9]),
        ];
        assert_eq!(
            (results, buffer),
            ([Ok(()); 4], [1, 2, 3, 4, 5, 6, 7, 8, 9, 0xee, 0xee, 0xee])
        );
    }
}
