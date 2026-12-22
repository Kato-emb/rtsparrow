//! Reading and writing of the wire format, in network byte order.
//!
//! Alignment is not checked.

/// Why reading failed.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum DecodeError {
    /// Fewer octets are left than the read needs.
    UnexpectedEnd,
    /// Octets are left after a value that must fill the input.
    TrailingBytes,
}

/// Why writing failed.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum EncodeError {
    /// Less room is left than the write needs.
    BufferTooSmall,
}

/// A cursor that reads from a slice. A failed read does not move it.
#[derive(Debug, Clone)]
pub(crate) struct Reader<'a> {
    buf: &'a [u8],
    pos: usize,
}

#[expect(
    clippy::disallowed_methods,
    reason = "the one place that converts octets to integers"
)]
impl<'a> Reader<'a> {
    pub(crate) const fn new(buf: &'a [u8]) -> Self {
        Self { buf, pos: 0 }
    }

    pub(crate) fn read_u8(&mut self) -> Result<u8, DecodeError> {
        self.read_array().copied().map(u8::from_be_bytes)
    }

    pub(crate) fn read_u16(&mut self) -> Result<u16, DecodeError> {
        self.read_array().copied().map(u16::from_be_bytes)
    }

    pub(crate) fn read_u32(&mut self) -> Result<u32, DecodeError> {
        self.read_array().copied().map(u32::from_be_bytes)
    }

    pub(crate) fn read_array<const N: usize>(&mut self) -> Result<&'a [u8; N], DecodeError> {
        // No alignment check: `pos` counts from the start of the slice given to
        // `new`, not of the packet. The structures of RFC 3550 are all naturally
        // aligned by the order of their fields, so a check would never fail.
        let array = self
            .as_slice()
            .first_chunk()
            .ok_or(DecodeError::UnexpectedEnd)?;
        self.pos = self.pos.saturating_add(N);
        Ok(array)
    }

    pub(crate) fn read_slice(&mut self, len: usize) -> Result<&'a [u8], DecodeError> {
        let slice = self
            .as_slice()
            .get(..len)
            .ok_or(DecodeError::UnexpectedEnd)?;
        self.pos = self.pos.saturating_add(len);
        Ok(slice)
    }

    pub(crate) const fn remaining(&self) -> usize {
        self.buf.len().saturating_sub(self.pos)
    }

    /// The number of octets read.
    pub(crate) const fn position(&self) -> usize {
        self.pos
    }

    /// The octets not yet read.
    pub(crate) fn as_slice(&self) -> &'a [u8] {
        // Not `expect`, although `pos` never exceeds the length: if that broke,
        // input from the network could panic the caller.
        self.buf.get(self.pos..).unwrap_or(&[])
    }
}

/// A cursor that writes to a slice. A failed write neither moves it nor changes
/// the buffer.
#[derive(Debug)]
pub(crate) struct Writer<'a> {
    buf: &'a mut [u8],
    pos: usize,
}

#[expect(
    clippy::disallowed_methods,
    reason = "the one place that converts integers to octets"
)]
impl<'a> Writer<'a> {
    pub(crate) const fn new(buf: &'a mut [u8]) -> Self {
        Self { buf, pos: 0 }
    }

    pub(crate) fn write_u8(&mut self, value: u8) -> Result<(), EncodeError> {
        self.write_slice(&value.to_be_bytes())
    }

    pub(crate) fn write_u16(&mut self, value: u16) -> Result<(), EncodeError> {
        self.write_slice(&value.to_be_bytes())
    }

    pub(crate) fn write_u32(&mut self, value: u32) -> Result<(), EncodeError> {
        self.write_slice(&value.to_be_bytes())
    }

    /// The octets not yet written.
    fn as_mut_slice(&mut self) -> &mut [u8] {
        self.buf.get_mut(self.pos..).unwrap_or(&mut [])
    }

    pub(crate) fn write_slice(&mut self, slice: &[u8]) -> Result<(), EncodeError> {
        self.as_mut_slice()
            .get_mut(..slice.len())
            .ok_or(EncodeError::BufferTooSmall)?
            .copy_from_slice(slice);
        self.pos = self.pos.saturating_add(slice.len());
        Ok(())
    }

    pub(crate) fn write_zeros(&mut self, len: usize) -> Result<(), EncodeError> {
        self.as_mut_slice()
            .get_mut(..len)
            .ok_or(EncodeError::BufferTooSmall)?
            .fill(0);
        self.pos = self.pos.saturating_add(len);
        Ok(())
    }

    pub(crate) const fn position(&self) -> usize {
        self.pos
    }
}

/// A value read from the wire format.
pub(crate) trait Decode<'a>: Sized {
    type Error: From<DecodeError>;

    fn decode(r: &mut Reader<'a>) -> Result<Self, Self::Error>;

    /// Reads a value from the start of `bytes` and returns the octets after it.
    fn decode_prefix(bytes: &'a [u8]) -> Result<(Self, &'a [u8]), Self::Error> {
        let mut r = Reader::new(bytes);
        let this = Self::decode(&mut r)?;
        Ok((this, r.as_slice()))
    }

    /// Reads a value that must fill `bytes`.
    fn from_bytes(bytes: &'a [u8]) -> Result<Self, Self::Error> {
        let (this, rest) = Self::decode_prefix(bytes)?;
        if rest.is_empty() {
            Ok(this)
        } else {
            Err(DecodeError::TrailingBytes.into())
        }
    }
}

/// A value written to the wire format.
pub(crate) trait Encode {
    type Error: From<EncodeError>;

    /// The number of octets `encode` writes. A sum saturates.
    fn encoded_len(&self) -> usize;

    fn encode(&self, w: &mut Writer<'_>) -> Result<(), Self::Error>;

    /// Writes the value to the start of `buf` and returns the length written.
    fn encode_into(&self, buf: &mut [u8]) -> Result<usize, Self::Error> {
        let needed = self.encoded_len();
        if buf.len() < needed {
            return Err(EncodeError::BufferTooSmall.into());
        }
        let mut w = Writer::new(buf);
        self.encode(&mut w)?;
        debug_assert_eq!(w.position(), needed);
        Ok(w.position())
    }

    #[cfg(feature = "alloc")]
    fn to_vec(&self) -> Result<alloc::vec::Vec<u8>, Self::Error> {
        let mut v = alloc::vec![0u8; self.encoded_len()];
        let n = self.encode_into(&mut v)?;
        v.truncate(n);
        Ok(v)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn reader_reads_big_endian() {
        let mut r = Reader::new(&[1, 2, 3, 4, 5, 6, 7, 8, 9, 10, 11, 12]);
        assert_eq!(r.read_u8(), Ok(0x01));
        assert_eq!(r.read_u16(), Ok(0x0203));
        assert_eq!(r.read_u32(), Ok(0x0405_0607));
        assert_eq!(r.read_array(), Ok(&[8, 9]));
        assert_eq!(r.remaining(), 3);
        assert_eq!(r.as_slice(), [10, 11, 12]);
        assert_eq!(r.read_slice(2), Ok([10, 11].as_slice()));
        assert_eq!(r.as_slice(), [12]);
        assert_eq!(r.read_slice(1), Ok([12].as_slice()));
        assert_eq!(r.remaining(), 0);
        assert!(r.as_slice().is_empty());
    }

    #[test]
    fn failed_read_does_not_move() {
        let mut r = Reader::new(&[1, 2, 3, 4]);
        assert_eq!(r.read_u8(), Ok(1));
        assert_eq!(r.read_u32(), Err(DecodeError::UnexpectedEnd));
        assert_eq!(r.read_array::<4>(), Err(DecodeError::UnexpectedEnd));
        assert_eq!(r.read_slice(4), Err(DecodeError::UnexpectedEnd));
        assert_eq!(r.read_slice(usize::MAX), Err(DecodeError::UnexpectedEnd));
        assert_eq!(r.read_u16(), Ok(0x0203));
        assert_eq!(r.read_u16(), Err(DecodeError::UnexpectedEnd));
        assert_eq!(r.read_u8(), Ok(4));
        assert_eq!(r.read_u8(), Err(DecodeError::UnexpectedEnd));
    }

    #[test]
    fn reader_position_counts_the_octets_read() {
        let mut r = Reader::new(&[0; 10]);
        assert_eq!(r.position(), 0);
        assert_eq!(r.read_u8(), Ok(0));
        assert_eq!(r.position(), 1);
        assert_eq!(r.read_u16(), Ok(0));
        assert_eq!(r.position(), 3);
        assert_eq!(r.read_u32(), Ok(0));
        assert_eq!(r.position(), 7);
        assert_eq!(r.read_slice(2), Ok([0, 0].as_slice()));
        assert_eq!(r.position(), 9);
        assert_eq!(r.read_u16(), Err(DecodeError::UnexpectedEnd));
        assert_eq!(r.read_slice(2), Err(DecodeError::UnexpectedEnd));
        assert_eq!(r.position(), 9);
        assert_eq!(r.read_array(), Ok(&[0]));
        assert_eq!(r.position(), 10);
    }

    #[test]
    fn writer_writes_big_endian() {
        let mut buf = [0xff; 12];
        let mut w = Writer::new(&mut buf);
        assert_eq!(w.write_u8(0x01), Ok(()));
        assert_eq!(w.write_u16(0x0203), Ok(()));
        assert_eq!(w.write_u32(0x0405_0607), Ok(()));
        assert_eq!(w.write_slice(&[8, 9]), Ok(()));
        assert_eq!(w.write_zeros(2), Ok(()));
        assert_eq!(w.position(), 11);
        assert_eq!(buf, [1, 2, 3, 4, 5, 6, 7, 8, 9, 0, 0, 0xff]);
    }

    #[test]
    fn failed_write_neither_moves_nor_changes_the_buffer() {
        let mut buf = [0xff; 2];
        let mut w = Writer::new(&mut buf);
        assert_eq!(w.write_u8(1), Ok(()));
        assert_eq!(w.write_u16(0), Err(EncodeError::BufferTooSmall));
        assert_eq!(w.write_u32(0), Err(EncodeError::BufferTooSmall));
        assert_eq!(w.write_slice(&[0, 0]), Err(EncodeError::BufferTooSmall));
        assert_eq!(w.write_zeros(2), Err(EncodeError::BufferTooSmall));
        assert_eq!(w.write_zeros(usize::MAX), Err(EncodeError::BufferTooSmall));
        assert_eq!(w.position(), 1);
        assert_eq!(buf, [1, 0xff]);
    }

    #[derive(Debug, PartialEq, Eq)]
    struct Word(u16);

    impl<'a> Decode<'a> for Word {
        type Error = DecodeError;

        fn decode(r: &mut Reader<'a>) -> Result<Self, DecodeError> {
            r.read_u16().map(Self)
        }
    }

    impl Encode for Word {
        type Error = EncodeError;

        fn encoded_len(&self) -> usize {
            2
        }

        fn encode(&self, w: &mut Writer<'_>) -> Result<(), EncodeError> {
            w.write_u16(self.0)
        }
    }

    #[test]
    fn decode_prefix_returns_the_rest() {
        assert_eq!(
            Word::decode_prefix(&[1, 2, 3]),
            Ok((Word(0x0102), [3].as_slice()))
        );
        assert_eq!(Word::decode_prefix(&[1]), Err(DecodeError::UnexpectedEnd));
    }

    #[test]
    fn from_bytes_rejects_trailing_bytes() {
        assert_eq!(Word::from_bytes(&[1, 2]), Ok(Word(0x0102)));
        assert_eq!(
            Word::from_bytes(&[1, 2, 3]),
            Err(DecodeError::TrailingBytes)
        );
    }

    #[test]
    fn encode_into_returns_the_length_written() {
        let mut buf = [0xff; 3];
        assert_eq!(Word(0x0102).encode_into(&mut buf), Ok(2));
        assert_eq!(buf, [1, 2, 0xff]);

        let mut small = [0xff; 1];
        assert_eq!(
            Word(0x0102).encode_into(&mut small),
            Err(EncodeError::BufferTooSmall)
        );
        assert_eq!(small, [0xff]);
    }

    #[cfg(feature = "alloc")]
    #[test]
    fn to_vec_holds_the_encoding() {
        assert_eq!(Word(0x0102).to_vec(), Ok(alloc::vec![1, 2]));
    }
}
