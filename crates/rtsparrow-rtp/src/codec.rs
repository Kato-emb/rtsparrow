//! The rules of RFC 3550 §4 for the octets of an RTP or RTCP packet:
//! integer fields carried most significant octet first, aligned to their
//! natural length, and padding octets of value zero.
//!
//! The 16-bit and 32-bit integer fields that pass through this module lie at
//! a multiple of their length from the first octet that the reader or the
//! writer was made with. That octet lies at a 32-bit boundary of the packet
//! wherever such a field is read or written, or a 32-bit boundary is found.
//! The padding octets written through this module are zero; the reader skips
//! padding up to the next 32-bit boundary without looking at its values. The
//! other operations move octets that no rule of RFC 3550 §4 governs: an 8-bit
//! field, and octets that another part interprets.

/// Panics unless an integer field of `N` octets at `position` is aligned to
/// its natural length.
fn assert_aligned<const N: usize>(position: usize) {
    #[expect(
        clippy::expect_used,
        reason = "the format of each part reads and writes its fields in the order RFC 3550 \
                  gives them from the first octet of the packet, where every 16-bit and 32-bit \
                  field lies at a multiple of its length"
    )]
    position
        .checked_rem(N)
        .filter(|remainder| *remainder == 0)
        .expect("an integer field should lie at a multiple of its length from the first octet");
}

/// The least multiple of four octets that is not less than `position`: the
/// next 32-bit boundary, or `None` if a `usize` does not hold it.
pub(crate) fn next_32_bit_boundary(position: usize) -> Option<usize> {
    position.checked_next_multiple_of(size_of::<u32>())
}

/// The octets of a packet, or of a part of it, read from the first.
pub(crate) struct Reader<'a> {
    octets: &'a [u8],
    position: usize,
}

impl<'a> Reader<'a> {
    /// The reader of `octets`, the first of which lies at a 32-bit boundary
    /// of the packet if a 16-bit or 32-bit field is read, or a 32-bit boundary
    /// is found, with the reader.
    pub(crate) fn new(octets: &'a [u8]) -> Self {
        Self {
            octets,
            position: 0,
        }
    }

    /// The next `N` octets, an integer field aligned to its natural length,
    /// or `None` if fewer are left.
    fn read_aligned<const N: usize>(&mut self) -> Option<[u8; N]> {
        assert_aligned::<N>(self.position);
        let octets = self.read_slice(N)?;
        #[expect(
            clippy::expect_used,
            reason = "read_slice returns exactly the octets requested"
        )]
        let array = *octets
            .first_chunk::<N>()
            .expect("the octets read should be as many as requested");
        Some(array)
    }

    /// The next 16-bit integer field, or `None` if fewer than two octets are
    /// left.
    ///
    /// The field lies at a multiple of two octets from the first octet of the
    /// packet; elsewhere, this panics.
    pub(crate) fn read_u16(&mut self) -> Option<u16> {
        self.read_aligned().map(u16::from_be_bytes)
    }

    /// The next 32-bit integer field, or `None` if fewer than four octets are
    /// left.
    ///
    /// The field lies at a multiple of four octets from the first octet of the
    /// packet; elsewhere, this panics.
    pub(crate) fn read_u32(&mut self) -> Option<u32> {
        self.read_aligned().map(u32::from_be_bytes)
    }

    /// The next octet, or `None` if none is left.
    pub(crate) fn read_u8(&mut self) -> Option<u8> {
        let octets = self.read_slice(1)?;
        #[expect(
            clippy::expect_used,
            reason = "read_slice returns exactly the octets requested"
        )]
        let &octet = octets
            .first()
            .expect("the octets read should be as many as requested");
        Some(octet)
    }

    /// The next `count` octets, or `None` if fewer are left.
    pub(crate) fn read_slice(&mut self, count: usize) -> Option<&'a [u8]> {
        let end = self.position.checked_add(count)?;
        let slice = self.octets.get(self.position..end)?;
        self.position = end;
        Some(slice)
    }

    /// The number of octets read, from the first octet the reader was made
    /// with.
    pub(crate) fn position(&self) -> usize {
        self.position
    }

    /// The position of the next 32-bit boundary: the least multiple of four
    /// octets from the first octet that is not before the octets read.
    pub(crate) fn next_32_bit_boundary(&self) -> usize {
        #[expect(
            clippy::expect_used,
            reason = "the position is at most the length of a slice, of at most isize::MAX \
                      octets, so the next multiple of four fits a usize"
        )]
        let boundary = next_32_bit_boundary(self.position)
            .expect("the next 32-bit boundary should fit a usize");
        boundary
    }

    /// Skips the octets up to [`Reader::next_32_bit_boundary`] without
    /// looking at their values, or returns `None`, and does not move, if fewer
    /// are left.
    pub(crate) fn skip_to_32_bit_boundary(&mut self) -> Option<()> {
        #[expect(
            clippy::expect_used,
            reason = "next_32_bit_boundary is not before the position"
        )]
        let count = self
            .next_32_bit_boundary()
            .checked_sub(self.position)
            .expect("the next 32-bit boundary should not be before the position");
        self.read_slice(count).map(|_| ())
    }

    /// The octets not yet read.
    pub(crate) fn rest(self) -> &'a [u8] {
        #[expect(
            clippy::indexing_slicing,
            reason = "the position only moves to the end of octets that were read, so it never passes the end"
        )]
        &self.octets[self.position..]
    }
}

/// A buffer for the octets of a packet, or of a part of it, written from the
/// first.
///
/// The buffer holds every octet written: the caller checks its length first,
/// and a write past its end panics.
pub(crate) struct Writer<'a> {
    buffer: &'a mut [u8],
    position: usize,
}

impl<'a> Writer<'a> {
    /// The writer of `buffer`, from its first octet, which lies at a 32-bit
    /// boundary of the packet if a 16-bit or 32-bit field is written, or a
    /// 32-bit boundary is found, with the writer.
    pub(crate) fn new(buffer: &'a mut [u8]) -> Self {
        Self {
            buffer,
            position: 0,
        }
    }

    /// The next `count` octets of the buffer, which are then written.
    #[expect(
        clippy::expect_used,
        reason = "the caller checks that the buffer holds every octet written, which the doc of \
                  Writer requires"
    )]
    fn next_octets(&mut self, count: usize) -> &mut [u8] {
        let end = self
            .position
            .checked_add(count)
            .expect("the buffer should hold every octet written");
        let octets = self
            .buffer
            .get_mut(self.position..end)
            .expect("the buffer should hold every octet written");
        self.position = end;
        octets
    }

    /// Writes `octets`, an integer field aligned to its natural length.
    fn write_aligned<const N: usize>(&mut self, octets: [u8; N]) {
        assert_aligned::<N>(self.position);
        self.next_octets(N).copy_from_slice(&octets);
    }

    /// Writes a 16-bit integer field.
    ///
    /// The field lies at a multiple of two octets from the first octet of the
    /// packet; elsewhere, this panics.
    pub(crate) fn write_u16(&mut self, value: u16) {
        self.write_aligned(value.to_be_bytes());
    }

    /// Writes a 32-bit integer field.
    ///
    /// The field lies at a multiple of four octets from the first octet of the
    /// packet; elsewhere, this panics.
    pub(crate) fn write_u32(&mut self, value: u32) {
        self.write_aligned(value.to_be_bytes());
    }

    /// Writes `count` padding octets, each zero.
    pub(crate) fn write_zeros(&mut self, count: usize) {
        self.next_octets(count).fill(0);
    }

    /// Writes padding octets, each zero, up to the next 32-bit boundary: the
    /// least multiple of four octets from the first octet that is not before
    /// the octets written.
    pub(crate) fn write_zeros_to_32_bit_boundary(&mut self) {
        #[expect(
            clippy::expect_used,
            reason = "the position is at most the length of a slice, of at most isize::MAX \
                      octets, so the next multiple of four fits a usize, and it is not before \
                      the position"
        )]
        let count = next_32_bit_boundary(self.position)
            .and_then(|boundary| boundary.checked_sub(self.position))
            .expect("the next 32-bit boundary should fit a usize and not be before the position");
        self.write_zeros(count);
    }

    /// Writes an octet.
    pub(crate) fn write_u8(&mut self, value: u8) {
        self.write_slice(&[value]);
    }

    /// Writes `octets`.
    pub(crate) fn write_slice(&mut self, octets: &[u8]) {
        self.next_octets(octets.len()).copy_from_slice(octets);
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn integer_fields_are_read_most_significant_octet_first_and_the_rest_is_the_octets_after_those_read()
     {
        let octets = [1, 2, 3, 4, 5, 6, 7, 8, 9, 10];
        let mut reader = Reader::new(&octets);
        let fields = (
            reader.read_u16(),
            reader.read_u8(),
            reader.read_u8(),
            reader.read_u32(),
            reader.read_slice(1),
        );
        assert_eq!(
            (fields, reader.rest()),
            (
                (
                    Some(0x0102),
                    Some(3),
                    Some(4),
                    Some(0x0506_0708),
                    Some([9].as_slice())
                ),
                [10].as_slice()
            )
        );
    }

    #[test]
    fn a_field_past_the_last_octet_is_none() {
        let octets = [1, 2, 3, 4, 5];
        let mut reader = Reader::new(&octets);
        assert_eq!(
            (reader.read_u32(), reader.read_u32(), reader.read_slice(2)),
            (Some(0x0102_0304), None, None)
        );
        let mut reader = Reader::new(&octets);
        assert_eq!(
            (reader.read_slice(4), reader.read_u16()),
            (Some([1, 2, 3, 4].as_slice()), None)
        );
        let mut reader = Reader::new(&[]);
        assert_eq!(reader.read_u8(), None);
        assert_eq!(Reader::new(&[]).rest(), [].as_slice());
    }

    #[test]
    fn skipping_to_the_next_32_bit_boundary_passes_the_octets_before_it_whatever_their_values() {
        let octets = [1, 2, 3, 4, 5, 6, 7, 8, 9];
        let mut reader = Reader::new(&octets);
        let at_start = (reader.skip_to_32_bit_boundary(), reader.position());
        reader.read_u8();
        let after_one = (
            reader.next_32_bit_boundary(),
            reader.skip_to_32_bit_boundary(),
            reader.position(),
        );
        reader.read_slice(3);
        let after_seven = (
            reader.next_32_bit_boundary(),
            reader.skip_to_32_bit_boundary(),
            reader.position(),
        );
        assert_eq!(
            (at_start, after_one, after_seven, reader.rest()),
            (
                (Some(()), 0),
                (4, Some(()), 4),
                (8, Some(()), 8),
                [9].as_slice()
            )
        );
    }

    #[test]
    fn skipping_to_a_32_bit_boundary_past_the_last_octet_is_none_and_does_not_move() {
        let octets = [0, 0, 0, 0, 0, 0];
        let mut reader = Reader::new(&octets);
        reader.read_slice(5);
        assert_eq!(
            (
                reader.next_32_bit_boundary(),
                reader.skip_to_32_bit_boundary(),
                reader.position()
            ),
            (8, None, 5)
        );
    }

    #[test]
    #[should_panic(expected = "an integer field should lie at a multiple of its length")]
    fn reading_a_16_bit_field_at_an_odd_octet_panics() {
        let mut reader = Reader::new(&[0; 4]);
        reader.read_u8();
        reader.read_u16();
    }

    #[test]
    #[should_panic(expected = "an integer field should lie at a multiple of its length")]
    fn reading_a_32_bit_field_two_octets_past_a_multiple_of_four_panics() {
        let mut reader = Reader::new(&[0; 8]);
        reader.read_u16();
        reader.read_u32();
    }

    #[test]
    fn a_writer_writes_the_fields_in_order_from_the_first_octet_and_leaves_the_octets_after_them() {
        let mut buffer = [0xee; 14];
        let mut writer = Writer::new(&mut buffer);
        writer.write_u16(0x0102);
        writer.write_u8(3);
        writer.write_zeros(1);
        writer.write_u32(0x0405_0607);
        writer.write_slice(&[8, 9]);
        writer.write_zeros(2);
        assert_eq!(buffer, [1, 2, 3, 0, 4, 5, 6, 7, 8, 9, 0, 0, 0xee, 0xee]);
    }

    #[test]
    fn zeros_are_written_up_to_the_next_32_bit_boundary_and_none_at_one() {
        let written = [0, 1, 2, 3, 4, 5].map(|count| {
            let mut buffer = [0xee; 9];
            let mut writer = Writer::new(&mut buffer);
            writer.write_slice([1, 2, 3, 4, 5].get(..count).unwrap());
            writer.write_zeros_to_32_bit_boundary();
            buffer
        });
        assert_eq!(
            written,
            [
                [0xee; 9],
                [1, 0, 0, 0, 0xee, 0xee, 0xee, 0xee, 0xee],
                [1, 2, 0, 0, 0xee, 0xee, 0xee, 0xee, 0xee],
                [1, 2, 3, 0, 0xee, 0xee, 0xee, 0xee, 0xee],
                [1, 2, 3, 4, 0xee, 0xee, 0xee, 0xee, 0xee],
                [1, 2, 3, 4, 5, 0, 0, 0, 0xee],
            ]
        );
    }

    #[test]
    #[should_panic(expected = "an integer field should lie at a multiple of its length")]
    fn writing_a_16_bit_field_at_an_odd_octet_panics() {
        let mut buffer = [0; 4];
        let mut writer = Writer::new(&mut buffer);
        writer.write_u8(0);
        writer.write_u16(0);
    }

    #[test]
    #[should_panic(expected = "an integer field should lie at a multiple of its length")]
    fn writing_a_32_bit_field_two_octets_past_a_multiple_of_four_panics() {
        let mut buffer = [0; 8];
        let mut writer = Writer::new(&mut buffer);
        writer.write_u16(0);
        writer.write_u32(0);
    }

    #[test]
    #[should_panic(expected = "the buffer should hold every octet written")]
    fn writing_past_the_end_of_the_buffer_panics() {
        let mut buffer = [0; 3];
        let mut writer = Writer::new(&mut buffer);
        writer.write_u16(0);
        writer.write_zeros(2);
    }
}
