//! The goodbye packet (RFC 3550 §6.6).

use core::fmt;
use core::iter::FusedIterator;
use core::ops::Deref;

use super::Error;
use super::packet::{Header, Packet, PacketType, null_octets_to_boundary};
use crate::SsrcIdentifier;
use crate::codec::{Encode, Reader, Writer};

/// The octets of a packet before its SSRC/CSRC identifiers: the header.
const GOODBYE_LEN: usize = 4;
const SOURCE_LEN: usize = 4;
const MAX_SOURCE_BYTES: usize = ByeSources::MAX_COUNT * SOURCE_LEN;

/// The SSRC/CSRC identifiers of a BYE packet: the sources that are no longer
/// active (RFC 3550 §6.6).
///
/// It holds the octets of the wire format, a whole number of 32-bit identifiers
/// and at most [`ByeSources::MAX_COUNT`] of them.
#[derive(PartialEq, Eq, Hash)]
#[repr(transparent)]
pub struct ByeSources([u8]);

impl ByeSources {
    /// The largest number of identifiers, which the 5-bit source count (SC) can
    /// hold.
    pub const MAX_COUNT: usize = 31;

    /// Checks that `bytes` is the SSRC/CSRC identifiers of a BYE packet and
    /// borrows it as them.
    ///
    /// Empty `bytes` are accepted: "A count value of zero is valid, but useless"
    /// (RFC 3550 §6.6).
    ///
    /// # Errors
    ///
    /// - [`Error::IncompleteByeSource`] if the length is not a multiple of four
    ///   octets. This is checked first.
    /// - [`Error::TooManyByeSources`] if there are more than
    ///   [`ByeSources::MAX_COUNT`] identifiers.
    pub fn from_bytes(bytes: &[u8]) -> Result<&ByeSources, Error> {
        if bytes.len() % SOURCE_LEN != 0 {
            return Err(Error::IncompleteByeSource);
        }
        if bytes.len() > MAX_SOURCE_BYTES {
            return Err(Error::TooManyByeSources);
        }
        Ok(Self::from_bytes_unchecked(bytes))
    }

    #[expect(
        unsafe_code,
        reason = "a reference to a dynamically sized type over octets can only be made by a cast"
    )]
    const fn from_bytes_unchecked(bytes: &[u8]) -> &ByeSources {
        // SAFETY: `ByeSources` is `#[repr(transparent)]` over `[u8]`, so the two
        // references have the same layout and the same validity. Without that
        // attribute this cast is unsound. The lifetime is that of `bytes`.
        unsafe { &*(core::ptr::from_ref(bytes) as *const ByeSources) }
    }

    /// The octets of the wire format.
    pub const fn as_bytes(&self) -> &[u8] {
        &self.0
    }

    /// The number of identifiers.
    pub const fn len(&self) -> usize {
        self.0.len() / SOURCE_LEN
    }

    /// Whether there are no identifiers.
    pub const fn is_empty(&self) -> bool {
        self.0.is_empty()
    }

    /// Iterates over the identifiers in the order of the wire format.
    pub fn iter(&self) -> ByeSourcesIter<'_> {
        ByeSourcesIter {
            r: Reader::new(&self.0),
        }
    }
}

// Not derived: that would print the octets, and this type exists to read them
// as identifiers.
impl fmt::Debug for ByeSources {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_list().entries(self.iter()).finish()
    }
}

impl<'a> IntoIterator for &'a ByeSources {
    type Item = SsrcIdentifier;
    type IntoIter = ByeSourcesIter<'a>;

    fn into_iter(self) -> ByeSourcesIter<'a> {
        self.iter()
    }
}

/// An iterator over the identifiers of a [`ByeSources`].
#[derive(Debug, Clone)]
pub struct ByeSourcesIter<'a> {
    r: Reader<'a>,
}

impl Iterator for ByeSourcesIter<'_> {
    type Item = SsrcIdentifier;

    fn next(&mut self) -> Option<Self::Item> {
        self.r.read_u32().ok().map(SsrcIdentifier::new)
    }

    fn size_hint(&self) -> (usize, Option<usize>) {
        let n = self.r.remaining() / SOURCE_LEN;
        (n, Some(n))
    }
}

impl ExactSizeIterator for ByeSourcesIter<'_> {}

impl FusedIterator for ByeSourcesIter<'_> {}

/// An owned [`ByeSources`], stored inline.
///
/// Its capacity is always [`ByeSources::MAX_COUNT`] identifiers.
#[derive(Clone, Copy)]
pub struct ByeSourcesBuf {
    len: usize,
    bytes: [u8; MAX_SOURCE_BYTES],
}

impl ByeSourcesBuf {
    /// Creates a buffer without identifiers.
    pub const fn new() -> Self {
        Self {
            len: 0,
            bytes: [0; MAX_SOURCE_BYTES],
        }
    }

    /// Appends an identifier.
    ///
    /// # Errors
    ///
    /// Returns `source` back, and leaves the buffer unchanged, if the buffer
    /// already holds [`ByeSources::MAX_COUNT`] identifiers.
    pub fn push(&mut self, source: SsrcIdentifier) -> Result<(), SsrcIdentifier> {
        let mut w = Writer::new(self.bytes.get_mut(self.len..).unwrap_or(&mut []));
        w.write_u32(source.get()).map_err(|_| source)?;
        self.len = self.len.saturating_add(SOURCE_LEN);
        Ok(())
    }
}

impl Default for ByeSourcesBuf {
    fn default() -> Self {
        Self::new()
    }
}

impl Deref for ByeSourcesBuf {
    type Target = ByeSources;

    fn deref(&self) -> &ByeSources {
        ByeSources::from_bytes_unchecked(self.bytes.get(..self.len).unwrap_or(&[]))
    }
}

impl From<&ByeSources> for ByeSourcesBuf {
    fn from(sources: &ByeSources) -> Self {
        let mut buf = Self::new();
        if let Some(dst) = buf.bytes.get_mut(..sources.0.len()) {
            dst.copy_from_slice(&sources.0);
            buf.len = sources.0.len();
        }
        buf
    }
}

impl fmt::Debug for ByeSourcesBuf {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        fmt::Debug::fmt(&**self, f)
    }
}

impl PartialEq for ByeSourcesBuf {
    fn eq(&self, other: &Self) -> bool {
        **self == **other
    }
}

impl Eq for ByeSourcesBuf {}

/// The goodbye packet (RFC 3550 §6.6).
///
/// The source count (SC) is not a field: it is the number of `sources`.
#[doc(alias = "BYE")]
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Goodbye<'a> {
    /// The SSRC/CSRC identifiers of the sources that are no longer active. There
    /// may be none.
    pub sources: &'a ByeSources,
    /// The reason for leaving. Empty is no reason.
    ///
    /// A packet may also hold a reason of length zero. It is read as no reason,
    /// and no reason is written as nothing after the identifiers, so such a
    /// packet encodes to four octets less than it was decoded from.
    ///
    /// It has at most [`MAX_REASON_LEN`](Self::MAX_REASON_LEN) octets. This is
    /// checked when encoding.
    ///
    /// The text "has the same encoding as that described for SDES" (RFC 3550
    /// §6.6), which is UTF-8. This is not checked.
    pub reason: &'a [u8],
}

impl Goodbye<'_> {
    /// The largest number of octets of the reason for leaving, which its 8-bit
    /// octet count can hold.
    pub const MAX_REASON_LEN: usize = 255;

    /// The number of octets the packet takes when encoded.
    pub fn encoded_len(&self) -> usize {
        <Self as Encode>::encoded_len(self)
    }

    /// Writes the packet to the start of `buf` and returns the length written.
    ///
    /// # Errors
    ///
    /// In the order of the checks:
    ///
    /// - [`Error::BufferTooSmall`] if `buf` is shorter than
    ///   [`encoded_len`](Self::encoded_len).
    /// - [`Error::ByeReasonTooLong`] if `reason` has more than
    ///   [`MAX_REASON_LEN`](Self::MAX_REASON_LEN) octets.
    pub fn encode_into(&self, buf: &mut [u8]) -> Result<usize, Error> {
        <Self as Encode>::encode_into(self, buf)
    }

    /// Returns the encoded packet.
    ///
    /// # Errors
    ///
    /// [`Error::ByeReasonTooLong`] if `reason` has more than
    /// [`MAX_REASON_LEN`](Self::MAX_REASON_LEN) octets.
    #[cfg(feature = "alloc")]
    pub fn to_vec(self) -> Result<alloc::vec::Vec<u8>, Error> {
        <Self as Encode>::to_vec(&self)
    }

    /// The octets after the identifiers: the length, the reason for leaving and
    /// the null octets up to the next 32-bit boundary, or none without a reason.
    const fn reason_encoded_len(&self) -> usize {
        if self.reason.is_empty() {
            return 0;
        }
        let end = self.reason.len().saturating_add(1);
        end.saturating_add(null_octets_to_boundary(end))
    }
}

impl<'a> TryFrom<Packet<'a>> for Goodbye<'a> {
    type Error = Error;

    /// Reads the packet as a goodbye.
    ///
    /// The padding is discarded, so the goodbye encodes without it. To send
    /// padding, use [`Packet`].
    ///
    /// # Errors
    ///
    /// In the order of the checks:
    ///
    /// - [`Error::UnexpectedPacketType`] if the packet type is not
    ///   [`PacketType::GOODBYE`].
    /// - [`Error::UnexpectedEof`] if `body` ends before `count` identifiers do.
    /// - [`Error::TooManyByeSources`] if `count` is above
    ///   [`ByeSources::MAX_COUNT`]. A packet of a
    ///   [`CompoundPacket`](super::CompoundPacket) never fails with this error.
    ///
    /// If octets are left after the identifiers:
    ///
    /// - [`Error::UnexpectedEof`] if `body` ends within the reason for leaving, or
    ///   before the 32-bit boundary after it.
    /// - [`Error::NonNullByePadding`] if an octet between the end of the reason
    ///   and that boundary is not null: "the BYE packet MUST be padded with null
    ///   octets to the next 32-bit boundary" (RFC 3550 §6.6).
    /// - [`Error::TrailingBytes`] if octets are left after that boundary. RFC 3550
    ///   defines none there: the profile-specific extensions of §6.4.3 are for
    ///   the sender report and the receiver report.
    fn try_from(packet: Packet<'a>) -> Result<Self, Error> {
        if packet.packet_type != PacketType::GOODBYE {
            return Err(Error::UnexpectedPacketType);
        }
        let mut r = Reader::new(packet.body);
        let sources = r.read_slice(usize::from(packet.count).saturating_mul(SOURCE_LEN))?;
        let sources = ByeSources::from_bytes(sources)?;
        if r.remaining() == 0 {
            return Ok(Self {
                sources,
                reason: &[],
            });
        }
        let reason_len = usize::from(r.read_u8()?);
        let reason = r.read_slice(reason_len)?;
        let null_octets = r.read_slice(null_octets_to_boundary(r.position()))?;
        if null_octets.iter().any(|&octet| octet != 0) {
            return Err(Error::NonNullByePadding);
        }
        if r.remaining() != 0 {
            return Err(Error::TrailingBytes);
        }
        Ok(Self { sources, reason })
    }
}

impl Encode for Goodbye<'_> {
    type Error = Error;

    fn encoded_len(&self) -> usize {
        GOODBYE_LEN
            .saturating_add(self.sources.as_bytes().len())
            .saturating_add(self.reason_encoded_len())
    }

    /// Fails with [`Error::ByeReasonTooLong`] before it writes anything.
    fn encode(&self, w: &mut Writer<'_>) -> Result<(), Error> {
        let reason_len = u8::try_from(self.reason.len()).map_err(|_| Error::ByeReasonTooLong)?;
        Header {
            padding: false,
            count: u8::try_from(self.sources.len()).map_err(|_| Error::TooManyByeSources)?,
            packet_type: PacketType::GOODBYE,
            packet_len: self.encoded_len(),
        }
        .encode(w)?;
        w.write_slice(self.sources.as_bytes())?;
        if let Some(after_length) = self.reason_encoded_len().checked_sub(1) {
            w.write_u8(reason_len)?;
            w.write_slice(self.reason)?;
            w.write_zeros(after_length.saturating_sub(self.reason.len()))?;
        }
        Ok(())
    }
}

#[cfg(test)]
mod tests {
    extern crate std;

    use std::format;

    use super::*;

    const ONE_SOURCE: [u8; 4] = [0x12, 0x34, 0x56, 0x78];

    const TWO_SOURCES: [u8; 8] = [0x12, 0x34, 0x56, 0x78, 0x9a, 0xbc, 0xde, 0xf0];

    /// The identifiers from `0x1234_5601` to `0x1234_561f`.
    #[rustfmt::skip]
    const MOST_SOURCES: [u8; 124] = [
        0x12, 0x34, 0x56, 0x01,  0x12, 0x34, 0x56, 0x02,  0x12, 0x34, 0x56, 0x03,
        0x12, 0x34, 0x56, 0x04,  0x12, 0x34, 0x56, 0x05,  0x12, 0x34, 0x56, 0x06,
        0x12, 0x34, 0x56, 0x07,  0x12, 0x34, 0x56, 0x08,  0x12, 0x34, 0x56, 0x09,
        0x12, 0x34, 0x56, 0x0a,  0x12, 0x34, 0x56, 0x0b,  0x12, 0x34, 0x56, 0x0c,
        0x12, 0x34, 0x56, 0x0d,  0x12, 0x34, 0x56, 0x0e,  0x12, 0x34, 0x56, 0x0f,
        0x12, 0x34, 0x56, 0x10,  0x12, 0x34, 0x56, 0x11,  0x12, 0x34, 0x56, 0x12,
        0x12, 0x34, 0x56, 0x13,  0x12, 0x34, 0x56, 0x14,  0x12, 0x34, 0x56, 0x15,
        0x12, 0x34, 0x56, 0x16,  0x12, 0x34, 0x56, 0x17,  0x12, 0x34, 0x56, 0x18,
        0x12, 0x34, 0x56, 0x19,  0x12, 0x34, 0x56, 0x1a,  0x12, 0x34, 0x56, 0x1b,
        0x12, 0x34, 0x56, 0x1c,  0x12, 0x34, 0x56, 0x1d,  0x12, 0x34, 0x56, 0x1e,
        0x12, 0x34, 0x56, 0x1f,
    ];

    #[test]
    fn bye_sources_takes_up_to_thirty_one_whole_identifiers() {
        for (octets, count) in [
            (&[][..], 0),
            (&ONE_SOURCE, 1),
            (&TWO_SOURCES, 2),
            (&MOST_SOURCES, 31),
        ] {
            let sources = ByeSources::from_bytes(octets).unwrap();
            assert_eq!(sources.len(), count);
            assert_eq!(sources.is_empty(), count == 0);
            assert_eq!(sources.as_bytes(), octets);
            assert_eq!(sources.iter().count(), count);
        }
    }

    #[test]
    fn bye_sources_rejects_an_incomplete_identifier_before_too_many() {
        for len in [1, 2, 3, 5, 125] {
            assert_eq!(
                ByeSources::from_bytes([0; 125].get(..len).unwrap()),
                Err(Error::IncompleteByeSource),
                "{len} octets"
            );
        }
        assert_eq!(
            ByeSources::from_bytes(&[0; 128]),
            Err(Error::TooManyByeSources)
        );
    }

    #[test]
    fn bye_sources_reads_big_endian_identifiers_in_order() {
        let two = ByeSources::from_bytes(&TWO_SOURCES).unwrap();
        let mut expected = [0x1234_5678, 0x9abc_def0].into_iter();
        for source in two {
            assert_eq!(Some(source.get()), expected.next());
        }
        assert_eq!(expected.next(), None);

        let most = ByeSources::from_bytes(&MOST_SOURCES).unwrap();
        assert!(
            most.iter()
                .map(SsrcIdentifier::get)
                .eq(0x1234_5601..=0x1234_561f)
        );
    }

    #[test]
    fn bye_sources_iter_counts_down_and_stays_exhausted() {
        let mut iter = ByeSources::from_bytes(&TWO_SOURCES).unwrap().iter();
        assert_eq!(iter.len(), 2);
        assert_eq!(iter.next(), Some(SsrcIdentifier::new(0x1234_5678)));
        assert_eq!(iter.len(), 1);
        assert_eq!(iter.next(), Some(SsrcIdentifier::new(0x9abc_def0)));
        assert_eq!(iter.len(), 0);
        assert_eq!(iter.next(), None);
        assert_eq!(iter.next(), None);
    }

    #[test]
    fn bye_sources_debug_shows_identifiers() {
        let sources = ByeSources::from_bytes(&[0, 0, 0, 1, 0x12, 0x34, 0x56, 0x78]).unwrap();
        let text = "[SsrcIdentifier(1), SsrcIdentifier(305419896)]";
        assert_eq!(format!("{sources:?}"), text);
        assert_eq!(format!("{:?}", ByeSourcesBuf::from(sources)), text);
    }

    #[test]
    fn new_bye_sources_buf_is_empty() {
        for buf in [ByeSourcesBuf::new(), ByeSourcesBuf::default()] {
            assert!(buf.is_empty());
            assert_eq!(buf.len(), 0);
            assert!(buf.as_bytes().is_empty());
            assert_eq!(buf.iter().next(), None);
        }
    }

    #[test]
    fn bye_sources_buf_holds_thirty_one_identifiers_and_returns_the_next() {
        let mut buf = ByeSourcesBuf::new();
        for value in 0x1234_5601..=0x1234_561f {
            assert_eq!(buf.push(SsrcIdentifier::new(value)), Ok(()));
        }
        assert_eq!(buf.len(), 31);
        assert_eq!(buf.as_bytes(), MOST_SOURCES);
        assert_eq!(ByeSources::from_bytes(buf.as_bytes()), Ok(&*buf));

        let next = SsrcIdentifier::new(0x1234_5620);
        assert_eq!(buf.push(next), Err(next));
        assert_eq!(buf.as_bytes(), MOST_SOURCES);
    }

    #[test]
    fn bye_sources_buf_copies_bye_sources() {
        for octets in [&[][..], &ONE_SOURCE, &MOST_SOURCES] {
            let sources = ByeSources::from_bytes(octets).unwrap();
            let buf = ByeSourcesBuf::from(sources);
            assert_eq!(&*buf, sources);
            assert_eq!(buf.as_bytes(), octets);
        }
    }

    #[test]
    fn bye_sources_buf_compares_as_its_bye_sources() {
        let copied = ByeSourcesBuf::from(ByeSources::from_bytes(&TWO_SOURCES).unwrap());
        let mut pushed = ByeSourcesBuf::new();
        assert_eq!(pushed.push(SsrcIdentifier::new(0x1234_5678)), Ok(()));
        assert_ne!(pushed, copied);
        assert_eq!(pushed.push(SsrcIdentifier::new(0x9abc_def0)), Ok(()));
        assert_eq!(pushed, copied);
    }

    /// Goodbyes and their packets, with zero to three null octets after the
    /// reason for leaving.
    fn goodbyes() -> [(Goodbye<'static>, &'static [u8]); 8] {
        let goodbye = |sources, reason| Goodbye {
            sources: ByeSources::from_bytes(sources).unwrap(),
            reason,
        };
        [
            (goodbye(&[], b""), &[0x80, 203, 0, 0]),
            (
                goodbye(&ONE_SOURCE, b""),
                &[0x81, 203, 0, 1, 0x12, 0x34, 0x56, 0x78],
            ),
            (
                goodbye(&TWO_SOURCES, b""),
                &[
                    0x82, 203, 0, 2, 0x12, 0x34, 0x56, 0x78, 0x9a, 0xbc, 0xde, 0xf0,
                ],
            ),
            (
                goodbye(&ONE_SOURCE, b"bye"),
                &[0x81, 203, 0, 2, 0x12, 0x34, 0x56, 0x78, 3, b'b', b'y', b'e'],
            ),
            (
                goodbye(&ONE_SOURCE, b"ok"),
                &[0x81, 203, 0, 2, 0x12, 0x34, 0x56, 0x78, 2, b'o', b'k', 0],
            ),
            (
                goodbye(&ONE_SOURCE, b"x"),
                &[0x81, 203, 0, 2, 0x12, 0x34, 0x56, 0x78, 1, b'x', 0, 0],
            ),
            (
                goodbye(&ONE_SOURCE, b"loop"),
                &[
                    0x81, 203, 0, 3, 0x12, 0x34, 0x56, 0x78, 4, b'l', b'o', b'o', b'p', 0, 0, 0,
                ],
            ),
            (goodbye(&[], b"a\0b"), &[0x80, 203, 0, 1, 3, b'a', 0, b'b']),
        ]
    }

    fn goodbye_packet(count: u8, body: &[u8]) -> Packet<'_> {
        Packet {
            packet_type: PacketType::GOODBYE,
            count,
            body,
            padding: 0,
        }
    }

    #[test]
    fn goodbye_reads_its_sources_and_its_reason() {
        for (goodbye, octets) in goodbyes() {
            let count = octets.first().unwrap() & 0x1f;
            let body = octets.get(4..).unwrap();
            assert_eq!(
                Goodbye::try_from(goodbye_packet(count, body)),
                Ok(goodbye),
                "{octets:?}"
            );
        }
    }

    #[test]
    fn goodbye_takes_31_sources_and_a_reason_of_255_octets() {
        let reason = [b'r'; 255];
        let goodbye = Goodbye {
            sources: ByeSources::from_bytes(&MOST_SOURCES).unwrap(),
            reason: &reason,
        };
        let octets = [&[0x9f, 203, 0, 95][..], &MOST_SOURCES, &[255], &reason].concat();
        assert_eq!(octets.len(), 384);
        assert_eq!(
            Goodbye::try_from(goodbye_packet(31, octets.get(4..).unwrap())),
            Ok(goodbye)
        );
        let mut buf = [0x5a; 384];
        assert_eq!(goodbye.encoded_len(), 384);
        assert_eq!(goodbye.encode_into(&mut buf), Ok(384));
        assert_eq!(buf.as_slice(), octets);
    }

    #[test]
    fn goodbye_reads_a_reason_of_length_zero_as_none_and_does_not_write_it() {
        let body = [0x12, 0x34, 0x56, 0x78, 0, 0, 0, 0];
        let goodbye = Goodbye::try_from(goodbye_packet(1, &body)).unwrap();
        assert!(goodbye.reason.is_empty());
        assert_eq!(
            goodbye,
            Goodbye::try_from(goodbye_packet(1, &ONE_SOURCE)).unwrap()
        );

        let mut buf = [0x5a; 12];
        assert_eq!(goodbye.encode_into(&mut buf), Ok(8));
        assert_eq!(
            buf,
            [
                0x81, 203, 0, 1, 0x12, 0x34, 0x56, 0x78, 0x5a, 0x5a, 0x5a, 0x5a
            ]
        );
    }

    #[test]
    fn goodbye_drops_the_padding() {
        let padded = Packet {
            padding: 4,
            ..goodbye_packet(1, &ONE_SOURCE)
        };
        let goodbye = Goodbye::try_from(padded).unwrap();
        let mut buf = [0; 8];
        assert_eq!(goodbye.encode_into(&mut buf), Ok(8));
        assert_eq!(buf, [0x81, 203, 0, 1, 0x12, 0x34, 0x56, 0x78]);
    }

    #[test]
    fn goodbye_rejects_another_packet_type_first() {
        for packet_type in [PacketType::RECEIVER_REPORT, PacketType::SOURCE_DESCRIPTION] {
            for body in [&ONE_SOURCE[..], &[]] {
                let packet = Packet {
                    packet_type,
                    ..goodbye_packet(1, body)
                };
                assert_eq!(Goodbye::try_from(packet), Err(Error::UnexpectedPacketType));
            }
        }
    }

    #[test]
    fn goodbye_rejects_a_body_that_ends_too_early() {
        for (count, body) in [
            (1, &[][..]),
            (2, &ONE_SOURCE),
            (31, MOST_SOURCES.get(..120).unwrap()),
            (0, &[4, b'a', b'b', b'c']),
            (0, &[255]),
            (0, &[2, b'a', b'b']),
            (0, &[0]),
        ] {
            assert_eq!(
                Goodbye::try_from(goodbye_packet(count, body)),
                Err(Error::UnexpectedEof),
                "{count} and {body:?}"
            );
        }
    }

    #[test]
    fn goodbye_rejects_a_count_above_31_after_reading_the_sources() {
        for (len, error) in [
            (128, Error::TooManyByeSources),
            (129, Error::TooManyByeSources),
            (124, Error::UnexpectedEof),
        ] {
            assert_eq!(
                Goodbye::try_from(goodbye_packet(32, [0; 129].get(..len).unwrap())),
                Err(error),
                "{len} octets"
            );
        }
    }

    #[test]
    fn goodbye_rejects_an_octet_after_the_reason_that_is_not_null() {
        for body in [
            &[2, b'a', b'b', 1][..],
            &[1, b'a', 1, 0],
            &[1, b'a', 0, 1],
            &[0, 1, 0, 0],
            &[0, 0, 1, 0],
            &[0, 0, 0, 1],
            // `NonNullByePadding` must take precedence over `TrailingBytes`.
            &[2, b'a', b'b', 1, 0, 0, 0, 0],
        ] {
            assert_eq!(
                Goodbye::try_from(goodbye_packet(0, body)),
                Err(Error::NonNullByePadding),
                "{body:?}"
            );
        }
    }

    #[test]
    fn goodbye_rejects_octets_after_the_boundary() {
        for body in [
            &[3, b'a', b'b', b'c', 0, 0, 0, 0][..],
            &[2, b'a', b'b', 0, 0, 0, 0, 0],
            &[0, 0, 0, 0, 0, 0, 0, 0],
        ] {
            assert_eq!(
                Goodbye::try_from(goodbye_packet(0, body)),
                Err(Error::TrailingBytes),
                "{body:?}"
            );
        }
    }

    #[test]
    fn goodbye_writes_the_packet_and_leaves_the_rest_of_the_buffer() {
        for (goodbye, octets) in goodbyes() {
            let mut buf = [0x5a; 20];
            assert_eq!(goodbye.encoded_len(), octets.len());
            assert_eq!(goodbye.encode_into(&mut buf), Ok(octets.len()));
            let (written, rest) = buf.split_at(octets.len());
            assert_eq!(written, octets);
            assert!(rest.iter().all(|&octet| octet == 0x5a));
        }
    }

    #[test]
    fn goodbye_rejects_a_short_buffer() {
        for (goodbye, octets) in goodbyes() {
            let mut buf = [0; 20];
            let short = buf.get_mut(..octets.len() - 1).unwrap();
            assert_eq!(goodbye.encode_into(short), Err(Error::BufferTooSmall));
        }
    }

    #[test]
    fn goodbye_rejects_a_reason_of_more_than_255_octets() {
        let goodbye = Goodbye {
            sources: ByeSources::from_bytes(&ONE_SOURCE).unwrap(),
            reason: &[b'r'; 256],
        };
        let mut buf = [0x5a; 268];
        assert_eq!(goodbye.encoded_len(), 268);
        assert_eq!(goodbye.encode_into(&mut buf), Err(Error::ByeReasonTooLong));
        assert_eq!(buf, [0x5a; 268]);
        assert_eq!(
            goodbye.encode_into(buf.get_mut(..267).unwrap()),
            Err(Error::BufferTooSmall)
        );
    }

    #[test]
    fn goodbye_sends_the_sources_of_a_buf() {
        let mut sources = ByeSourcesBuf::new();
        assert_eq!(sources.push(SsrcIdentifier::new(0x1234_5678)), Ok(()));
        assert_eq!(sources.push(SsrcIdentifier::new(0x9abc_def0)), Ok(()));
        let goodbye = Goodbye {
            sources: &sources,
            reason: b"ok",
        };
        let mut buf = [0; 16];
        assert_eq!(goodbye.encode_into(&mut buf), Ok(16));
        assert_eq!(
            buf,
            [
                0x82, 203, 0, 3, 0x12, 0x34, 0x56, 0x78, 0x9a, 0xbc, 0xde, 0xf0, 2, b'o', b'k', 0
            ]
        );
    }

    #[cfg(feature = "alloc")]
    #[test]
    fn goodbye_to_vec_holds_the_encoding() {
        for (goodbye, octets) in goodbyes() {
            assert_eq!(goodbye.to_vec().unwrap(), octets);
        }
        let too_long = Goodbye {
            sources: ByeSources::from_bytes(&[]).unwrap(),
            reason: &[b'r'; 256],
        };
        assert_eq!(too_long.to_vec(), Err(Error::ByeReasonTooLong));
    }
}
