//! Reading the fields of a packet. Integer fields are carried in network byte
//! order, most significant octet first (RFC 3550 §4).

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
