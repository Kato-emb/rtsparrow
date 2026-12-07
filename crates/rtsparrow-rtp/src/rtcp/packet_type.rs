/// The kind of an RTCP packet, as a value of 8 bits.
///
/// packet type, RFC 3550 §6.4.1
///
/// RFC 3550 §12.1 lists the packet types it defines, which are the associated
/// constants. Others are registered with IANA (RFC 3550 §15), so every value
/// of 8 bits is a packet type.
#[doc(alias = "PT")]
#[doc(alias = "RTCP packet type")]
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub struct PacketType(u8);

impl PacketType {
    /// The packet type of a report from a participant that is an active sender.
    ///
    /// sender report (SR), RFC 3550 §12.1
    #[doc(alias = "SR")]
    pub const SENDER_REPORT: Self = Self(200);

    /// The packet type of a report from a participant that is not an active
    /// sender.
    ///
    /// receiver report (RR), RFC 3550 §12.1
    #[doc(alias = "RR")]
    pub const RECEIVER_REPORT: Self = Self(201);

    /// The packet type of the items that describe a source, such as its CNAME.
    ///
    /// source description (SDES), RFC 3550 §12.1
    #[doc(alias = "SDES")]
    pub const SOURCE_DESCRIPTION: Self = Self(202);

    /// The packet type that indicates the end of participation.
    ///
    /// goodbye (BYE), RFC 3550 §12.1
    #[doc(alias = "BYE")]
    pub const GOODBYE: Self = Self(203);

    /// The packet type for functions that an application defines.
    ///
    /// application-defined (APP), RFC 3550 §12.1
    #[doc(alias = "APP")]
    pub const APPLICATION_DEFINED: Self = Self(204);

    /// The value.
    pub fn get(self) -> u8 {
        self.0
    }
}

impl From<u8> for PacketType {
    /// The packet type whose value is `value`.
    fn from(value: u8) -> Self {
        Self(value)
    }
}
