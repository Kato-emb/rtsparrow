//! The RTCP packets (RFC 3550 §6).

mod packet;

pub use packet::{CompoundPacket, CompoundPacketIter, Packet, PacketType};
