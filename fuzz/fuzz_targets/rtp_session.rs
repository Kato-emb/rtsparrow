//! Properties of [`Session::handle_rtp`] that RFC 3550 §6.4.1 states for any
//! series of datagrams.
//!
//! The first octet of the input is the number of sources the session tracks.
//! The rest is a series of datagrams, each after two octets that give its
//! length in network byte order; the last datagram is what is left when fewer
//! octets remain than its length gives. One run passes the datagrams in order
//! and checks:
//!
//! 1. no input panics, and neither does the `Display` of a rejection
//! 2. a packet accepted is the whole datagram it was read from
//! 3. the low 16 bits of the extended sequence number of a packet accepted
//!    are its sequence number

#![no_main]

use std::hint::black_box;

use libfuzzer_sys::fuzz_target;
use rtsparrow_rtp::session::{Config, Session};

fuzz_target!(|bytes: &[u8]| {
    let Some((&max_sources, mut rest)) = bytes.split_first() else {
        return;
    };
    let mut session = Session::new(Config::new().with_max_sources(usize::from(max_sources)));
    while let Some((&[high, low], after_length)) = rest.split_first_chunk::<2>() {
        let length = usize::from(u16::from_be_bytes([high, low])).min(after_length.len());
        let (datagram, after) = after_length.split_at(length);
        rest = after;
        match session.handle_rtp(datagram) {
            Ok(received) => {
                let packet = received.packet();
                assert_eq!(packet.as_bytes(), datagram);
                assert_eq!(
                    received.extended_sequence_number().get() & 0xffff,
                    u64::from(packet.sequence_number())
                );
                black_box(received.validity());
            }
            Err(rejected) => {
                black_box(rejected.to_string());
            }
        }
    }
});
