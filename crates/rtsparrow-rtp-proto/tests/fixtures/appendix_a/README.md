# Results of the code of RFC 3550, Appendix A

The structures and the functions in Appendix A of
[RFC 3550](https://www.rfc-editor.org/rfc/rfc3550.txt) read, wrote and calculated
these. The code itself is not here. `xtask/README.md` says how it is compiled, which
depends on an extension of GCC. It was GCC 15.2.0, on x86-64.

| File | Content |
| --- | --- |
| `csrc.bin` | RTP data packet, two CSRC identifiers that differ in the other byte order |
| `cumulative-lost.bin` | RR packet, cumulative numbers of packets lost that are negative, above 16 bits, and at both limits |
| `structures.txt` | What the structures `rtp_hdr_t` and `rtcp_t` read in these two, and in five other fixtures |
| `sdes-null-octets.bin` | SDES packet, whose chunks A.4 wrote |
| `sdes.txt` | The input of A.4, then what A.5 reads in each SDES packet of the fixtures |
| `compound-packets.txt` | Whether A.2 finds a compound packet valid, for the RTCP fixtures and for packets with one mistake each |
| `reserved-payload-types.txt` | The second octets, of all 256, that A.2 accepts in the first packet |
| `interval.txt` | The RTCP transmission intervals that `rtcp_interval` of A.7 calculates |
| `reception.txt` | What A.1, A.3 and A.8 calculate for a reception report block, from the packets of one source |
| `average.txt` | The average sizes of the compound RTCP packets that `OnExpire` and `OnReceive` of A.7 calculate |
| `reverse.txt` | The times that `OnReceive` of A.7 calculates for a BYE packet: "reverse reconsideration" |

The octets of `csrc.bin`, of `cumulative-lost.bin` and of the packets with a mistake
are written by hand in `xtask/src/appendix_a/harness.c`.

rtptools is no evidence for the first two files, because it misreads both fields on
a little-endian host. The five other fixtures in `structures.txt` are ones that
`rtpdump` reads right, and the structures read the same values in them.

In `sdes.txt`, a line has the SSRC of each chunk, and `<type>=<text in hexadecimal>`
for each item after it.

This crate and Appendix A differ in six packets: the SDES packet of `bark.rtp`, and
five compound packets with padding. The tests say why.

In `interval.txt`, a line has the arguments of `rtcp_interval`, in its order, then the
random number, then the interval:

```text
<members> <senders> <rtcp_bw> <we_sent> <avg_rtcp_size> <initial> <random number> <seconds>
```

- The random number is a fraction in units of 2^-32. The harness gives it to A.7 in
  place of the result of `drand48`, which is all that it adds to the code.
- `we_sent` and `initial` are 0 or 1. `rtcp_bw` and `avg_rtcp_size` are whole numbers
  here, and `double` in A.7.
- The first 20 lines are chosen by hand: senders just below, at and just above 1/4 of
  the members, the minimum interval and a longer one, `initial` or not, and both
  limits of the random number. The other 1,000 come from a generator with a fixed
  seed, in the harness.

This crate has more digits of the constant e-3/2. The test says how it compares the
intervals.

In `reception.txt`, a line has the packets from one source, in order of arrival, and
the reports on them, each after the last packet that it covers:

```text
<sequence number>:<RTP timestamp>:<arrival>
=<extended highest sequence number>,<cumulative number of packets lost>,<fraction lost>,<interarrival jitter>
```

- The arrival is in timestamp units, as A.8 takes it, but does not wrap around at 2^32.
  The clock rate is 8,000 Hz: a unit is 125,000 nanoseconds, so that this crate, which
  takes a time, rounds nothing.
- The first two lines are chosen by hand. The other 1,000, of 2 to 32 packets, come from
  the generator. They have packets in order, gaps, duplicates and late packets, and all
  three numbers wrap around in some of them. What A.1 does about a jump of 3,000 or more
  ahead, or of 100 or more behind, is not here.
- No line has a loss beyond 24 bits, which A.3 leaves to the caller, or a jitter of
  2^28 or more, which wraps around in A.8.

The harness adds this to the code:

- `probation` is 0 after `init_seq`, so that A.1 counts the first packet. This crate
  waits for the second packet in sequence elsewhere, before these statistics start.
- `jitter` is 0 after the first packet. A.8 does not say what to do without a packet
  before it.
- The variables that A.3 does not define: `extended_max`, `expected`,
  `expected_interval` and `received_interval` are `u_int32`, as the counts in `source`
  are, and `lost`, `lost_interval` and `fraction` are `int`. In A.8, `arrival` is
  `u_int32`.
- A.8 has two forms. This is the one that keeps the jitter as an integer.

In `average.txt`, a line has the average before, in units of 1/16 octet as this crate
keeps it, and then one item for each packet:

```text
<average> <event>:<size of the packet>=<average after it, in octets>
```

- The event is `sent` for a report that `OnExpire` sends, and `received` for a report
  or `bye` for a BYE packet that `OnReceive` gets.
- The first line is chosen by hand. The others come from the generator: 1,000 with one
  packet, and 50 with 40 packets, where each average is calculated from the last one.

In `reverse.txt`, a line has the variables when a BYE packet arrives, and those that
the code changes:

```text
<members> <pmembers> <tc> <tn> <tp> <new tn> <new tp> <new pmembers>
```

- `members` is without the source of the BYE packet. The harness gives A.7 one more,
  because A.7 removes the source first.
- `tc`, `tn` and `tp` are in nanoseconds, which this crate takes without rounding, and
  the results are in seconds.
- The first two lines are chosen by hand. The other 1,000 come from the generator. In
  114 lines, `members` is not less than `pmembers`, and nothing changes. In 61 others,
  `tn` is before `tc`. This crate differs from A.7 there, and a test says how.

The harness adds this to the code. The text before the code of A.7 says what these
are, apart from `time_tp` and `FALSE`, and none of them calculates:

- The types `event`, `packet` and `time_tp`, which is `double`, as `OnReceive` has the
  same variable. The constants `EVENT_REPORT`, `EVENT_BYE`, `PACKET_RTCP_REPORT`,
  `PACKET_RTP`, `PACKET_BYE` and `FALSE`, which is 0.
- `TypeOfEvent`, `PacketType`, `SentPacketSize` and `ReceivedPacketSize` return what the
  harness has set.
- `NewMember` returns 0 and `NewSender` returns 1: each packet is from a member that is
  not a sender.
- `Reschedule` keeps the time. It is the new `tn`, or the old one is without a call,
  because `OnReceive` does not return it.
- `Schedule`, `SendRTCPReport`, `SendBYEPacket`, `AddMember`, `RemoveMember`,
  `AddSender` and `RemoveSender` do nothing.

`OnExpire` never gets `EVENT_BYE`, for which it calls `exit(1)` once the BYE packet is
sent. That call is as it is in the RFC.

## Making them again

Made on 2026-12-31. From the root of the repository, with `$RFC3550` the text of the
RFC:

```sh
cargo xtask appendix-a "$RFC3550" crates/rtsparrow-rtp-proto/tests/fixtures
```
