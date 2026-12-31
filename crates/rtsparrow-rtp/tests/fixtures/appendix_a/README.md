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

## Making them again

Made on 2026-12-31. From the root of the repository, with `$RFC3550` the text of the
RFC:

```sh
cargo xtask appendix-a "$RFC3550" crates/rtsparrow-rtp/tests/fixtures
```
