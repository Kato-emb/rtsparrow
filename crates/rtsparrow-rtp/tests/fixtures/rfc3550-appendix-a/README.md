# Sequence numbers, reception statistics and RTCP intervals through the code of RFC 3550 Appendix A

The session tests (`src/session.rs`) compare what a session returns for a
series of sequence numbers with what the code of RFC 3550 Appendix A.1,
`init_seq` and `update_seq`, does with them. That code is an independent
implementation of the procedure the session follows. It is not committed here:
it is copied out of the RFC, built, and run as below. Its output is in the tests
as `A1Step` values.

- Compilers: `gcc (Ubuntu 15.2.0-16ubuntu1) 15.2.0` and `Ubuntu clang version
  21.1.8 (6ubuntu1)`, with `-std=c99 -Wall`. Both printed the same output.
- Taken on 2026-12-01.

## Copying the code out of the RFC

This program writes `rfc3550_a1.c`: the integer typedefs, `RTP_SEQ_MOD`, the
per-source state `source`, `init_seq` and `update_seq`, as RFC 3550 prints
them, without the page headers and footers that fall inside them. A.3 and A.8
are statements in the text, not functions; it writes them as three more files,
which only the driver of the reception statistics below includes. It is run as
`python3 extract.py rfc3550.txt .`.

```python
"""Write, into <out>, the code of RFC 3550 <rfc> Appendix A.1, A.3 and A.8:
rfc3550_a1.c (the typedefs, RTP_SEQ_MOD, the per-source state, init_seq and update_seq, without page headers and footers),
rfc3550_a3.inc (the three statements of A.3 that compute extended_max, expected and lost),
rfc3550_a8_update.inc (the statements of A.8 that update the jitter, in the integer version) and
rfc3550_a8_sample.inc (the statement of A.8 that samples the integer jitter)."""
import sys, pathlib, re
lines = pathlib.Path(sys.argv[1]).read_text().splitlines()
out = pathlib.Path(sys.argv[2])
def find(pat, after=0):
    return next(n for n in range(after, len(lines)) if re.match(pat, lines[n]))
def clean(seg):
    return [l for l in seg if not re.match(r"^(Schulzrinne, et al\.|RFC 3550\s+RTP\s+July 2003)", l) and "\f" not in l]
i = find(r"^   typedef unsigned char  u_int8;")
types = lines[i:i+3]
mod = [lines[find(r"^   #define RTP_SEQ_MOD")]]
i = find(r"^   typedef struct \{$", find(r".*Per-source state information"))
src = clean(lines[i:find(r"^   \} source;$", i)+1])
i = find(r"^   void init_seq\(source \*s, u_int16 seq\)")
code = clean(lines[i:find(r"^   \}$", find(r"^   int update_seq", i))+1])
(out/"rfc3550_a1.c").write_text("\n".join(types + mod + src + code) + "\n")
a3 = find(r"^A\.3 Determining Number of Packets Expected and Lost")
(out/"rfc3550_a3.inc").write_text("\n".join([
    lines[find(r"^      extended_max = s->cycles \+ s->max_seq;$", a3)],
    lines[find(r"^      expected = extended_max - s->base_seq \+ 1;$", a3)],
    lines[find(r"^      lost = expected - s->received;$", a3)],
]) + "\n")
a8 = find(r"^A\.8 Estimating the Interarrival Jitter")
first = find(r"^      int transit = arrival - r->ts;$", a8)
update = lines[first:first+4] + [lines[find(r"^      s->jitter \+= d - \(\(s->jitter \+ 8\) >> 4\);$", a8)]]
(out/"rfc3550_a8_update.inc").write_text("\n".join(update) + "\n")
(out/"rfc3550_a8_sample.inc").write_text(lines[find(r"^      rr->jitter = s->jitter >> 4;$", a8)] + "\n")
```

## The program that drives it

For the first sequence number, it does the initialization that Appendix A.1
gives for a new source, then calls `update_seq` for every sequence number:

```c
/* Reads the sequence numbers of one source, one per line, from standard
 * input, and passes each to update_seq of RFC 3550 Appendix A.1, after the
 * initialization the appendix gives for a new source. Prints for each:
 *   <seq> <update_seq result> <max_seq> <cycles> <probation> <restart>
 * where <restart> is 1 when update_seq called init_seq for a valid source
 * (its "two sequential packets" branch), and 0 otherwise. */
#include <stdio.h>
#include "rfc3550_a1.c"
int main(void) {
    source s; unsigned seq; int first = 1;
    while (scanf("%u", &seq) == 1) {
        if (first) {
            init_seq(&s, seq);
            s.max_seq = seq - 1;
            s.probation = 2; /* MIN_SEQUENTIAL */
            first = 0;
        }
        u_int32 probation = s.probation, bad_seq = s.bad_seq;
        int result = update_seq(&s, (u_int16)seq);
        int restart = probation == 0 && seq == bad_seq && s.bad_seq == RTP_SEQ_MOD + 1;
        printf("%u %d %u %u %u %d\n", seq, result, s.max_seq, s.cycles, s.probation, restart);
    }
    return 0;
}
```

Built with `gcc -std=c99 -Wall -o a1 harness.c` (and the same with `clang`),
it was given each series below, one number per line, on standard input.

## The series and the output

Each column of the output is, in order: the sequence number; what `update_seq`
returned; then `max_seq`, `cycles` and `probation` after it; and whether it
restarted a valid source.

```
consecutive: 1000 1001 1002 1003 1004
out_of_sequence_before_valid: 1000 1002 1003 1004
reordered: 1000 1001 1003 1002 1004
duplicated: 1000 1001 1002 1002 1001 1003
wrapped: 65533 65534 65535 0 1
late_across_the_wrap: 65533 65534 0 65535 1
small_gap: 1000 1001 1005 1010
max_dropout: 1000 1001 4000 7000
max_misorder: 1000 1001 902 901
restarted: 1000 1001 20000 20001 20002 1002
restarted_after_a_packet_in_range: 1000 1001 20000 1002 20001 20002
first_sequence_number_zero: 0 1 2
out_of_range_before_valid: 1000 20000 20001 40000
out_of_sequence_in_range_before_valid: 1000 1002 5002 5003 9000
wrapped_before_valid: 65535 0 20000
ffmpeg_pcmu_in_order: 65534 65535 0
ffmpeg_pcmu_first_two_swapped: 65535 65534 0
ffmpeg_pcmu_last_two_swapped: 65534 0 65535
```

```
== consecutive
1000 0 1000 0 1 0
1001 1 1001 0 0 0
1002 1 1002 0 0 0
1003 1 1003 0 0 0
1004 1 1004 0 0 0
== out_of_sequence_before_valid
1000 0 1000 0 1 0
1002 0 1002 0 1 0
1003 1 1003 0 0 0
1004 1 1004 0 0 0
== reordered
1000 0 1000 0 1 0
1001 1 1001 0 0 0
1003 1 1003 0 0 0
1002 1 1003 0 0 0
1004 1 1004 0 0 0
== duplicated
1000 0 1000 0 1 0
1001 1 1001 0 0 0
1002 1 1002 0 0 0
1002 1 1002 0 0 0
1001 1 1002 0 0 0
1003 1 1003 0 0 0
== wrapped
65533 0 65533 0 1 0
65534 1 65534 0 0 0
65535 1 65535 0 0 0
0 1 0 65536 0 0
1 1 1 65536 0 0
== late_across_the_wrap
65533 0 65533 0 1 0
65534 1 65534 0 0 0
0 1 0 65536 0 0
65535 1 0 65536 0 0
1 1 1 65536 0 0
== small_gap
1000 0 1000 0 1 0
1001 1 1001 0 0 0
1005 1 1005 0 0 0
1010 1 1010 0 0 0
== max_dropout
1000 0 1000 0 1 0
1001 1 1001 0 0 0
4000 1 4000 0 0 0
7000 0 4000 0 0 0
== max_misorder
1000 0 1000 0 1 0
1001 1 1001 0 0 0
902 1 1001 0 0 0
901 0 1001 0 0 0
== restarted
1000 0 1000 0 1 0
1001 1 1001 0 0 0
20000 0 1001 0 0 0
20001 1 20001 0 0 1
20002 1 20002 0 0 0
1002 0 20002 0 0 0
== restarted_after_a_packet_in_range
1000 0 1000 0 1 0
1001 1 1001 0 0 0
20000 0 1001 0 0 0
1002 1 1002 0 0 0
20001 1 20001 0 0 1
20002 1 20002 0 0 0
== first_sequence_number_zero
0 0 0 0 1 0
1 1 1 0 0 0
2 1 2 0 0 0
== out_of_range_before_valid
1000 0 1000 0 1 0
20000 0 20000 0 1 0
20001 1 20001 0 0 0
40000 0 20001 0 0 0
== out_of_sequence_in_range_before_valid
1000 0 1000 0 1 0
1002 0 1002 0 1 0
5002 0 5002 0 1 0
5003 1 5003 0 0 0
9000 0 5003 0 0 0
== wrapped_before_valid
65535 0 65535 0 1 0
0 0 0 0 1 0
20000 0 20000 0 1 0
== ffmpeg_pcmu_in_order
65534 0 65534 0 1 0
65535 1 65535 0 0 0
0 1 0 65536 0 0
== ffmpeg_pcmu_first_two_swapped
65535 0 65535 0 1 0
65534 0 65534 0 1 0
0 0 0 0 1 0
== ffmpeg_pcmu_last_two_swapped
65534 0 65534 0 1 0
0 0 0 0 1 0
65535 0 65535 0 1 0
```

The `ffmpeg_pcmu_*` series are the sequence numbers of the three PCMU packets in
`../ffmpeg/pcmu/`, in the order the test passes them.

## How the session differs, on purpose

- A packet for which `update_seq` returns 0 while `probation` stays above 0 is
  returned as any other, not discarded.
- The extended sequence number of a packet is `cycles` plus its sequence
  number, one cycle less for a packet behind `max_seq` from before a wrap. It
  starts far above 0, so that packets from before the first one received, a
  cycle down each time one crosses a wrap backward, stay above 0.
- Before the source is valid, the code keeps `cycles` at 0. The session gives
  each packet the cycle of the packet before, moved as a valid source moves
  it: to the next cycle where the packet is less than 3000 ahead and wrapped,
  or neither ahead nor behind; to the cycle before where it is less than 100
  behind and from before a wrap. The packets order as they would once the
  source is valid.
- Where `update_seq` takes a packet as the valid start of a new packet
  sequence and sets `cycles` back to 0, the session moves on to the cycle after
  the one it was in, so that the packets of the new sequence order after all
  the packets before it.
- Before a source is valid, the sequence number after 65535 is 0. In the code,
  `seq == s->max_seq + 1` promotes `max_seq` to `int`, compares 0 with 65536,
  and starts the count over. The series `wrapped_before_valid` shows it:
  `probation` stays 1 on all three lines, so the code takes 20000 while the
  source is still not valid, where the session, which 0 made valid, finds 20000
  out of the acceptable range.

# Reception statistics: Appendix A.1, A.3 and A.8

The tests of the reception statistics (`src/session/sequence_numbers/statistics.rs`)
compare what a source reads after each packet with what the code of RFC 3550
Appendix A.1 (`init_seq`, `update_seq`), A.3 (the packets expected and lost)
and A.8 (the interarrival jitter, in its integer version) does with the same
packets. As above, the code is copied out of the RFC, built and run, and not
committed. Its output is in the tests as `AppendixAStep` values.

- Compilers: `gcc (Ubuntu 15.2.0-16ubuntu1) 15.2.0` and `Ubuntu clang version
  21.1.8 (6ubuntu1)`, with `-std=c99 -Wall`. Both printed the same output.
- Taken on 2026-12-02.

## Copying the code out of the RFC

`extract.py` above writes the code of A.1 and the statements of A.3 and A.8.

## The program that drives it

```c
/* Reads the packets of one source, one per line, from standard input:
 *   <sequence number> <RTP timestamp> <arrival, in RTP timestamp units>
 * and passes each to update_seq of RFC 3550 Appendix A.1, after the
 * initialization the appendix gives for a new source. For a packet that
 * update_seq counts (it returns 1), the jitter is updated by the integer
 * version of Appendix A.8, except for the packet that makes the source valid:
 * it has no packet before it, the jitter starts at 0, and its relative transit
 * time is only kept. A new packet sequence (init_seq for a valid source)
 * leaves the jitter and the relative transit time as they are. Prints for each:
 *   <seq> <update_seq result> <probation> <received> <extended_max> <expected> <lost> <jitter>
 * where extended_max, expected and lost are those of Appendix A.3, lost
 * clamped to 24 bits as A.3 describes, and jitter the sample of A.8. */
#include <stdio.h>
#include "rfc3550_a1.c"
typedef struct { u_int32 jitter; } report_block;
typedef struct { u_int32 ts; } header;
int main(void) {
    source state, *s = &state; unsigned seq, ts, arrival; int first = 1, validated = 0;
    while (scanf("%u %u %u", &seq, &ts, &arrival) == 3) {
        if (first) {
            init_seq(s, seq);
            s->max_seq = seq - 1;
            s->probation = 2; /* MIN_SEQUENTIAL */
            first = 0;
        }
        int result = update_seq(s, (u_int16)seq);
        if (result == 1) {
            if (!validated) {
                s->jitter = 0;
                s->transit = arrival - ts;
                validated = 1;
            } else {
                header h = { ts }, *r = &h;
#include "rfc3550_a8_update.inc"
            }
        }
        u_int32 extended_max, expected; int lost;
#include "rfc3550_a3.inc"
        if (lost > 0x7fffff) lost = 0x7fffff;
        if (lost < -0x800000) lost = -0x800000;
        report_block b, *rr = &b;
#include "rfc3550_a8_sample.inc"
        printf("%u %d %u %u %u %u %d %u\n", seq, result, s->probation, s->received,
               extended_max, expected, lost, b.jitter);
    }
    return 0;
}
```

Built with `gcc -std=c99 -Wall -o harness harness.c` (and the same with
`clang`), it was given each series below on standard input, as lines of three
numbers: the sequence number, the RTP timestamp, and the time of arrival in
RTP timestamp units. The tests send each as a packet of payload type 0, at
8000 Hz, that arrives at `now` = time of arrival × 125 µs.

```
lost: 1000 0 0 1001 160 160 1002 320 320 1004 640 640 1005 800 800 1008 1280 1280 1009 1440 1440
duplicated: 1000 0 0 1001 160 160 1002 320 320 1002 320 330 1002 320 340 1003 480 480
reordered: 1000 0 0 1001 160 160 1003 480 470 1002 320 490 1004 640 640
wrapped: 65533 0 0 65534 160 160 65535 320 320 0 480 480 1 640 640 3 960 960
before_valid: 1000 0 50 1002 320 400 1003 480 480 1004 640 700 1005 800 800
restarted: 1000 0 0 1001 160 160 1002 320 320 20000 9000 480 20001 50000 640 20002 50160 800 20003 50320 960
restarted_after_a_packet_in_range: 1000 0 0 1001 160 160 20000 9000 320 1002 320 330 20001 50000 640 20002 50160 800
jitter_rising_then_falling: 1000 0 0 1001 160 200 1002 320 300 1003 480 520 1004 640 900 1005 800 1060 1006 960 1220 1007 1120 1380 1008 1280 1540 1009 1440 1700
late_before_initial: 1000 0 0 1001 160 160 1000 0 170 999 4294967136 180 1002 320 320
```

Each column of the output is, in order: the sequence number; what `update_seq`
returned; `probation` and `received` after it; `extended_max`, `expected` and
`lost` (clamped) of A.3; and the jitter of A.8.

```
== lost
1000 0 1 0 1000 1 1 0
1001 1 0 1 1001 1 0 0
1002 1 0 2 1002 2 0 0
1004 1 0 3 1004 4 1 0
1005 1 0 4 1005 5 1 0
1008 1 0 5 1008 8 3 0
1009 1 0 6 1009 9 3 0
== duplicated
1000 0 1 0 1000 1 1 0
1001 1 0 1 1001 1 0 0
1002 1 0 2 1002 2 0 0
1002 1 0 3 1002 2 -1 0
1002 1 0 4 1002 2 -2 1
1003 1 0 5 1003 3 -2 2
== reordered
1000 0 1 0 1000 1 1 0
1001 1 0 1 1001 1 0 0
1003 1 0 2 1003 3 1 0
1002 1 0 3 1003 3 0 11
1004 1 0 4 1004 4 0 21
== late_before_initial
1000 0 1 0 1000 1 1 0
1001 1 0 1 1001 1 0 0
1000 1 0 2 1001 1 -1 10
999 1 0 3 1001 1 -2 20
1002 1 0 4 1002 2 -2 40
== wrapped
65533 0 1 0 65533 1 1 0
65534 1 0 1 65534 1 0 0
65535 1 0 2 65535 2 0 0
0 1 0 3 65536 3 0 0
1 1 0 4 65537 4 0 0
3 1 0 5 65539 6 1 0
== before_valid
1000 0 1 0 1000 1 1 0
1002 0 1 0 1002 3 3 0
1003 1 0 1 1003 1 0 0
1004 1 0 2 1004 2 0 3
1005 1 0 3 1005 3 0 7
== restarted
1000 0 1 0 1000 1 1 0
1001 1 0 1 1001 1 0 0
1002 1 0 2 1002 2 0 0
20000 0 0 2 1002 2 0 0
20001 1 0 1 20001 1 0 3085
20002 1 0 2 20002 2 0 2892
20003 1 0 3 20003 3 0 2711
== restarted_after_a_packet_in_range
1000 0 1 0 1000 1 1 0
1001 1 0 1 1001 1 0 0
20000 0 0 1 1001 1 0 0
1002 1 0 2 1002 2 0 0
20001 1 0 1 20001 1 0 3086
20002 1 0 2 20002 2 0 2893
== jitter_rising_then_falling
1000 0 1 0 1000 1 1 0
1001 1 0 1 1001 1 0 0
1002 1 0 2 1002 2 0 3
1003 1 0 3 1003 3 0 7
1004 1 0 4 1004 4 0 20
1005 1 0 5 1005 5 0 19
1006 1 0 6 1006 6 0 18
1007 1 0 7 1007 7 0 16
1008 1 0 8 1008 8 0 15
1009 1 0 9 1009 9 0 14
```

Two series test the clamping of `lost` at both ends of the 24-bit signed
range, with an RTP timestamp and a time of arrival of 0 for every packet:

- `clamped_positive`: 1000, 1001, then 2800 sequence numbers each 2999 ahead
  of the one before (wrapping at 65536). The last three lines of the output:

  ```
  3595 1 0 2799 8392203 8391203 8388404 0
  6594 1 0 2800 8395202 8394202 8388607 0
  9593 1 0 2801 8398201 8397201 8388607 0
  ```

- `clamped_negative`: 1000, then 1001 8388610 times. The last three lines:

  ```
  1001 1 0 8388608 1001 1 -8388607 0
  1001 1 0 8388609 1001 1 -8388608 0
  1001 1 0 8388610 1001 1 -8388608 0
  ```

## The RTP packets: `packets/`

The packets the tests pass to the session are written by aiortc 1.17.0 (see
`../aiortc/README.md`), not by this repository. Each file under `packets/` holds
the packets of one series, one after another, each a version 2 fixed header of
12 octets with no payload, of SSRC 0x12345678 and payload type 0: the
sequence numbers and RTP timestamps of the series above, one packet per line.
The tests check that each packet carries the sequence number and RTP
timestamp of its line. The times of arrival are not in the packets: the tests
take them from the lines.

- `clock_rate_change.bin`: the packets of the test of the clock rate changing,
  of payload types 0 and 96.
- `clamped_positive.bin`: 1000, 1001, then the 2800 sequence numbers of
  `clamped_positive`.
- `clamped_negative.bin`: 1000 and 1001; the test passes the second 8388610
  times.

Taken on 2026-12-02, with `python aiortc_packets.py series.txt packets`, where
`series.txt` holds the series:

```
lost: 1000 0 0 1001 160 160 1002 320 320 1004 640 640 1005 800 800 1008 1280 1280 1009 1440 1440
duplicated: 1000 0 0 1001 160 160 1002 320 320 1002 320 330 1002 320 340 1003 480 480
reordered: 1000 0 0 1001 160 160 1003 480 470 1002 320 490 1004 640 640
wrapped: 65533 0 0 65534 160 160 65535 320 320 0 480 480 1 640 640 3 960 960
before_valid: 1000 0 50 1002 320 400 1003 480 480 1004 640 700 1005 800 800
restarted: 1000 0 0 1001 160 160 1002 320 320 20000 9000 480 20001 50000 640 20002 50160 800 20003 50320 960
restarted_after_a_packet_in_range: 1000 0 0 1001 160 160 20000 9000 320 1002 320 330 20001 50000 640 20002 50160 800
jitter_rising_then_falling: 1000 0 0 1001 160 200 1002 320 300 1003 480 520 1004 640 900 1005 800 1060 1006 960 1220 1007 1120 1380 1008 1280 1540 1009 1440 1700
late_before_initial: 1000 0 0 1001 160 160 1000 0 170 999 4294967136 180 1002 320 320
```

```python
"""Write, with aiortc, the RTP packets of each series of <series.txt> to <out>/<name>.bin: version 2 fixed headers with no payload, 12 octets each, one after another, of SSRC 0x12345678 and payload type 0. Also the packets of the clock rate test (payload types 0 and 96), of the positive clamp (1000, 1001, then 2800 steps of 2999), and of the negative clamp (1000 and 1001, the second repeated by the test). Reads each file back with aiortc and prints what it read."""
import pathlib, sys
from aiortc.rtp import RtpPacket
series_file, out = pathlib.Path(sys.argv[1]), pathlib.Path(sys.argv[2])
out.mkdir(parents=True, exist_ok=True)
SSRC = 0x12345678
def write(name, packets):
    data = b"".join(RtpPacket(payload_type=pt, sequence_number=seq, timestamp=ts, ssrc=SSRC).serialize() for pt, seq, ts in packets)
    (out / f"{name}.bin").write_bytes(data)
    read = [RtpPacket.parse(data[i:i + 12]) for i in range(0, len(data), 12)]
    shown = read if len(read) <= 10 else read[:3] + read[-3:]
    print(name, len(read), [(p.version, p.payload_type, p.sequence_number, p.timestamp, hex(p.ssrc)) for p in shown])
for line in series_file.read_text().splitlines():
    name, numbers = line.split(":")
    values = [int(v) for v in numbers.split()]
    write(name, [(0, values[i], values[i + 1]) for i in range(0, len(values), 3)])
write("clock_rate_change", [(0, 1000, 0), (0, 1001, 160), (96, 1002, 5000), (96, 1003, 6800), (0, 1004, 480), (0, 1005, 640)])
positive, seq = [1000, 1001], 1001
for _ in range(2800):
    seq = (seq + 2999) % 65536
    positive.append(seq)
write("clamped_positive", [(0, s, 0) for s in positive])
write("clamped_negative", [(0, 1000, 0), (0, 1001, 0)])
```

What aiortc read back from each file: its name, the number of packets, and the
version, payload type, sequence number, RTP timestamp and SSRC of each (the
first and last three of a long file):

```
lost 7 [(2, 0, 1000, 0, '0x12345678'), (2, 0, 1001, 160, '0x12345678'), (2, 0, 1002, 320, '0x12345678'), (2, 0, 1004, 640, '0x12345678'), (2, 0, 1005, 800, '0x12345678'), (2, 0, 1008, 1280, '0x12345678'), (2, 0, 1009, 1440, '0x12345678')]
duplicated 6 [(2, 0, 1000, 0, '0x12345678'), (2, 0, 1001, 160, '0x12345678'), (2, 0, 1002, 320, '0x12345678'), (2, 0, 1002, 320, '0x12345678'), (2, 0, 1002, 320, '0x12345678'), (2, 0, 1003, 480, '0x12345678')]
reordered 5 [(2, 0, 1000, 0, '0x12345678'), (2, 0, 1001, 160, '0x12345678'), (2, 0, 1003, 480, '0x12345678'), (2, 0, 1002, 320, '0x12345678'), (2, 0, 1004, 640, '0x12345678')]
wrapped 6 [(2, 0, 65533, 0, '0x12345678'), (2, 0, 65534, 160, '0x12345678'), (2, 0, 65535, 320, '0x12345678'), (2, 0, 0, 480, '0x12345678'), (2, 0, 1, 640, '0x12345678'), (2, 0, 3, 960, '0x12345678')]
before_valid 5 [(2, 0, 1000, 0, '0x12345678'), (2, 0, 1002, 320, '0x12345678'), (2, 0, 1003, 480, '0x12345678'), (2, 0, 1004, 640, '0x12345678'), (2, 0, 1005, 800, '0x12345678')]
restarted 7 [(2, 0, 1000, 0, '0x12345678'), (2, 0, 1001, 160, '0x12345678'), (2, 0, 1002, 320, '0x12345678'), (2, 0, 20000, 9000, '0x12345678'), (2, 0, 20001, 50000, '0x12345678'), (2, 0, 20002, 50160, '0x12345678'), (2, 0, 20003, 50320, '0x12345678')]
restarted_after_a_packet_in_range 6 [(2, 0, 1000, 0, '0x12345678'), (2, 0, 1001, 160, '0x12345678'), (2, 0, 20000, 9000, '0x12345678'), (2, 0, 1002, 320, '0x12345678'), (2, 0, 20001, 50000, '0x12345678'), (2, 0, 20002, 50160, '0x12345678')]
jitter_rising_then_falling 10 [(2, 0, 1000, 0, '0x12345678'), (2, 0, 1001, 160, '0x12345678'), (2, 0, 1002, 320, '0x12345678'), (2, 0, 1003, 480, '0x12345678'), (2, 0, 1004, 640, '0x12345678'), (2, 0, 1005, 800, '0x12345678'), (2, 0, 1006, 960, '0x12345678'), (2, 0, 1007, 1120, '0x12345678'), (2, 0, 1008, 1280, '0x12345678'), (2, 0, 1009, 1440, '0x12345678')]
late_before_initial 5 [(2, 0, 1000, 0, '0x12345678'), (2, 0, 1001, 160, '0x12345678'), (2, 0, 1000, 0, '0x12345678'), (2, 0, 999, 4294967136, '0x12345678'), (2, 0, 1002, 320, '0x12345678')]
clock_rate_change 6 [(2, 0, 1000, 0, '0x12345678'), (2, 0, 1001, 160, '0x12345678'), (2, 96, 1002, 5000, '0x12345678'), (2, 96, 1003, 6800, '0x12345678'), (2, 0, 1004, 480, '0x12345678'), (2, 0, 1005, 640, '0x12345678')]
clamped_positive 2802 [(2, 0, 1000, 0, '0x12345678'), (2, 0, 1001, 0, '0x12345678'), (2, 0, 4000, 0, '0x12345678'), (2, 0, 3595, 0, '0x12345678'), (2, 0, 6594, 0, '0x12345678'), (2, 0, 9593, 0, '0x12345678')]
clamped_negative 2 [(2, 0, 1000, 0, '0x12345678'), (2, 0, 1001, 0, '0x12345678')]
```

## How the session differs, on purpose

- As for A.1 above. The series here keep away from those differences, except
  that a source reads 0 for each statistic until it is valid, where the code
  computes them from `base_seq` and `received` of before.
- The code of A.8 takes the first packet against a `transit` of 0. The
  session has no packet before the one that makes the source valid: that
  packet leaves the jitter at 0 and only sets the relative transit time. The
  driver does the same.
- The code keeps the jitter, 16 times scaled, in 32 bits, which wrap where the
  difference of relative transit times passes 2^28. The session keeps it in 64
  bits, which do not. The series stay below that.
- Neither the code nor the session touches the jitter or the relative transit
  time at a new packet sequence: the first packet of it updates the jitter
  against the last packet before.

## The fraction lost: Appendix A.3

The test of the fraction lost (`src/session/sequence_numbers/statistics.rs`)
compares the fraction lost of the report block a session writes, at reports
between the packets of four of the series above, with what the statements of
Appendix A.3 compute at the same points. Built and run as above, on
2026-12-02.

`extract.py` above, with these two lines added at its end, also writes the
seven statements of A.3 that compute the fraction lost:

```python
first = find(r"^      expected_interval = expected - s->expected_prior;$", a3)
(out/"rfc3550_a3_fraction.inc").write_text("\n".join(lines[first:first+7]) + "\n")
```

```c
/* Reads the packets of one source from standard input, one per line, as
 *   <sequence number> <RTP timestamp> <arrival, in RTP timestamp units>
 * with lines "report" between them, and passes each packet to update_seq of
 * RFC 3550 Appendix A.1, after the initialization the appendix gives for a new
 * source. At each "report", computes the fraction lost by the statements of
 * Appendix A.3, after extended_max and expected, and prints
 *   report <fraction> <expected_interval> <received_interval>
 * The timestamps and arrivals are read and not used. */
#include <stdio.h>
#include <string.h>
#include "rfc3550_a1.c"
int main(void) {
    source state, *s = &state; char word[16]; unsigned ts, arrival; int first = 1;
    while (scanf("%15s", word) == 1) {
        if (strcmp(word, "report") == 0) {
            u_int32 extended_max, expected; int lost;
#include "rfc3550_a3.inc"
            (void)lost;
            u_int32 expected_interval, received_interval; int lost_interval, fraction;
#include "rfc3550_a3_fraction.inc"
            printf("report %d %u %u\n", fraction, expected_interval, received_interval);
            continue;
        }
        unsigned seq; sscanf(word, "%u", &seq);
        if (scanf("%u %u", &ts, &arrival) != 2) return 1;
        if (first) {
            init_seq(s, seq);
            s->max_seq = seq - 1;
            s->probation = 2; /* MIN_SEQUENTIAL */
            first = 0;
        }
        update_seq(s, (u_int16)seq);
    }
    return 0;
}
```

Built with `gcc -std=c99 -Wall -o fraction fraction.c` (and the same with
`clang`), it was given each series on standard input. The packets are those
of `packets/<name>.bin`; `report` marks where the test writes a compound RTCP
packet:

```
lost: 1000 0 0 1001 160 160 1002 320 320 report 1004 640 640 1005 800 800 report 1008 1280 1280 1009 1440 1440 report report
duplicated: 1000 0 0 1001 160 160 1002 320 320 report 1002 320 330 1002 320 340 report 1003 480 480 report
restarted: 1000 0 0 1001 160 160 1002 320 320 report 20000 9000 480 20001 50000 640 report 20002 50160 800 20003 50320 960 report
wrapped: 65533 0 0 65534 160 160 65535 320 320 report 0 480 480 1 640 640 3 960 960 report
```

```
== lost
report 0 2 2
report 85 3 2
report 128 4 2
report 0 0 0
== duplicated
report 0 2 2
report 0 0 2
report 0 1 1
== restarted
report 0 2 2
report 0 1 1
report 0 2 2
== wrapped
report 0 2 2
report 64 4 3
```

The test of a source left out of a report gives the same program the
packets of `lost` with reports after the third and the seventh packet only:
the session writes a compound RTCP packet after the fifth too, but with room
for no report block, so the source is not reported there:

```
lost, left out after 1005: 1000 0 0 1001 160 160 1002 320 320 report 1004 640 640 1005 800 800 1008 1280 1280 1009 1440 1440 report
```

```
report 0 2 2
report 109 7 4
```

The code computes a fraction at every report. The session writes a report
block for the source only where a packet has been received since the last
report, so the test expects no block where `received_interval` is 0, and the
fraction of the code otherwise. Before the source is valid, the code computes
from the state of before, and the session writes no block; no report falls
there.

## The clock rate changing

The code has a single clock rate. The test
`the_jitter_takes_the_relative_transit_time_of_the_packet_before_in_its_clock_rate`
instead takes its expected values from the formula of RFC 7160 §4.3, worked
by hand in the comment of the test.

# The RTCP transmission interval: Appendix A.7

The test of the calculated interval (`src/session/transmission.rs`) compares
it with what `rtcp_interval` of RFC 3550 Appendix A.7 returns for the same
members, senders, RTCP bandwidth, average compound RTCP packet size and
`initial`, with `we_sent` 0. The code is an independent implementation of
§6.3.1, copied out of the RFC, built and run as below, and not committed.

- Compilers: `gcc (Ubuntu 15.2.0-16ubuntu1) 15.2.0` and `Ubuntu clang version
  21.1.8 (6ubuntu1)`, with `-std=c99 -Wall`. Both printed the same output.
- Taken on 2026-12-02.

This program writes `rfc3550_a7.c`, run as `python3 extract_a7.py rfc3550.txt .`:

```python
"""Write, into <out>/rfc3550_a7.c, the function rtcp_interval of RFC 3550 <rfc> Appendix A.7, as the RFC prints it, without the page headers and footers that fall inside it."""
import sys, pathlib, re
lines = pathlib.Path(sys.argv[1]).read_text().splitlines()
out = pathlib.Path(sys.argv[2])
def find(pat, after=0):
    return next(n for n in range(after, len(lines)) if re.match(pat, lines[n]))
a7 = find(r"^A\.7 Computing the RTCP Transmission Interval")
start = find(r"^   double rtcp_interval\(int members,$", a7)
end = find(r"^   \}$", find(r"^       return t;$", start))
code = [l for l in lines[start:end + 1] if not re.match(r"^(Schulzrinne, et al\.|RFC 3550\s+RTP\s+July 2003)", l) and "\f" not in l]
(out / "rfc3550_a7.c").write_text("\n".join(code) + "\n")
```

The code draws its random number from `drand48`. The program that drives it
replaces that with `r / 2^32`, `r` a 32-bit number given with each line,
which a `double` holds exactly: the session takes the same 32-bit number as
the factor `(r + 2^31) / 2^32`. The session keeps the average compound RTCP
packet size scaled by 16, and each line gives it so; the program divides it by
16, which a `double` also holds exactly.

```c
/* Reads lines of
 *   <members> <senders> <rtcp_bw> <avg_rtcp_size times 16> <initial> <r>
 * from standard input, and for each prints the interval that rtcp_interval of
 * RFC 3550 Appendix A.7 returns, with we_sent 0, in nanoseconds to three
 * decimals. drand48 is replaced by r / 2^32, r a 32-bit number. */
#include <stdio.h>
static double random_fraction;
#define drand48() random_fraction
#include "rfc3550_a7.c"
int main(void) {
    int members, senders, initial; double rtcp_bw; unsigned long long scaled_avg; unsigned r;
    while (scanf("%d %d %lf %llu %d %u", &members, &senders, &rtcp_bw, &scaled_avg, &initial, &r) == 6) {
        random_fraction = r / 4294967296.0;
        double t = rtcp_interval(members, senders, rtcp_bw, 0, scaled_avg / 16.0, initial);
        printf("%d %d %.0f %llu %d %u %.3f\n", members, senders, rtcp_bw, scaled_avg, initial, r, t * 1e9);
    }
    return 0;
}
```

Built with `gcc -std=c99 -Wall -o a7 harness.c` (and the same with `clang`;
both warn of the `/*` inside a comment of the code, as the RFC prints it), it
was given these lines on standard input:

```
1 0 500 1216 1 0
2 1 500 1216 0 4294967295
100 2 500 1607 0 2147483648
100 30 1000 1300 1 12345
4 1 50 1600 0 3735928559
5 2 50 1600 0 1
64 64 4294967295 1049328 0 2147483647
1 0 4294967295 1216 1 4294967295
```

Each line of the output is the input, then the interval in nanoseconds, to
three decimals:

```
1 0 500 1216 1 0 1026036707.489
2 1 500 1216 0 4294967295 6156220243.980
100 2 500 1607 0 2147483648 21544855588.754
100 30 1000 1300 1 12345 3334638468.695
4 1 50 1600 0 3735928559 8995230331.529
5 2 50 1600 0 1 4104146831.868
64 64 4294967295 1049328 0 2147483647 4104146829.001
1 0 4294967295 1216 1 4294967295 3078110121.990
```

The session computes in integers, in nanoseconds, and drops the fraction of a
nanosecond twice: from the deterministic calculated interval, and from the
interval. The test takes the output as picoseconds and expects the session to
be less than 2233 picoseconds below it, and not more than one above it; see
the test.

The last two lines have an RTCP bandwidth so large that `n*C` is far below the
minimum interval. The session with no RTCP bandwidth gives the same intervals
for them.

## Reverse reconsideration: `OnReceive`

The test of reverse reconsideration (`src/session/transmission.rs`) compares
it with what `OnReceive` of RFC 3550 Appendix A.7 does with a BYE of a member,
while the participant has not left: the members after it, pmembers, the time
the next report is rescheduled for and tp. The code is an independent
implementation of §6.3.4, copied out of the RFC, built and run as below, and
not committed. Timing out a member (§6.3.5) has no code in Appendix A; the
session tests of it work out the expected times from §6.3.5, as each test
states.

- Compilers: `gcc (Ubuntu 15.2.0-16ubuntu1) 15.2.0` and `Ubuntu clang version
  21.1.8 (6ubuntu1)`, with `-std=c99 -Wall`. Both printed the same output.
- Taken on 2026-12-02.

This program writes `rfc3550_a7_receive.c`, run as `python3
extract_a7_receive.py rfc3550.txt .`:

```python
"""Write, into <out>/rfc3550_a7_receive.c, the function OnReceive of RFC 3550 <rfc> Appendix A.7, as the RFC prints it, without the page headers and footers that fall inside it."""
import sys, pathlib, re
lines = pathlib.Path(sys.argv[1]).read_text().splitlines()
out = pathlib.Path(sys.argv[2])
def find(pat, after=0):
    return next(n for n in range(after, len(lines)) if re.match(pat, lines[n]))
a7 = find(r"^A\.7 Computing the RTCP Transmission Interval")
start = find(r"^   void OnReceive\(packet p,$", a7)
end = find(r"^   \}$", start)
code = [l for l in lines[start:end + 1] if not re.match(r"^(Schulzrinne, et al\.|RFC 3550\s+RTP\s+July 2003)", l) and "\f" not in l]
(out / "rfc3550_a7_receive.c").write_text("\n".join(code) + "\n")
```

`OnReceive` calls functions the RFC leaves to the application. The program that
drives it defines them for a BYE of a member that is not a sender: the packet
is a BYE, the member is in the member table, and `Reschedule` keeps the time it
is given. The times are in nanoseconds, which the formulas of §6.3.4 do not
depend on:

```c
/* Reads lines of
 *   <members> <pmembers> <tc> <tn> <tp>
 * from standard input, members counting the member that leaves and the times
 * in nanoseconds, and for each passes OnReceive of RFC 3550 Appendix A.7 a
 * BYE of a member that is not a sender, while the participant has not left.
 * Prints the input, then members, pmembers, the time the next report is
 * rescheduled for (tn where it is not) and tp, in nanoseconds to three
 * decimals. */
#include <stdio.h>
typedef int packet;
typedef int event;
enum { FALSE = 0, TRUE = 1 };
enum { PACKET_RTCP_REPORT, PACKET_RTP, PACKET_BYE };
enum { EVENT_REPORT, EVENT_BYE };
static double rescheduled;
static int PacketType(packet p) { (void)p; return PACKET_BYE; }
static event TypeOfEvent(event e) { return e; }
static int NewMember(packet p) { (void)p; return FALSE; }
static int NewSender(packet p) { (void)p; return TRUE; }
static void AddMember(packet p) { (void)p; }
static void AddSender(packet p) { (void)p; }
static void RemoveMember(packet p) { (void)p; }
static void RemoveSender(packet p) { (void)p; }
static double ReceivedPacketSize(packet p) { (void)p; return 0; }
static void Reschedule(double tn, event e) { (void)e; rescheduled = tn; }
#include "rfc3550_a7_receive.c"
int main(void) {
    int members, pmembers, senders = 0; long long tc, tn, tp;
    while (scanf("%d %d %lld %lld %lld", &members, &pmembers, &tc, &tn, &tp) == 5) {
        int m = members, pm = pmembers; double avg = 0, p = (double)tp;
        rescheduled = (double)tn;
        OnReceive(0, EVENT_REPORT, &m, &pm, &senders, &avg, &p, (double)tc, (double)tn);
        printf("%d %d %lld %lld %lld %d %d %.3f %.3f\n", members, pmembers, tc, tn, tp, m, pm, rescheduled, p);
    }
    return 0;
}
```

Built with `gcc -std=c99 -Wall -o a7r harness_receive.c` (and the same with
`clang`), it was given these lines on standard input; members counts the
member that leaves:

```
3 3 10000000000 13000000000 7000000000
5 7 10000000001 12345678901 4444444443
2 2 1000000000 1000000000 0
4 3 10000000000 13000000000 7000000000
3 3 20000000000 19000000000 15000000000
100 150 1000000000000 1500000000007 900000000003
```

Each line of the output is the input, then members, pmembers, the time the
next report is rescheduled for (tn where it is not) and tp, in nanoseconds to
three decimals:

```
3 3 10000000000 13000000000 7000000000 2 2 12000000000.000 8000000000.000
5 7 10000000001 12345678901 4444444443 4 4 11340387943.857 6825396825.000
2 2 1000000000 1000000000 0 1 1 1000000000.000 500000000.000
4 3 10000000000 13000000000 7000000000 3 3 13000000000.000 7000000000.000
3 3 20000000000 19000000000 15000000000 2 2 19333333333.333 16666666666.667
100 150 1000000000000 1500000000007 900000000003 99 99 1330000000004.620 934000000001.980
```

The fourth line leaves members at pmembers, and nothing moves. In the fifth,
the next report was due before `tc`, and it moves toward `tc` as well. The
session computes in integers, multiplying before it divides, and drops the
fraction of a nanosecond toward `tc`; the test expects each time at most as
far from `tc` as the output, and less than a nanosecond nearer, the rounding of
the output to a picosecond allowed each way.

## The BYE backoff algorithm: `OnExpire` and `OnReceive`

The test of the BYE backoff algorithm (`src/session/transmission.rs`) compares
it with what `OnExpire` and `OnReceive` of RFC 3550 Appendix A.7 do on their
paths for a BYE: a participant that has decided to leave, the BYE packets it
receives while it holds its own back, and the expiry of the timer that
decides whether to send it. The code is an independent implementation of
§6.3.7, with §6.3.1 and §6.3.6, copied out of the RFC, built and run as
below, and not committed. The state the participant starts the algorithm
from has no code in Appendix A; the program that drives it sets it as the
first item of §6.3.7 lists it.

- Compilers: `gcc (Ubuntu 15.2.0-16ubuntu1) 15.2.0` and `Ubuntu clang version
  21.1.8 (6ubuntu1)`, with `-std=c99 -Wall`. Both printed the same output.
- Taken on 2026-12-02.

This program writes `rfc3550_a7_bye.c`, run as `python3 extract_a7_bye.py
rfc3550.txt .`:

```python
"""Write, into <out>/rfc3550_a7_bye.c, the functions rtcp_interval, OnExpire and OnReceive of RFC 3550 <rfc> Appendix A.7, as the RFC prints them, without the page headers and footers that fall inside them."""
import sys, pathlib, re
lines = pathlib.Path(sys.argv[1]).read_text().splitlines()
out = pathlib.Path(sys.argv[2])
def find(pat, after=0):
    return next(n for n in range(after, len(lines)) if re.match(pat, lines[n]))
a7 = find(r"^A\.7 Computing the RTCP Transmission Interval")
code = []
for first in (r"^   double rtcp_interval\(int members,$", r"^   void OnExpire\(event e,$", r"^   void OnReceive\(packet p,$"):
    start = find(first, a7)
    end = find(r"^   \}$", start)
    code += [l for l in lines[start:end + 1] if not re.match(r"^(Schulzrinne, et al\.|RFC 3550\s+RTP\s+July 2003)", l) and "\f" not in l]
(out / "rfc3550_a7_bye.c").write_text("\n".join(code) + "\n")
```

`OnExpire` calls `exit(1)` after it sends the BYE packet; the program that
drives it defines `exit` to do nothing, so that it goes on to the next line.
`drand48` is replaced as for `rtcp_interval` above, each call with the
32-bit number its line gives: the test draws them from xoshiro256++ seeded
with 32 octets of 1, 2 or 3, whose first two outputs, in their upper 32 bits,
are 33686018 and 2172748161; 67372036 and 50529027; and 101058054 and
2223277188. `ReceivedPacketSize` returns the size each line gives:

```c
/* Reads lines of
 *   <rtcp_bw> <bye_size> <tc> <r0> <late> <r1> <n> <size_1> ... <size_n>
 * from standard input, sizes in octets, tc and late in whole seconds, r0 and
 * r1 32-bit numbers that replace drand48 by r / 2^32. For each, a participant
 * decides to leave at tc, and, as RFC 3550 §6.3.7 sets them, tp = tc,
 * members = pmembers = 1, initial = 1, we_sent = 0, senders = 0, avg_rtcp_size
 * = bye_size, and the BYE packet is scheduled for tn = tc + T, T drawn with
 * r0 by rtcp_interval. OnReceive of RFC 3550 Appendix A.7 then takes n BYE
 * packets of the sizes given, while the BYE is to be sent; and OnExpire takes
 * the expiry of the timer at tn + late, drawing with r1. Prints the input,
 * then T and tn in nanoseconds, members and avg_rtcp_size times 16 after the
 * BYE packets, and the time OnExpire schedules the BYE packet for, in
 * nanoseconds, or "sent". Decimals to three. */
#include <stdio.h>
typedef double time_tp;
typedef double packet;
typedef int event;
enum { FALSE = 0, TRUE = 1 };
enum { PACKET_RTCP_REPORT, PACKET_RTP, PACKET_BYE };
enum { EVENT_REPORT, EVENT_BYE };
static double random_fraction;
#define drand48() random_fraction
static int sent;
static double scheduled;
#define exit(code) ((void)(code))
static event TypeOfEvent(event e) { return e; }
static void SendBYEPacket(event e) { (void)e; sent = 1; }
static void SendRTCPReport(event e) { (void)e; }
static double SentPacketSize(event e) { (void)e; return 0; }
static void Schedule(time_tp t, event e) { (void)e; scheduled = t; }
static void Reschedule(time_tp t, event e) { (void)e; scheduled = t; }
static int PacketType(packet p) { (void)p; return PACKET_BYE; }
static int NewMember(packet p) { (void)p; return TRUE; }
static int NewSender(packet p) { (void)p; return TRUE; }
static void AddMember(packet p) { (void)p; }
static void AddSender(packet p) { (void)p; }
static void RemoveMember(packet p) { (void)p; }
static void RemoveSender(packet p) { (void)p; }
static double ReceivedPacketSize(packet p) { return p; }
#include "rfc3550_a7_bye.c"
int main(void) {
    double rtcp_bw, bye_size, tc0, late; unsigned r0, r1; int n;
    while (scanf("%lf %lf %lf %u %lf %u %d", &rtcp_bw, &bye_size, &tc0, &r0, &late, &r1, &n) == 7) {
        printf("%.0f %.0f %.0f %u %.0f %u %d", rtcp_bw, bye_size, tc0, r0, late, r1, n);
        int members = 1, pmembers = 1, senders = 0, initial = 1, we_sent = 0;
        double avg = bye_size, tp = tc0;
        random_fraction = r0 / 4294967296.0;
        double t = rtcp_interval(members, senders, rtcp_bw, we_sent, avg, initial);
        double tn = tc0 + t;
        for (int i = 0; i < n; i++) {
            double size;
            if (scanf("%lf", &size) != 1) return 1;
            printf(" %.0f", size);
            OnReceive(size, EVENT_BYE, &members, &pmembers, &senders, &avg, &tp, tc0, tn);
        }
        sent = 0; scheduled = -1;
        random_fraction = r1 / 4294967296.0;
        OnExpire(EVENT_BYE, members, senders, rtcp_bw, we_sent, &avg, &initial, tn + late, &tp, &pmembers);
        printf(" | %.3f %.3f %d %.3f ", t * 1e9, tn * 1e9, members, avg * 16);
        if (sent) printf("sent\n"); else printf("%.3f\n", scheduled * 1e9);
    }
    return 0;
}
```

Built with `gcc -std=c99 -Wall -o a7b harness_bye.c` (and the same with
`clang`), it was given these lines on standard input:

```
500 104 10 33686018 0 2172748161 0
500 104 10 67372036 0 50529027 0
50 104 10 33686018 0 2172748161 2 120 137
50 104 10 67372036 0 50529027 60 104 104 104 104 104 104 104 104 104 104 104 104 104 104 104 104 104 104 104 104 104 104 104 104 104 104 104 104 104 104 104 104 104 104 104 104 104 104 104 104 104 104 104 104 104 104 104 104 104 104 104 104 104 104 104 104 104 104 104 104
50 104 10 67372036 200 50529027 60 104 104 104 104 104 104 104 104 104 104 104 104 104 104 104 104 104 104 104 104 104 104 104 104 104 104 104 104 104 104 104 104 104 104 104 104 104 104 104 104 104 104 104 104 104 104 104 104 104 104 104 104 104 104 104 104 104 104 104 104
4294967295 104 10 33686018 0 2172748161 5 104 104 104 104 104
1000 360 100 101058054 3 2223277188 10 360 360 360 360 360 360 360 360 360 360
```

Each line of the output is the input, then, after `|`, the interval the BYE
packet is first scheduled after and that time, members and the average
compound RTCP packet size times 16 after the BYE packets, and the time
`OnExpire` schedules the BYE packet for, or `sent`:

```
500 104 10 33686018 0 2172748161 0 | 1042131400.936 11042131400.936 1 1664.000 12064144434.825
500 104 10 67372036 0 50529027 0 | 1058226094.383 11058226094.383 1 1664.000 sent
50 104 10 33686018 0 2172748161 2 120 137 | 1156071100.772 11156071100.772 3 1712.000 17067630544.840
50 104 10 67372036 0 50529027 60 104 104 104 104 104 104 104 104 104 104 104 104 104 104 104 104 104 104 104 104 104 104 104 104 104 104 104 104 104 104 104 104 104 104 104 104 104 104 104 104 104 104 104 104 104 104 104 104 104 104 104 104 104 104 104 104 104 104 104 104 | 1173925480.703 11173925480.703 61 1664.000 81064895734.977
50 104 10 67372036 200 50529027 60 104 104 104 104 104 104 104 104 104 104 104 104 104 104 104 104 104 104 104 104 104 104 104 104 104 104 104 104 104 104 104 104 104 104 104 104 104 104 104 104 104 104 104 104 104 104 104 104 104 104 104 104 104 104 104 104 104 104 104 104 | 1173925480.703 11173925480.703 61 1664.000 sent
4294967295 104 10 33686018 0 2172748161 5 104 104 104 104 104 | 1042131400.936 11042131400.936 6 1664.000 12064144434.825
1000 360 100 101058054 3 2223277188 10 360 360 360 360 360 360 360 360 360 360 | 1074320787.830 101074320787.830 11 5760.000 104410461035.190
```

The session takes the BYE packets of a compound RTCP packet together, and
updates the average compound RTCP packet size once with the size of the
compound packet; the test passes each BYE packet in a compound packet of its
own, of the size given. The session keeps the average scaled by 16 and drops
the fraction of a sixteenth with each update; the sizes are chosen so that
`OnReceive` leaves the average a whole number of octets after each, which the
session then keeps exactly. The intervals and times are compared as for
`rtcp_interval` above, from the time the participant decided to leave.
