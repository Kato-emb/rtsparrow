/*
 * Runs the code of RFC 3550, Appendix A, and writes what it reads, writes and
 * calculates.
 *
 * The code of the RFC is not in this repository. `cargo xtask appendix-a` takes it
 * out of the text of the RFC, into the files included below.
 *
 * Usage: harness <fixtures directory>
 */
#include <arpa/inet.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/types.h>

/* The definitions are "only valid for 32-bit big-endian" architectures. This has
 * GCC read and write the members of the structures as such an architecture does. */
#pragma scalar_storage_order big-endian
#include "definitions.h"
#pragma scalar_storage_order default

#define MAX_PACKET 2048

typedef struct {
    size_t len;
    union {
        unsigned char octets[MAX_PACKET];
        u_int32 words[MAX_PACKET / 4];
    };
} packet_t;

static const char *fixtures;

static FILE *open_fixture(const char *name, const char *mode)
{
    char path[4096];
    snprintf(path, sizeof path, "%s/%s", fixtures, name);
    FILE *file = fopen(path, mode);
    if (file == NULL) {
        perror(path);
        exit(1);
    }
    return file;
}

static packet_t from_fixture(const char *name)
{
    char file_name[256];
    snprintf(file_name, sizeof file_name, "%s.bin", name);
    packet_t packet = {0};
    FILE *file = open_fixture(file_name, "rb");
    packet.len = fread(packet.octets, 1, MAX_PACKET, file);
    fclose(file);
    return packet;
}

static packet_t from_hex(const char *hex)
{
    packet_t packet = {0};
    int read;
    while (sscanf(hex, " %2hhx%n", &packet.octets[packet.len], &read) == 1) {
        packet.len++;
        hex += read;
    }
    return packet;
}

static void write_fixture(const char *name, const packet_t *packet)
{
    FILE *file = open_fixture(name, "wb");
    fwrite(packet->octets, 1, packet->len, file);
    fclose(file);
}

static void print_hex(FILE *out, const void *octets, size_t len)
{
    for (size_t i = 0; i < len; i++)
        fprintf(out, "%02x", ((const unsigned char *)octets)[i]);
}

/* The structures. */

static void read_rtp(FILE *out, const char *name, packet_t packet)
{
    rtp_hdr_t *h = (rtp_hdr_t *)packet.octets;
    fprintf(out, "%s\n v=%d p=%d x=%d cc=%d m=%d pt=%d seq=%d ts=%u ssrc=0x%x", name,
            h->version, h->p, h->x, h->cc, h->m, h->pt, h->seq, h->ts, h->ssrc);
    for (int i = 0; i < h->cc; i++)
        fprintf(out, " csrc[%d]=0x%x", i, h->csrc[i]);
    fprintf(out, "\n");
}

/* Reads the first packet, an SR or an RR. */
static void read_report(FILE *out, const char *name, packet_t packet)
{
    rtcp_t *r = (rtcp_t *)packet.octets;
    rtcp_rr_t *rr;
    fprintf(out, "%s\n v=%d p=%d count=%d pt=%d len=%d", name, r->common.version, r->common.p,
            r->common.count, r->common.pt, r->common.length);
    if (r->common.pt == RTCP_SR) {
        fprintf(out, " ssrc=0x%x ntp=%u.%u ts=%u psent=%u osent=%u", r->r.sr.ssrc,
                r->r.sr.ntp_sec, r->r.sr.ntp_frac, r->r.sr.rtp_ts, r->r.sr.psent,
                r->r.sr.osent);
        rr = r->r.sr.rr;
    } else {
        fprintf(out, " ssrc=0x%x", r->r.rr.ssrc);
        rr = r->r.rr.rr;
    }
    fprintf(out, "\n");
    for (int i = 0; i < r->common.count; i++)
        fprintf(out, " ssrc=0x%x fraction=%d lost=%d last_seq=%u jit=%u lsr=%u dlsr=%u\n",
                rr[i].ssrc, rr[i].fraction, rr[i].lost, rr[i].last_seq, rr[i].jitter,
                rr[i].lsr, rr[i].dlsr);
}

static void structures(void)
{
    /* CSRC identifiers that differ in the other byte order. */
    packet_t csrc = from_hex("82e01234 12345678 89abcdef 01020304 05060708 aabb");
    write_fixture("appendix_a/csrc.bin", &csrc);

    /* Cumulative numbers of packets lost: -1, -5, 65536, 66051, and both limits. */
    packet_t lost = from_hex("86c90025 01020304"
                             "00000001 01ffffff 00000011 00000012 00000013 00000014"
                             "00000002 02fffffb 00000021 00000022 00000023 00000024"
                             "00000003 03010000 00000031 00000032 00000033 00000034"
                             "00000004 04010203 00000041 00000042 00000043 00000044"
                             "00000005 057fffff 00000051 00000052 00000053 00000054"
                             "00000006 06800000 00000061 00000062 00000063 00000064");
    write_fixture("appendix_a/cumulative-lost.bin", &lost);

    FILE *out = open_fixture("appendix_a/structures.txt", "w");
    read_rtp(out, "bark/rtp-marker", from_fixture("bark/rtp-marker"));
    read_rtp(out, "rtpsend/rtp-fields", from_fixture("rtpsend/rtp-fields"));
    read_report(out, "bark/sr-sdes", from_fixture("bark/sr-sdes"));
    read_report(out, "rtpsend/rr-blocks", from_fixture("rtpsend/rr-blocks"));
    read_report(out, "encoder/sr-blocks", from_fixture("encoder/sr-blocks"));
    read_rtp(out, "appendix_a/csrc", csrc);
    read_report(out, "appendix_a/cumulative-lost", lost);
    fclose(out);
}

/* A.2, which reads a compound packet of `len` words at `r`. */

static int is_valid(rtcp_t *r, u_int32 len)
{
    rtcp_t *end;
#include "a2.h"
    return 1;
}

static int packet_is_valid(packet_t packet)
{
    /* A.2 reads the first two octets as one integer, not through a structure, so
     * they have to be in the byte order of this host. It does not read them again. */
    u_int16 *first = (u_int16 *)packet.octets;
    *first = ntohs(*first);
    return is_valid((rtcp_t *)packet.octets, packet.len / 4);
}

static void print_validity(FILE *out, const char *name, packet_t packet)
{
    fprintf(out, "%s %s ", name, packet_is_valid(packet) ? "valid" : "invalid");
    print_hex(out, packet.octets, packet.len);
    fprintf(out, "\n");
}

static void validity(void)
{
    static const char *const names[] = {
        "bark/sr-sdes",         "rtpsend/rr-blocks",
        "rtpsend/rr-31-blocks", "rtpsend/sdes-items",
        "rtpsend/sdes-chunks",  "rtpsend/sdes-no-chunks",
        "rtpsend/sdes-no-items", "rtpsend/sdes-text-255",
        "rtpsend/bye-sources",  "rtpsend/bye-no-sources",
        "rtpsend/compound",     "encoder/sr-blocks",
        "encoder/sdes-padded",  "encoder/sdes-unregistered-item",
        "encoder/bye-reason",   "encoder/bye-reason-null-padded",
    };
    /* An RR packet with no blocks and a BYE packet, with one mistake each. */
    static const struct {
        const char *name;
        const char *hex;
    } broken[] = {
        {"no-mistake", "80c90001 01020304 81cb0001 01020304"},
        {"version-1-in-first", "40c90001 01020304 81cb0001 01020304"},
        {"version-1-in-second", "80c90001 01020304 41cb0001 01020304"},
        {"length-past-the-end", "80c90001 01020304 81cb0002 01020304"},
        {"length-too-short", "80c90001 01020304 81cb0000 01020304"},
        {"first-is-app", "80cc0002 01020304 61626364 81cb0001 01020304"},
        {"second-is-unknown", "80c90001 01020304 81cd0001 01020304"},
        {"padding-in-first", "a0c90002 01020304 00000004 81cb0001 01020304"},
        {"padding-in-only", "a0c90002 01020304 00000004"},
        {"padding-in-second-of-three",
         "80c90001 01020304 a1cb0002 01020304 00000004 81cb0001 01020304"},
        {"padding-in-last", "80c90001 01020304 a1cb0002 01020304 00000004"},
        {"padding-count-0", "80c90001 01020304 a1cb0002 01020304 00000000"},
        {"padding-count-3", "80c90001 01020304 a1cb0002 01020304 00000003"},
        {"padding-count-12", "80c90001 01020304 a1cb0002 01020304 0000000c"},
    };

    FILE *out = open_fixture("appendix_a/compound-packets.txt", "w");
    for (size_t i = 0; i < sizeof names / sizeof *names; i++)
        print_validity(out, names[i], from_fixture(names[i]));
    for (size_t i = 0; i < sizeof broken / sizeof *broken; i++)
        print_validity(out, broken[i].name, from_hex(broken[i].hex));
    fclose(out);

    /* The second octets that A.2 takes for an SR or an RR. In an RTP data packet,
     * this octet has the marker bit and the payload type. */
    out = open_fixture("appendix_a/reserved-payload-types.txt", "w");
    for (int octet = 0; octet < 256; octet++) {
        packet_t packet = from_hex("80000001 01020304");
        packet.octets[1] = octet;
        if (packet_is_valid(packet))
            fprintf(out, "%d\n", octet);
    }
    fclose(out);
}

/* A.4 and A.5. A line has the SSRC of each chunk, and `<type>=<text>` for each item. */

static FILE *sdes_out;

static source *find_member(u_int32 src)
{
    fprintf(sdes_out, " 0x%x", src);
    return NULL;
}

static void member_sdes(source *s, int type, char *data, int length)
{
    (void)s;
    fprintf(sdes_out, " %d=", type);
    print_hex(sdes_out, data, length);
}

static void invalid_packet_format(void)
{
    fprintf(sdes_out, " invalid");
}

#include "a4.h"
#include "a5.h"

/* Reads the packet at octet `start`, an SDES packet. */
static void read_sdes(const char *name, packet_t packet, size_t start)
{
    fprintf(sdes_out, "%s", name);
    rtp_read_sdes((rtcp_t *)(packet.octets + start));
    fprintf(sdes_out, "\n");
}

static void sdes(void)
{
    /* Between them, the chunks need every number of null octets, from 1 to 4. */
    static struct {
        u_int32 src;
        int argc;
        rtcp_sdes_type_t type[2];
        char *value[2];
        int length[2];
    } chunks[] = {
        {0x01020304, 1, {RTCP_SDES_CNAME}, {"a"}, {1}},
        {0x05060708, 1, {RTCP_SDES_CNAME}, {"bc"}, {2}},
        {0x090a0b0c, 1, {RTCP_SDES_CNAME}, {"def"}, {3}},
        {0x0d0e0f10, 2, {RTCP_SDES_CNAME, RTCP_SDES_NAME}, {"gh", "ij"}, {2, 2}},
        {0x11121314, 2, {RTCP_SDES_CNAME, RTCP_SDES_TOOL}, {"klmn", "opqrs"}, {4, 5}},
        {0x15161718, 2, {RTCP_SDES_CNAME, RTCP_SDES_NOTE}, {"t", "uvw"}, {1, 3}},
    };
    int count = sizeof chunks / sizeof *chunks;

    sdes_out = open_fixture("appendix_a/sdes.txt", "w");
    /* Not zeros, so that the null octets can only come from A.4. */
    packet_t packet;
    memset(&packet, 0xff, sizeof packet);
    rtcp_t *r = (rtcp_t *)packet.octets;
    char *b = (char *)&r->r.sdes;
    fprintf(sdes_out, "input-of-a4");
    for (int i = 0; i < count; i++) {
        find_member(chunks[i].src);
        for (int j = 0; j < chunks[i].argc; j++)
            member_sdes(NULL, chunks[i].type[j], chunks[i].value[j], chunks[i].length[j]);
        b = rtp_write_sdes(b, chunks[i].src, chunks[i].argc, chunks[i].type, chunks[i].value,
                           chunks[i].length);
    }
    fprintf(sdes_out, "\n");
    packet.len = b - (char *)packet.octets;
    r->common.version = RTP_VERSION;
    r->common.p = 0;
    r->common.count = count;
    r->common.pt = RTCP_SDES;
    r->common.length = packet.len / 4 - 1;
    write_fixture("appendix_a/sdes-null-octets.bin", &packet);

    read_sdes("appendix_a/sdes-null-octets", packet, 0);
    /* After the SR packet of 28 octets. */
    read_sdes("bark/sr-sdes", from_fixture("bark/sr-sdes"), 28);
    /* After the RR packet of 8 octets. */
    read_sdes("rtpsend/compound", from_fixture("rtpsend/compound"), 8);
    static const char *const names[] = {
        "rtpsend/sdes-items",    "rtpsend/sdes-chunks",   "rtpsend/sdes-no-chunks",
        "rtpsend/sdes-no-items", "rtpsend/sdes-text-255", "encoder/sdes-padded",
        "encoder/sdes-unregistered-item",
    };
    for (size_t i = 0; i < sizeof names / sizeof *names; i++)
        read_sdes(names[i], from_fixture(names[i]), 0);
    fclose(sdes_out);
}

/* The inputs of the calculations. Not the generator of the C library, which could give
 * others elsewhere: this is SplitMix64. */

static uint64_t generator;

static uint64_t next_random(void)
{
    generator += 0x9e3779b97f4a7c15;
    uint64_t z = generator;
    z = (z ^ (z >> 30)) * 0xbf58476d1ce4e5b9;
    z = (z ^ (z >> 27)) * 0x94d049bb133111eb;
    return z ^ (z >> 31);
}

/* From `first` to `last`, both included. */
static int between(int first, int last)
{
    return first + next_random() % (last - first + 1);
}

/* From 1 to 2^bits - 1, with every number of bits as likely as the others. */
static int up_to_bits(int bits)
{
    int highest = 1 << between(0, bits - 1);
    return highest + between(0, highest - 1);
}

/* A.7. In place of a number of the C library, it gets the random number of the input,
 * a fraction in units of 2^-32. */

static uint32_t random_fraction;

#define drand48() (random_fraction / 4294967296.)
#include "a7.h"
#undef drand48

static void print_interval(FILE *out, int members, int senders, int rtcp_bw, int we_sent,
                           int avg_rtcp_size, int initial, uint32_t random)
{
    random_fraction = random;
    fprintf(out, "%d %d %d %d %d %d %u %.12f\n", members, senders, rtcp_bw, we_sent,
            avg_rtcp_size, initial, random,
            rtcp_interval(members, senders, rtcp_bw, we_sent, avg_rtcp_size, initial));
}

static void intervals(void)
{
    FILE *out = open_fixture("appendix_a/interval.txt", "w");
    /* The share of the senders is just below 1/4 of the members, 1/4, and just above. */
    for (int senders = 249; senders <= 251; senders++)
        for (int we_sent = 0; we_sent <= 1; we_sent++)
            for (int initial = 0; initial <= 1; initial++)
                print_interval(out, 1000, senders, 4000, we_sent, 100, initial, 1u << 31);
    /* The minimum, and 33 seconds, with both limits of the random number. */
    for (int initial = 0; initial <= 1; initial++) {
        print_interval(out, 1, 0, 4000, 0, 100, initial, 0);
        print_interval(out, 1, 0, 4000, 0, 100, initial, UINT32_MAX);
        print_interval(out, 1000, 10, 4000, 0, 100, initial, 0);
        print_interval(out, 1000, 10, 4000, 0, 100, initial, UINT32_MAX);
    }
    generator = 1;
    for (int i = 0; i < 1000; i++) {
        int members = up_to_bits(24);
        int quarter = members / 4;
        int senders;
        switch (between(0, 3)) {
        case 0: /* Next to the share of 1/4, where the calculation changes. */
            senders = quarter + between(0, 1);
            break;
        case 1:
            senders = between(0, members);
            break;
        default:
            senders = between(0, quarter);
        }
        int rtcp_bw = up_to_bits(24);
        int we_sent = between(0, 1);
        int avg_rtcp_size = between(28, 1527);
        int initial = between(0, 1);
        print_interval(out, members, senders, rtcp_bw, we_sent, avg_rtcp_size, initial,
                       next_random());
    }
    fclose(out);
}

/* A.1, A.3 and A.8, for the packets from one source. A.3 and A.8 are statements, not
 * functions: the variables that they use without a definition are defined here. */

#include "a1.h"

typedef struct {
    u_int16 seq;
    u_int32 ts;
    uint64_t arrival; /* In timestamp units, without a wrap. */
} arrival_t;

static void update_jitter(source *s, const rtp_hdr_t *r, u_int32 arrival)
{
#include "a8-difference.h"
#include "a8-jitter.h"
}

static void receive(FILE *out, source *s, arrival_t packet)
{
    if (!update_seq(s, packet.seq)) {
        fprintf(stderr, "A.1 does not count sequence number %d\n", packet.seq);
        exit(1);
    }
    rtp_hdr_t header = {.ts = packet.ts};
    update_jitter(s, &header, packet.arrival);
    fprintf(out, "%s%u:%u:%llu", s->received == 1 ? "" : " ", packet.seq, packet.ts,
            (unsigned long long)packet.arrival);
}

static void receive_first(FILE *out, source *s, arrival_t packet)
{
    *s = (source){0};
    init_seq(s, packet.seq);
    /* The source is valid from the first packet of the file. */
    s->probation = 0;
    receive(out, s, packet);
    /* There is no packet before it, and A.8 does not say what to do then. */
    s->jitter = 0;
}

static void report(FILE *out, source *s)
{
    u_int32 extended_max, expected, expected_interval, received_interval;
    int lost, lost_interval, fraction;
    rtcp_rr_t block;
    rtcp_rr_t *rr = &block;
#include "a3-expected.h"
#include "a3-lost.h"
#include "a3-fraction.h"
#include "a8-report.h"
    fprintf(out, " =%u,%d,%d,%u", extended_max, lost, fraction, rr->jitter);
}

/* One in four is so close to `modulus`, a power of 2, that it wraps around soon. */
static uint64_t start_below(uint64_t modulus, int close)
{
    return between(0, 3) == 0 ? modulus - between(1, close) : next_random() % modulus;
}

static void random_reception(FILE *out)
{
    source s;
    arrival_t packet;
    packet.seq = start_below(1 << 16, 40);
    packet.ts = start_below(1ull << 32, 2000);
    /* A.8 gets the low 32 bits. */
    packet.arrival = start_below(1ull << 32, 2000) + ((uint64_t)between(0, 3) << 32);
    u_int16 highest = packet.seq;
    int count = between(2, 32);
    for (int i = 0; i < count; i++) {
        if (i > 0) {
            int choice = between(0, 15);
            if (choice < 10) /* In order. */
                packet.seq = ++highest;
            else if (choice < 12) /* A short gap. */
                packet.seq = highest += between(2, 9);
            else if (choice == 12) /* Any gap that is not a jump. */
                packet.seq = highest += between(2, 2999);
            else if (choice == 13) /* A duplicate. */
                packet.seq = highest;
            else /* Late, or a duplicate of a late packet. */
                packet.seq = highest - between(1, 99);

            packet.arrival += between(0, 3) == 0 ? between(0, 800) : 160;
            choice = between(0, 15);
            if (choice == 0) /* A large difference, in either direction. */
                packet.ts += up_to_bits(24);
            else if (choice == 1)
                packet.ts -= up_to_bits(24);
            else if (choice > 3)
                packet.ts += 160;
            receive(out, &s, packet);
        } else {
            receive_first(out, &s, packet);
        }
        if (i == count - 1 || between(0, 7) == 0)
            report(out, &s);
        /* Another report, with no packet since the last one. */
        if (between(0, 63) == 0)
            report(out, &s);
    }
    fprintf(out, "\n");
}

static void receptions(void)
{
    FILE *out = open_fixture("appendix_a/reception.txt", "w");
    source s;
    /* Three packets lost of six, the last one late by 80. Then one of three. */
    receive_first(out, &s, (arrival_t){100, 0, 1000});
    receive(out, &s, (arrival_t){101, 160, 1160});
    receive(out, &s, (arrival_t){105, 800, 1880});
    report(out, &s);
    receive(out, &s, (arrival_t){106, 960, 2040});
    receive(out, &s, (arrival_t){108, 1280, 2360});
    report(out, &s);
    fprintf(out, "\n");
    /* A wrap around, with a late packet from before it and a duplicate. */
    receive_first(out, &s, (arrival_t){65534, 0, 1000});
    receive(out, &s, (arrival_t){0, 320, 1320});
    receive(out, &s, (arrival_t){65535, 160, 1400});
    receive(out, &s, (arrival_t){0, 320, 1400});
    receive(out, &s, (arrival_t){1, 480, 1480});
    report(out, &s);
    report(out, &s);
    fprintf(out, "\n");

    generator = 2;
    for (int i = 0; i < 1000; i++)
        random_reception(out);
    fclose(out);
}

/* A.7, for what a packet that is sent or received changes. The types, the constants
 * and the functions that it uses without a definition are defined here, as the text
 * before the code of A.7 says. None of them calculates. That text does not have
 * `time_tp` and `FALSE`. */

typedef double time_tp;
typedef enum { EVENT_REPORT, EVENT_BYE } event;
typedef struct {
    enum { PACKET_RTCP_REPORT, PACKET_RTP, PACKET_BYE } type;
    int size;
} packet;
#define FALSE 0

static int sent_size;
static double scheduled;

static event TypeOfEvent(event e) { return e; }
static int SentPacketSize(event e) { return sent_size; }
static void SendRTCPReport(event e) {}
static void SendBYEPacket(event e) {}
static void Schedule(double t, event e) {}
static void Reschedule(double t, event e) { scheduled = t; }
static int PacketType(packet p) { return p.type; }
static int ReceivedPacketSize(packet p) { return p.size; }
/* Every packet is from a member that is not a sender. */
static int NewMember(packet p) { return 0; }
static int NewSender(packet p) { return 1; }
static void AddMember(packet p) {}
static void RemoveMember(packet p) {}
static void AddSender(packet p) {}
static void RemoveSender(packet p) {}

#include "a7-expire.h"
#include "a7-receive.h"

static void send_report(FILE *out, double *avg_rtcp_size, int size)
{
    /* The interval is the shortest one, of 2 seconds, and is over after 10. Not for
     * EVENT_BYE, for which A.7 ends the program. */
    int pmembers = 1, initial = 0;
    double tp = 0;
    random_fraction = 0;
    sent_size = size;
    OnExpire(EVENT_REPORT, 1, 0, 4000, 0, avg_rtcp_size, &initial, 10, &tp, &pmembers);
    fprintf(out, " sent:%d=%.12f", size, *avg_rtcp_size);
}

static void receive_packet(FILE *out, double *avg_rtcp_size, packet p)
{
    int members = 2, pmembers = 2, senders = 0;
    double tp = 0;
    OnReceive(p, EVENT_REPORT, &members, &pmembers, &senders, avg_rtcp_size, &tp, 1, 2);
    fprintf(out, " %s:%d=%.12f", p.type == PACKET_BYE ? "bye" : "received", p.size,
            *avg_rtcp_size);
}

static void random_average(FILE *out, int count)
{
    /* In sixteenths of an octet, as this crate has it. */
    int sixteenths = between(28 * 16, 1527 * 16);
    double avg_rtcp_size = sixteenths / 16.;
    fprintf(out, "%d", sixteenths);
    for (int i = 0; i < count; i++) {
        int size = between(28, 1527);
        switch (between(0, 2)) {
        case 0:
            send_report(out, &avg_rtcp_size, size);
            break;
        case 1:
            receive_packet(out, &avg_rtcp_size, (packet){PACKET_RTCP_REPORT, size});
            break;
        default:
            receive_packet(out, &avg_rtcp_size, (packet){PACKET_BYE, size});
        }
    }
    fprintf(out, "\n");
}

static void averages(void)
{
    FILE *out = open_fixture("appendix_a/average.txt", "w");
    /* 52 octets, then three packets of 48. */
    double avg_rtcp_size = 52;
    fprintf(out, "832");
    receive_packet(out, &avg_rtcp_size, (packet){PACKET_RTCP_REPORT, 48});
    send_report(out, &avg_rtcp_size, 48);
    receive_packet(out, &avg_rtcp_size, (packet){PACKET_BYE, 48});
    fprintf(out, "\n");

    generator = 3;
    for (int i = 0; i < 1000; i++)
        random_average(out, 1);
    for (int i = 0; i < 50; i++)
        random_average(out, 40);
    fclose(out);
}

/* The times are in nanoseconds. `members` is without the source of the BYE packet. */
static void print_reverse(FILE *out, int members, int pmembers, uint64_t tc, uint64_t tn,
                          uint64_t tp)
{
    fprintf(out, "%d %d %llu %llu %llu", members, pmembers, (unsigned long long)tc,
            (unsigned long long)tn, (unsigned long long)tp);
    int senders = 0;
    double avg_rtcp_size = 100, new_tp = tp / 1e9;
    members++;
    scheduled = tn / 1e9;
    OnReceive((packet){PACKET_BYE, 100}, EVENT_REPORT, &members, &pmembers, &senders,
              &avg_rtcp_size, &new_tp, tc / 1e9, tn / 1e9);
    fprintf(out, " %.12f %.12f %d\n", scheduled, new_tp, pmembers);
}

static void reverse_reconsiderations(void)
{
    const uint64_t second = 1000000000;
    FILE *out = open_fixture("appendix_a/reverse.txt", "w");
    print_reverse(out, 3, 5, second, 2052070335, 0);
    /* The BYE packet comes after tn. */
    print_reverse(out, 3, 5, 3 * second, 2 * second, 0);

    generator = 4;
    for (int i = 0; i < 1000; i++) {
        int pmembers = 1 + up_to_bits(24);
        int members;
        switch (between(0, 7)) {
        case 0: /* Not below pmembers: nothing changes. */
            members = pmembers + between(0, 9);
            break;
        case 1:
            members = pmembers - 1;
            break;
        default:
            members = between(1, pmembers - 1);
        }
        uint64_t tp = between(0, 999999) * second + between(0, 999999999);
        uint64_t interval = up_to_bits(10) * second + between(0, 999999999);
        uint64_t tn = tp + interval;
        uint64_t tc = (between(0, 15) == 0 ? tn : tp) + next_random() % interval;
        print_reverse(out, members, pmembers, tc, tn, tp);
    }
    fclose(out);
}

int main(int argc, char **argv)
{
    if (argc != 2) {
        fprintf(stderr, "usage: harness <fixtures directory>\n");
        return 1;
    }
    fixtures = argv[1];
    structures();
    validity();
    sdes();
    intervals();
    receptions();
    averages();
    reverse_reconsiderations();
    return 0;
}
