/* AI-ASSISTED: test cases drafted with an AI assistant. */

/**
 * @file test_dns_writer.c
 * @brief Unit tests of the bounded message writer (src/dns/dns_writer.c): buffer limits, byte order,
 *        domain name encoding and resource record framing.
 *
 * Most of these are INTERNAL safety tests of the writer (no sentence of assignment.md describes a
 * buffer); the name rules follow the limits of the assignment (labels 1..63, names at most 255 octets
 * on the wire) and the byte layout follows RFC 1035 / the "Responses" section.
 */
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

#include "greatest.h"
#include "dns_writer.h"

static uint8_t buf[70000];

/** Fill the buffer with a canary so that a test can see that nothing was written. */
static void canary(void) {
    memset(buf, 0xEE, sizeof(buf));
}

/* ---- 1. buffer limits ---------------------------------------------------------------------------- */

/* Writing exactly up to the capacity works, the next byte fails and writes nothing. */
TEST write_up_to_capacity_then_one_more_fails(void) {
    DNSWriter w;
    static const uint8_t data[8] = {1, 2, 3, 4, 5, 6, 7, 8};

    canary();
    w_init(&w, buf, 8);
    w_bytes(&w, data, 8);
    ASSERT_FALSE(w.failed);
    ASSERT_EQ_FMT((size_t)8, w.off, "%zu");
    ASSERT_EQ(0, memcmp(buf, data, 8));
    ASSERT_EQ_FMT(0xEE, buf[8], "%d");                         /* nothing beyond the capacity */

    w_bytes(&w, data, 1);
    ASSERT(w.failed);
    ASSERT_EQ_FMT((size_t)8, w.off, "%zu");
    ASSERT_EQ_FMT(0xEE, buf[8], "%d");
    PASS();
}

/* A write that does not fit as a whole writes NOTHING (no partial write), even if part of it would fit. */
TEST oversized_write_is_not_partial(void) {
    DNSWriter w;
    static const uint8_t data[9] = {1, 2, 3, 4, 5, 6, 7, 8, 9};

    canary();
    w_init(&w, buf, 8);
    w_bytes(&w, data, 5);
    w_bytes(&w, data, 4);                                       /* 5 + 4 > 8 */
    ASSERT(w.failed);
    ASSERT_EQ_FMT((size_t)5, w.off, "%zu");
    ASSERT_EQ_FMT(0xEE, buf[5], "%d");
    PASS();
}

/* Zero capacity: any byte fails; an empty write is not an error. */
TEST zero_capacity(void) {
    DNSWriter w;
    uint8_t one = 1;

    canary();
    w_init(&w, buf, 0);
    w_bytes(&w, &one, 0);
    ASSERT_FALSE(w.failed);
    w_bytes(&w, &one, 1);
    ASSERT(w.failed);
    ASSERT_EQ_FMT((size_t)0, w.off, "%zu");
    ASSERT_EQ_FMT(0xEE, buf[0], "%d");
    PASS();
}

/* Sticky error: after the first failure nothing is written any more, even writes that would fit,
 * and w_init clears the state. */
TEST failure_is_sticky(void) {
    DNSWriter w;
    uint8_t one = 1;

    canary();
    w_init(&w, buf, 4);
    w_bytes(&w, "abcde", 5);                                    /* does not fit */
    ASSERT(w.failed);

    w_bytes(&w, &one, 1);                                       /* would fit, must not be written */
    w_u16(&w, 0x1234);
    w_u32(&w, 0x01020304);
    ASSERT_EQ_FMT((size_t)0, w.off, "%zu");
    ASSERT_EQ_FMT(0xEE, buf[0], "%d");
    ASSERT(w.failed);

    w_init(&w, buf, 4);                                         /* a fresh writer works again */
    ASSERT_FALSE(w.failed);
    w_bytes(&w, &one, 1);
    ASSERT_EQ_FMT((size_t)1, w.off, "%zu");
    PASS();
}

/* ---- integers in network byte order --------------------------------------------------------------------- */

TEST integers_are_written_in_network_byte_order(void) {
    DNSWriter w;

    canary();
    w_init(&w, buf, 32);
    w_u16(&w, 0x1234);
    w_u16(&w, 0x0000);
    w_u16(&w, 0xFFFF);
    w_u32(&w, 0x01020304);
    w_u32(&w, 0x80000000u);
    w_u32(&w, 0xFFFFFFFFu);
    static const uint8_t expected[] = {0x12, 0x34, 0x00, 0x00, 0xFF, 0xFF, 0x01, 0x02, 0x03, 0x04,
                                       0x80, 0x00, 0x00, 0x00, 0xFF, 0xFF, 0xFF, 0xFF};
    ASSERT_FALSE(w.failed);
    ASSERT_EQ_FMT(sizeof(expected), w.off, "%zu");
    ASSERT_EQ(0, memcmp(buf, expected, sizeof(expected)));
    PASS();
}

/* An integer that does not fit as a whole is not written byte by byte. */
TEST integer_that_does_not_fit_writes_nothing(void) {
    DNSWriter w;

    canary();
    w_init(&w, buf, 1);
    w_u16(&w, 0x1234);
    ASSERT(w.failed);
    ASSERT_EQ_FMT(0xEE, buf[0], "%d");

    w_init(&w, buf, 3);
    w_u32(&w, 0x01020304);
    ASSERT(w.failed);
    ASSERT_EQ_FMT((size_t)0, w.off, "%zu");
    ASSERT_EQ_FMT(0xEE, buf[0], "%d");
    PASS();
}

/* ---- 2. domain name encoding ----------------------------------------------------------------------------- */

/* Text of @p labels labels of @p len letters ('a') joined by dots, optionally with a trailing dot. */
static void dotted(char *out, size_t labels, size_t len, bool trailing_dot) {
    size_t pos = 0;
    for (size_t i = 0; i < labels; i++) {
        if (i > 0) out[pos++] = '.';
        memset(out + pos, 'a', len);
        pos += len;
    }
    if (trailing_dot) out[pos++] = '.';
    out[pos] = '\0';
}

typedef struct {
    const char *text;
    uint8_t wire[16];           /**< expected bytes */
    size_t wire_len;
} NameCase;

/* The exact bytes of valid names, with and without a trailing dot, the root, and capital letters kept. */
TEST names_are_encoded_to_exact_bytes(void) {
    static const NameCase cases[] = {
        {".",             {0}, 1},
        {"a",             {1, 'a', 0}, 3},
        {"a.",            {1, 'a', 0}, 3},
        {"example.com",   {7, 'e', 'x', 'a', 'm', 'p', 'l', 'e', 3, 'c', 'o', 'm', 0}, 13},
        {"example.com.",  {7, 'e', 'x', 'a', 'm', 'p', 'l', 'e', 3, 'c', 'o', 'm', 0}, 13},
        {"Ab.C",          {2, 'A', 'b', 1, 'C', 0}, 6},               /* case is preserved, not folded */
        {"my_host.x-y",   {7, 'm', 'y', '_', 'h', 'o', 's', 't', 3, 'x', '-', 'y', 0}, 13},
    };

    for (size_t i = 0; i < sizeof(cases) / sizeof(cases[0]); i++) {
        DNSWriter w;
        w_init(&w, buf, sizeof(buf));
        w_name(&w, cases[i].text);
        if (w.failed || w.off != cases[i].wire_len || memcmp(buf, cases[i].wire, cases[i].wire_len) != 0) {
            FAILm(cases[i].text);
        }
    }
    PASS();
}

/* Names that cannot be encoded: NULL, empty string, empty labels (leading dot, double dot, "..") are all
 * rejected through the sticky error flag. */
TEST invalid_names_are_rejected(void) {
    static const char *const bad[] = {"", ".example.com", "a..b", "example..com", "example.com..", "..", "...", ".."};
    DNSWriter w;

    w_init(&w, buf, sizeof(buf));
    w_name(&w, NULL);
    ASSERT(w.failed);

    for (size_t i = 0; i < sizeof(bad) / sizeof(bad[0]); i++) {
        w_init(&w, buf, sizeof(buf));
        w_name(&w, bad[i]);
        if (!w.failed) {
            FAILm(bad[i]);
        }
    }
    PASS();
}

/* Label length 63 is the largest, 64 is rejected. */
TEST label_of_63_is_accepted_and_64_is_rejected(void) {
    char name[100];
    DNSWriter w;

    dotted(name, 1, 63, false);
    w_init(&w, buf, sizeof(buf));
    w_name(&w, name);
    ASSERT_FALSE(w.failed);
    ASSERT_EQ_FMT((size_t)65, w.off, "%zu");                    /* 1 + 63 + root */
    ASSERT_EQ_FMT(63, buf[0], "%d");
    ASSERT_EQ_FMT(0, buf[64], "%d");

    dotted(name, 1, 64, false);
    w_init(&w, buf, sizeof(buf));
    w_name(&w, name);
    ASSERT(w.failed);
    PASS();
}

/* The wire form may have 255 octets (root included): 254 and 255 are encoded, 256 is rejected. The limit
 * is the same with a trailing dot. */
TEST wire_length_254_and_255_pass_256_fails(void) {
    char name[400];
    DNSWriter w;
    struct { size_t last_label; size_t wire; bool ok; } rows[] = {
        {60, 254, true}, {61, 255, true}, {62, 256, false}, {63, 257, false},
    };

    for (size_t i = 0; i < sizeof(rows) / sizeof(rows[0]); i++) {
        for (int dot = 0; dot < 2; dot++) {
            dotted(name, 3, 63, false);
            size_t n = strlen(name);
            name[n] = '.';
            memset(name + n + 1, 'a', rows[i].last_label);
            name[n + 1 + rows[i].last_label] = dot ? '.' : '\0';
            name[n + 2 + rows[i].last_label] = '\0';

            w_init(&w, buf, sizeof(buf));
            w_name(&w, name);
            if (w.failed == rows[i].ok) {
                printf("    wire length %zu, trailing dot %d\n", rows[i].wire, dot);
                FAILm("wrong accept/reject at the name length limit");
            }
            if (rows[i].ok && w.off != rows[i].wire) {
                FAILm("wrong wire length");
            }
        }
    }
    PASS();
}

/* 127 one-letter labels are 255 octets on the wire; one more is too long. */
TEST many_short_labels(void) {
    char name[400];
    DNSWriter w;

    dotted(name, 127, 1, false);
    w_init(&w, buf, sizeof(buf));
    w_name(&w, name);
    ASSERT_FALSE(w.failed);
    ASSERT_EQ_FMT((size_t)255, w.off, "%zu");

    dotted(name, 128, 1, false);
    w_init(&w, buf, sizeof(buf));
    w_name(&w, name);
    ASSERT(w.failed);
    PASS();
}

/* The name needs exactly its wire length of buffer: one byte less fails. */
TEST name_needs_exactly_its_wire_length(void) {
    DNSWriter w;

    w_init(&w, buf, 13);
    w_name(&w, "example.com");
    ASSERT_FALSE(w.failed);
    ASSERT_EQ_FMT((size_t)13, w.off, "%zu");

    w_init(&w, buf, 12);
    w_name(&w, "example.com");
    ASSERT(w.failed);
    PASS();
}

/* ---- 3. resource records ------------------------------------------------------------------------------------ */

/* w_owner: a text name is encoded, a wire name (with a compression pointer) is copied unchanged, and the
 * text wins when both are given. */
TEST owner_from_text_or_wire(void) {
    DNSWriter w;
    static const uint8_t wire[] = {3, 'w', 'w', 'w', 0xC0, 0x0C};

    w_init(&w, buf, sizeof(buf));
    w_owner(&w, NULL, 0, "a.b");
    static const uint8_t from_text[] = {1, 'a', 1, 'b', 0};
    ASSERT_EQ_FMT(sizeof(from_text), w.off, "%zu");
    ASSERT_EQ(0, memcmp(buf, from_text, sizeof(from_text)));

    w_init(&w, buf, sizeof(buf));
    w_owner(&w, wire, sizeof(wire), NULL);
    ASSERT_EQ_FMT(sizeof(wire), w.off, "%zu");
    ASSERT_EQ(0, memcmp(buf, wire, sizeof(wire)));

    w_init(&w, buf, sizeof(buf));
    w_owner(&w, wire, sizeof(wire), "x");                       /* text takes precedence */
    ASSERT_EQ_FMT((size_t)3, w.off, "%zu");
    ASSERT_EQ_FMT(1, buf[0], "%d");

    w_init(&w, buf, 4);
    w_owner(&w, wire, sizeof(wire), NULL);                      /* does not fit */
    ASSERT(w.failed);
    PASS();
}

/* The RR header is TYPE, CLASS IN, TTL and a reserved RDLENGTH of 0; the returned offset points at it. */
TEST rr_begin_writes_the_header_and_reserves_rdlength(void) {
    DNSWriter w;

    canary();
    w_init(&w, buf, sizeof(buf));
    size_t pos = w_rr_begin(&w, 28, 0x00000E10);
    static const uint8_t expected[] = {0, 28, 0, 1, 0x00, 0x00, 0x0E, 0x10, 0, 0};
    ASSERT_EQ_FMT(sizeof(expected), w.off, "%zu");
    ASSERT_EQ(0, memcmp(buf, expected, sizeof(expected)));
    ASSERT_EQ_FMT((size_t)8, pos, "%zu");                       /* offset of RDLENGTH */
    ASSERT_EQ_FMT((uint16_t)0, w.an, "%u");                     /* not counted before the commit */
    PASS();
}

/* rr_commit fills RDLENGTH with the RDATA written since and counts the record in ITS section only. */
TEST commit_sets_rdlength_and_counts_the_right_section(void) {
    DNSWriter w;

    canary();
    w_init(&w, buf, sizeof(buf));

    size_t p1 = w_rr_begin(&w, 1, 60);                          /* RDATA of 4 octets */
    w_u32(&w, 0xC0A80101);
    rr_commit(&w, p1, &w.an);

    size_t p2 = w_rr_begin(&w, 16, 60);                         /* empty RDATA */
    rr_commit(&w, p2, &w.ns);

    size_t p3 = w_rr_begin(&w, 2, 60);                          /* RDATA of 3 octets */
    w_bytes(&w, "abc", 3);
    rr_commit(&w, p3, &w.ar);

    ASSERT_FALSE(w.failed);
    ASSERT_EQ_FMT((uint16_t)1, w.an, "%u");
    ASSERT_EQ_FMT((uint16_t)1, w.ns, "%u");
    ASSERT_EQ_FMT((uint16_t)1, w.ar, "%u");
    ASSERT_EQ_FMT(4, (buf[p1] << 8) | buf[p1 + 1], "%d");
    ASSERT_EQ_FMT(0, (buf[p2] << 8) | buf[p2 + 1], "%d");
    ASSERT_EQ_FMT(3, (buf[p3] << 8) | buf[p3 + 1], "%d");
    PASS();
}

/* Several records of one section are counted one by one. */
TEST several_records_increase_the_count(void) {
    DNSWriter w;

    w_init(&w, buf, sizeof(buf));
    for (int i = 0; i < 5; i++) {
        size_t p = w_rr_begin(&w, 1, 60);
        w_u32(&w, (uint32_t)i);
        rr_commit(&w, p, &w.an);
    }
    ASSERT_EQ_FMT((uint16_t)5, w.an, "%u");
    ASSERT_EQ_FMT((uint16_t)0, w.ns, "%u");
    ASSERT_EQ_FMT((size_t)5 * 14, w.off, "%zu");                /* 10 header + 4 RDATA each */
    PASS();
}

/* RDLENGTH is a 16-bit field: 65535 octets of RDATA are fine, 65536 are an error and the record
 * is not counted. */
TEST rdlength_limit(void) {
    DNSWriter w;
    static uint8_t zeros[65536];

    w_init(&w, buf, sizeof(buf));
    size_t p = w_rr_begin(&w, 16, 0);
    w_bytes(&w, zeros, 65535);
    rr_commit(&w, p, &w.an);
    ASSERT_FALSE(w.failed);
    ASSERT_EQ_FMT((uint16_t)1, w.an, "%u");
    ASSERT_EQ_FMT(0xFFFF, (buf[p] << 8) | buf[p + 1], "%d");

    w_init(&w, buf, sizeof(buf));
    p = w_rr_begin(&w, 16, 0);
    w_bytes(&w, zeros, 65536);
    rr_commit(&w, p, &w.an);
    ASSERT(w.failed);
    ASSERT_EQ_FMT((uint16_t)0, w.an, "%u");
    PASS();
}

/* A record whose bytes did not fit is NOT counted: the writer is failed and the section count stays. */
TEST record_that_did_not_fit_is_not_counted(void) {
    DNSWriter w;

    w_init(&w, buf, 12);                                         /* header 10 + RDATA 4 does not fit */
    size_t p = w_rr_begin(&w, 1, 60);
    w_u32(&w, 1);
    rr_commit(&w, p, &w.an);
    ASSERT(w.failed);
    ASSERT_EQ_FMT((uint16_t)0, w.an, "%u");

    w_init(&w, buf, 10);                                         /* the header fits exactly: committed, counted */
    p = w_rr_begin(&w, 1, 60);
    rr_commit(&w, p, &w.an);
    ASSERT_FALSE(w.failed);
    ASSERT_EQ_FMT((uint16_t)1, w.an, "%u");

    w_init(&w, buf, 9);                                          /* not even the header fits */
    p = w_rr_begin(&w, 1, 60);
    rr_commit(&w, p, &w.an);
    ASSERT(w.failed);
    ASSERT_EQ_FMT((uint16_t)0, w.an, "%u");
    PASS();
}

/* The 16-bit section counter does not wrap: at 65535 the next commit fails and the count stays. */
TEST section_counter_does_not_overflow(void) {
    DNSWriter w;

    w_init(&w, buf, sizeof(buf));
    w.an = 65535;
    size_t p = w_rr_begin(&w, 1, 60);
    rr_commit(&w, p, &w.an);
    ASSERT(w.failed);
    ASSERT_EQ_FMT((uint16_t)65535, w.an, "%u");
    PASS();
}

/* A bad RDLENGTH position (behind the write offset) is an error and nothing is counted. */
TEST commit_with_a_bad_position_fails(void) {
    DNSWriter w;

    w_init(&w, buf, sizeof(buf));
    w_u16(&w, 1);
    rr_commit(&w, 100, &w.an);                                   /* beyond the write offset */
    ASSERT(w.failed);
    ASSERT_EQ_FMT((uint16_t)0, w.an, "%u");

    w_init(&w, buf, sizeof(buf));
    w_u16(&w, 1);
    rr_commit(&w, 1, &w.an);                                     /* fewer than 2 octets for RDLENGTH */
    ASSERT(w.failed);
    PASS();
}

/* A writer that already failed neither counts nor touches RDLENGTH. */
TEST commit_on_a_failed_writer_does_nothing(void) {
    DNSWriter w;

    canary();
    w_init(&w, buf, sizeof(buf));
    size_t p = w_rr_begin(&w, 1, 60);
    w.failed = true;
    rr_commit(&w, p, &w.an);
    ASSERT_EQ_FMT((uint16_t)0, w.an, "%u");
    PASS();
}

SUITE(buffer_limits) {
    RUN_TEST(write_up_to_capacity_then_one_more_fails);
    RUN_TEST(oversized_write_is_not_partial);
    RUN_TEST(zero_capacity);
    RUN_TEST(failure_is_sticky);
    RUN_TEST(integers_are_written_in_network_byte_order);
    RUN_TEST(integer_that_does_not_fit_writes_nothing);
}

SUITE(name_encoding) {
    RUN_TEST(names_are_encoded_to_exact_bytes);
    RUN_TEST(invalid_names_are_rejected);
    RUN_TEST(label_of_63_is_accepted_and_64_is_rejected);
    RUN_TEST(wire_length_254_and_255_pass_256_fails);
    RUN_TEST(many_short_labels);
    RUN_TEST(name_needs_exactly_its_wire_length);
}

SUITE(resource_records) {
    RUN_TEST(owner_from_text_or_wire);
    RUN_TEST(rr_begin_writes_the_header_and_reserves_rdlength);
    RUN_TEST(commit_sets_rdlength_and_counts_the_right_section);
    RUN_TEST(several_records_increase_the_count);
    RUN_TEST(rdlength_limit);
    RUN_TEST(record_that_did_not_fit_is_not_counted);
    RUN_TEST(section_counter_does_not_overflow);
    RUN_TEST(commit_with_a_bad_position_fails);
    RUN_TEST(commit_on_a_failed_writer_does_nothing);
}

GREATEST_MAIN_DEFS();

int main(int argc, char **argv) {
    GREATEST_MAIN_BEGIN();
    RUN_SUITE(buffer_limits);
    RUN_SUITE(name_encoding);
    RUN_SUITE(resource_records);
    GREATEST_MAIN_END();
}
