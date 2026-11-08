/* AI-ASSISTED: test cases drafted with an AI assistant. */

/**
 * @file test_dns_validation.c
 * @brief Strict checks of dns_validate_query() and dns_validate_response() against "Message processing",
 *        "Forwarding" and "Responses" of assignment.md. They complement test_dns_parsing.c and do not
 *        repeat its cases: here the ORDER of the checks with several errors at once, name and record
 *        boundaries built byte by byte, compression pointers in records, EDNS OPT details, and the exact
 *        validity rules of an upstream response.
 */
#include <stdio.h>

#include "greatest.h"
#include "test_util.h"
#include "dns_parsing.h"

#define FLAG_QR 0x8000
#define OPCODE(n) ((uint16_t)((n) << 11))

static uint8_t msg[70000];
static DNSQuery query;

/* ---- builders -------------------------------------------------------------------------------- */

static size_t valid_query(void) {
    return tu_query(msg, "example.com", 1);
}

/**
 * Append a raw resource record to the section @p section (TU_AN / TU_NS / TU_AR) and count it.
 * @p owner is a ready wire name (it may contain a compression pointer); @p rdata_bytes zero octets are
 * written after the header, independently of the announced @p rdlength, so a test can lie about it.
 */
static size_t add_raw_rr(uint8_t *buf, size_t len, int section, const uint8_t *owner, size_t owner_len,
                         uint16_t type, uint16_t rclass, uint32_t ttl, uint16_t rdlength, size_t rdata_bytes) {
    memcpy(buf + len, owner, owner_len);
    len += owner_len;
    tu_put16(buf + len, type);
    tu_put16(buf + len + 2, rclass);
    tu_put16(buf + len + 4, (uint16_t)(ttl >> 16));
    tu_put16(buf + len + 6, (uint16_t)(ttl & 0xFFFF));
    tu_put16(buf + len + 8, rdlength);
    memset(buf + len + 10, 0, rdata_bytes);
    len += 10 + rdata_bytes;
    tu_put16(buf + section, (uint16_t)(tu_get16(buf + section) + 1));
    return len;
}

static const uint8_t ROOT[] = {0};
static const uint8_t PTR_TO_QNAME[] = {0xC0, 0x0C};          /* the name of the question, offset 12 */

/* ---- 1. the order of the checks ------------------------------------------------------------------ */

typedef struct {
    const char *what;
    bool qr;
    int opcode;
    int qdcount;
    bool broken_question;       /* a label of 64 octets */
    bool two_opt;
    uint16_t qclass;
    uint16_t qtype;
    DNSValidation expected;
    bool question_parsed;
} Combination;

static size_t build_combination(const Combination *c) {
    uint8_t wire[80];
    size_t wire_len;
    size_t len;

    if (c->broken_question) {
        memset(wire, 'a', sizeof(wire));
        wire[0] = 64;
        wire[65] = 0;
        wire_len = 66;
    } else {
        wire_len = tu_name(wire, "example.com");
    }
    len = tu_query_wire(msg, 1, (uint16_t)((c->qr ? FLAG_QR : 0) | OPCODE(c->opcode) | TU_FLAG_RD), wire,
                        wire_len, c->qtype, c->qclass);
    tu_put16(msg + 4, (uint16_t)c->qdcount);
    if (c->two_opt) {
        len = tu_add_opt(msg, tu_add_opt(msg, len, 1232), 1232);
    }
    return len;
}

/* "The proxy MUST check every message in this order; the first failing check decides." Every row has
 * all the listed errors at once and the result must be the one of the FIRST failing step. The question is
 * "parsed" only when steps 3-5 passed, so it is available after failures of steps 6, 7 and 8. */
TEST first_failing_check_decides(void) {
    static const Combination rows[] = {
        /* what                        qr     op qd  broken two_opt class type  expected       parsed */
        {"1-2 QR beats all",           true,  5, 0, true,  true,  3, 252, DNS_DROP,    false},
        {"3 OPCODE beats 4-8",         false, 5, 0, true,  true,  3, 252, DNS_NOTIMP,  false},
        {"4 QDCOUNT=0 beats 5-8",      false, 0, 0, true,  true,  3, 252, DNS_FORMERR, false},
        {"4 QDCOUNT=2 beats 5-8",      false, 0, 2, true,  true,  3, 252, DNS_FORMERR, false},
        {"5 question beats 6-8",       false, 0, 1, true,  true,  3, 252, DNS_FORMERR, false},
        {"6 two OPT beats 7-8",        false, 0, 1, false, true,  3, 252, DNS_FORMERR, true},
        {"7 class beats 8",            false, 0, 1, false, false, 3, 252, DNS_NOTIMP,  true},
        {"8 AXFR alone",               false, 0, 1, false, false, 1, 252, DNS_REFUSED, true},
        {"8 IXFR alone",               false, 0, 1, false, false, 1, 251, DNS_REFUSED, true},
        {"none: valid",                false, 0, 1, false, false, 1, 1,   DNS_VALID,   true},
    };

    for (size_t i = 0; i < sizeof(rows) / sizeof(rows[0]); i++) {
        size_t len = build_combination(&rows[i]);
        DNSValidation got = dns_validate_query(msg, len, &query);
        if (got != rows[i].expected || query.question_parsed != rows[i].question_parsed) {
            printf("    row \"%s\": result %d (expected %d), question_parsed %d (expected %d)\n", rows[i].what,
                   got, rows[i].expected, query.question_parsed, rows[i].question_parsed);
            FAILm(rows[i].what);
        }
    }
    PASS();
}

/* Step 1 also wins over everything: fewer than 12 octets is dropped whatever the bytes say. */
TEST short_message_is_dropped_whatever_it_contains(void) {
    memset(msg, 0xFF, sizeof(msg));                               /* QR=1, OPCODE=15, counts all set */
    ASSERT_EQ_FMT(DNS_DROP, dns_validate_query(msg, 11, &query), "%d");
    ASSERT_FALSE(query.question_parsed);
    PASS();
}

/* ---- 2. QNAME boundaries ------------------------------------------------------------------------- */

static size_t wire_of_labels(uint8_t *wire, const size_t *lengths, size_t count) {
    size_t pos = 0;
    for (size_t i = 0; i < count; i++) {
        wire[pos++] = (uint8_t)lengths[i];
        memset(wire + pos, 'a', lengths[i]);
        pos += lengths[i];
    }
    wire[pos++] = 0;
    return pos;
}

/* 254 octets is below the 255 limit (255 valid and 256 invalid are in test_dns_parsing.c). */
TEST wire_name_of_254_is_valid(void) {
    uint8_t wire[300];
    const size_t labels[] = {63, 63, 63, 60};                      /* 64 + 64 + 64 + 61 + 1 = 254 */
    size_t wire_len = wire_of_labels(wire, labels, 4);

    ASSERT_EQ_FMT((size_t)254, wire_len, "%zu");
    size_t len = tu_query_wire(msg, 1, TU_FLAG_RD, wire, wire_len, 1, 1);
    ASSERT_EQ_FMT(DNS_VALID, dns_validate_query(msg, len, &query), "%d");
    ASSERT_EQ_FMT((size_t)254, query.question.name_length, "%zu");
    PASS();
}

/* The root name (a single zero octet) is a valid question. */
TEST root_name_is_a_valid_question(void) {
    size_t len = tu_query_wire(msg, 1, TU_FLAG_RD, ROOT, 1, 2, 1);
    ASSERT_EQ_FMT(DNS_VALID, dns_validate_query(msg, len, &query), "%d");
    ASSERT_EQ_FMT((size_t)1, query.question.name_length, "%zu");
    PASS();
}

/* A name that is never terminated, or whose label runs past the message, does not parse (step 5). */
TEST name_without_terminator_or_with_overlong_label_is_formerr(void) {
    size_t len = 12;

    memset(msg, 0, 12);
    tu_put16(msg + 4, 1);
    msg[len++] = 3; msg[len++] = 'a'; msg[len++] = 'b'; msg[len++] = 'c';      /* "abc" and the message ends */
    ASSERT_EQ_FMT(DNS_FORMERR, dns_validate_query(msg, len, &query), "%d");
    ASSERT_FALSE(query.question_parsed);

    len = 12;
    msg[len++] = 10; msg[len++] = 'a'; msg[len++] = 'b';                        /* label says 10, 2 follow */
    ASSERT_EQ_FMT(DNS_FORMERR, dns_validate_query(msg, len, &query), "%d");

    len = 12;
    msg[len++] = 3; msg[len++] = 'a'; msg[len++] = 'b'; msg[len++] = 'c'; msg[len++] = 0;   /* QTYPE/QCLASS missing */
    ASSERT_EQ_FMT(DNS_FORMERR, dns_validate_query(msg, len, &query), "%d");
    PASS();
}

/* ---- 3. resource record sections ------------------------------------------------------------------- */

/* Records with RDATA are skipped by RDLENGTH, whatever the type. */
TEST records_with_rdata_are_skipped_by_rdlength(void) {
    size_t len = valid_query();
    len = add_raw_rr(msg, len, TU_AN, PTR_TO_QNAME, 2, 1, 1, 300, 4, 4);       /* A: 4 octets */
    len = add_raw_rr(msg, len, TU_NS, PTR_TO_QNAME, 2, 16, 1, 0, 20, 20);      /* TXT-like: 20 octets */
    ASSERT_EQ_FMT(DNS_VALID, dns_validate_query(msg, len, &query), "%d");
    PASS();
}

/* RDLENGTH reaching past the end of the message cannot be skipped. */
TEST rdlength_beyond_the_message_is_formerr(void) {
    size_t len = add_raw_rr(msg, valid_query(), TU_AR, PTR_TO_QNAME, 2, 1, 1, 0, 5, 4);      /* says 5, has 4 */
    ASSERT_EQ_FMT(DNS_FORMERR, dns_validate_query(msg, len, &query), "%d");

    len = add_raw_rr(msg, valid_query(), TU_AN, PTR_TO_QNAME, 2, 1, 1, 0, 0xFFFF, 0);
    tu_put16(msg + 10, 0);
    ASSERT_EQ_FMT(DNS_FORMERR, dns_validate_query(msg, len, &query), "%d");
    PASS();
}

/* A record header needs 10 octets after the name: every shorter cut is FORMERR, the full one is valid. */
TEST truncated_record_header_is_formerr(void) {
    size_t base = valid_query();
    size_t full = add_raw_rr(msg, base, TU_AR, ROOT, 1, 1, 1, 0, 0, 0);          /* root owner + 10 octets */

    for (size_t cut = base + 1; cut < full; cut++) {                              /* owner only ... 9 of 10 */
        ASSERT_EQ_FMT(DNS_FORMERR, dns_validate_query(msg, cut, &query), "%d");
    }
    ASSERT_EQ_FMT(DNS_VALID, dns_validate_query(msg, full, &query), "%d");
    PASS();
}

/* The owner name of a record that is cut short, unterminated or has a reserved label type is FORMERR. */
TEST malformed_record_owner_is_formerr(void) {
    static const uint8_t cut_label[] = {10, 'a', 'b'};                            /* label runs off the end */
    static const uint8_t unterminated[] = {1, 'a'};                               /* no root label */
    static const uint8_t reserved_40[] = {0x40, 0};                               /* label type 01 */
    static const uint8_t reserved_80[] = {0x80, 0};                               /* label type 10 */
    static const struct { const uint8_t *owner; size_t len; } rows[] = {
        {cut_label, sizeof(cut_label)}, {unterminated, sizeof(unterminated)},
        {reserved_40, sizeof(reserved_40)}, {reserved_80, sizeof(reserved_80)},
    };

    for (size_t i = 0; i < sizeof(rows) / sizeof(rows[0]); i++) {
        size_t len = valid_query();
        memcpy(msg + len, rows[i].owner, rows[i].len);
        len += rows[i].len;
        tu_put16(msg + 6, 1);                                                      /* ANCOUNT = 1 */
        ASSERT_EQ_FMT(DNS_FORMERR, dns_validate_query(msg, len, &query), "%d");
    }
    PASS();
}

/* Backward compression pointers in record owners are fine (also in a chain and after a label); a pointer
 * that is forward, to itself, into the header or cut off cannot be followed. */
TEST compression_pointers_in_record_owners(void) {
    size_t q_end = valid_query();                                     /* the first record starts here (29) */
    uint8_t chain[2] = {0xC0, (uint8_t)q_end};                        /* points at the first record's owner */
    static const uint8_t label_then_ptr[] = {3, 'w', 'w', 'w', 0xC0, 0x0C};
    size_t len = add_raw_rr(msg, q_end, TU_AN, PTR_TO_QNAME, 2, 1, 1, 0, 0, 0);

    len = add_raw_rr(msg, len, TU_AN, chain, 2, 1, 1, 0, 0, 0);                   /* pointer to a pointer */
    len = add_raw_rr(msg, len, TU_NS, label_then_ptr, sizeof(label_then_ptr), 1, 1, 0, 0, 0);
    ASSERT_EQ_FMT(DNS_VALID, dns_validate_query(msg, len, &query), "%d");

    static const struct { const char *what; uint8_t owner[2]; size_t owner_len; } bad[] = {
        {"forward pointer",        {0xC0, 0xFF}, 2},
        {"pointer to itself",      {0xC0, 29},   2},
        {"pointer into header",    {0xC0, 0x00}, 2},
        {"pointer at offset 11",   {0xC0, 0x0B}, 2},
        {"pointer cut off",        {0xC0, 0x00}, 1},
    };
    for (size_t i = 0; i < sizeof(bad) / sizeof(bad[0]); i++) {
        len = q_end;
        memcpy(msg + len, bad[i].owner, bad[i].owner_len);
        len += bad[i].owner_len;
        tu_put16(msg + 6, 1);
        tu_put16(msg + 8, 0);
        tu_put16(msg + 10, 0);
        if (dns_validate_query(msg, len, &query) != DNS_FORMERR) {
            FAILm(bad[i].what);
        }
    }
    PASS();
}

/* A count that promises more records than there are is FORMERR in every section. */
TEST every_section_count_larger_than_its_records_is_formerr(void) {
    static const int sections[] = {TU_AN, TU_NS, TU_AR};

    for (size_t i = 0; i < 3; i++) {
        size_t len = add_raw_rr(msg, valid_query(), sections[i], PTR_TO_QNAME, 2, 1, 1, 0, 0, 0);
        ASSERT_EQ_FMT(DNS_VALID, dns_validate_query(msg, len, &query), "%d");
        tu_put16(msg + sections[i], 2);                                            /* one record too many */
        ASSERT_EQ_FMT(DNS_FORMERR, dns_validate_query(msg, len, &query), "%d");
    }
    PASS();
}

/* CURRENT BEHAVIOUR (assignment.md does not say): records not covered by the counts are trailing octets
 * and the query is FORMERR (see also trailing_octets_are_currently_formerr in test_dns_parsing.c). */
TEST records_beyond_the_counts_are_currently_formerr(void) {
    size_t len = add_raw_rr(msg, valid_query(), TU_AR, PTR_TO_QNAME, 2, 1, 1, 0, 0, 0);
    tu_put16(msg + 10, 0);                                                         /* ARCOUNT 0 but a record follows */
    ASSERT_EQ_FMT(DNS_FORMERR, dns_validate_query(msg, len, &query), "%d");
    PASS();
}

/* ---- 4. EDNS OPT ------------------------------------------------------------------------------------- */

/* OPT in the authority section is FORMERR (answer section is in test_dns_parsing.c). */
TEST opt_in_authority_section_is_formerr(void) {
    size_t len = add_raw_rr(msg, valid_query(), TU_NS, ROOT, 1, 41, 1232, 0, 0, 0);
    ASSERT_EQ_FMT(DNS_FORMERR, dns_validate_query(msg, len, &query), "%d");
    ASSERT_FALSE(query.has_opt);                                                   /* rejected in step 6: no OPT */
    PASS();
}

/* Every kind of step-6 failure leaves has_opt false, so the error response carries no OPT. */
TEST step_6_failures_do_not_record_an_opt(void) {
    size_t len = tu_add_opt(msg, tu_add_opt(msg, valid_query(), 4096), 4096);      /* two OPT */
    ASSERT_EQ_FMT(DNS_FORMERR, dns_validate_query(msg, len, &query), "%d");
    ASSERT_FALSE(query.has_opt);

    len = tu_add_opt(msg, valid_query(), 4096);
    len = add_raw_rr(msg, len, TU_AR, ROOT, 1, 1, 1, 0, 9, 4);                    /* then a broken record */
    ASSERT_EQ_FMT(DNS_FORMERR, dns_validate_query(msg, len, &query), "%d");
    ASSERT_FALSE(query.has_opt);
    PASS();
}

/* The advertised size is recorded unchanged (clamping to 512..1232 is done when the answer is sent). */
TEST udp_size_is_recorded_exactly(void) {
    static const uint16_t sizes[] = {0, 511, 512, 1232, 1233, 4096, 65535};

    for (size_t i = 0; i < sizeof(sizes) / sizeof(sizes[0]); i++) {
        size_t len = tu_add_opt(msg, valid_query(), sizes[i]);
        ASSERT_EQ_FMT(DNS_VALID, dns_validate_query(msg, len, &query), "%d");
        ASSERT(query.has_opt);
        ASSERT_EQ_FMT(sizes[i], query.udp_size, "%u");
    }
    size_t len = valid_query();                                                    /* no OPT at all */
    ASSERT_EQ_FMT(DNS_VALID, dns_validate_query(msg, len, &query), "%d");
    ASSERT_FALSE(query.has_opt);
    ASSERT_EQ_FMT((uint16_t)0, query.udp_size, "%u");
    PASS();
}

/* "the OPT version is not checked", and EDNS flags, extended RCODE and options are not errors. */
TEST opt_version_flags_and_options_are_not_checked(void) {
    /* TTL = extended RCODE 5, version 3, DO bit set */
    size_t len = add_raw_rr(msg, valid_query(), TU_AR, ROOT, 1, 41, 1232, 0x05038000u, 0, 0);
    ASSERT_EQ_FMT(DNS_VALID, dns_validate_query(msg, len, &query), "%d");
    ASSERT(query.has_opt);

    len = add_raw_rr(msg, valid_query(), TU_AR, ROOT, 1, 41, 1232, 0, 12, 12);   /* an option (cookie-sized) */
    ASSERT_EQ_FMT(DNS_VALID, dns_validate_query(msg, len, &query), "%d");
    ASSERT(query.has_opt);
    PASS();
}

/* The OPT may follow other additional records. */
TEST opt_after_other_additional_records(void) {
    size_t len = add_raw_rr(msg, valid_query(), TU_AR, PTR_TO_QNAME, 2, 1, 1, 0, 4, 4);
    len = add_raw_rr(msg, len, TU_AR, ROOT, 1, 41, 4096, 0, 0, 0);
    ASSERT_EQ_FMT(DNS_VALID, dns_validate_query(msg, len, &query), "%d");
    ASSERT(query.has_opt);
    ASSERT_EQ_FMT((uint16_t)4096, query.udp_size, "%u");
    PASS();
}

/* A query that passed step 6 keeps its OPT when step 7 or 8 rejects it, so the REFUSED/NOTIMP answer
 * carries an OPT ("If a query that passed step 6 carries an OPT, every response ... MUST carry an OPT"). */
TEST opt_is_kept_when_step_7_or_8_rejects(void) {
    uint8_t wire[64];
    size_t wire_len = tu_name(wire, "example.com");

    size_t len = tu_query_wire(msg, 1, TU_FLAG_RD, wire, wire_len, 1, 3);          /* class CH */
    len = tu_add_opt(msg, len, 1400);
    ASSERT_EQ_FMT(DNS_NOTIMP, dns_validate_query(msg, len, &query), "%d");
    ASSERT(query.has_opt);
    ASSERT_EQ_FMT((uint16_t)1400, query.udp_size, "%u");

    len = tu_add_opt(msg, tu_query(msg, "example.com", 252), 1400);                 /* AXFR */
    ASSERT_EQ_FMT(DNS_REFUSED, dns_validate_query(msg, len, &query), "%d");
    ASSERT(query.has_opt);
    PASS();
}

/* ---- 5. QCLASS and QTYPE -------------------------------------------------------------------------------- */

/* Only IN is accepted: HS, NONE, 0 and 65535 are NOTIMP as well (CH and ANY are in test_dns_parsing.c). */
TEST every_class_except_in_is_notimp(void) {
    static const uint16_t classes[] = {0, 2, 4, 254, 256, 0x8001, 65535};
    uint8_t wire[64];
    size_t wire_len = tu_name(wire, "example.com");

    for (size_t i = 0; i < sizeof(classes) / sizeof(classes[0]); i++) {
        size_t len = tu_query_wire(msg, 1, TU_FLAG_RD, wire, wire_len, 1, classes[i]);
        ASSERT_EQ_FMT(DNS_NOTIMP, dns_validate_query(msg, len, &query), "%d");
        ASSERT(query.question_parsed);                                              /* kept for the log */
        ASSERT_EQ_FMT(classes[i], query.question.qclass, "%u");
    }
    PASS();
}

/* TYPE 0 and 65535 are ordinary (unknown) QTYPEs: only AXFR/IXFR are refused. */
TEST edge_qtypes_are_valid(void) {
    static const uint16_t types[] = {0, 250, 253, 254, 256, 65535};

    for (size_t i = 0; i < sizeof(types) / sizeof(types[0]); i++) {
        size_t len = tu_query(msg, "example.com", types[i]);
        ASSERT_EQ_FMT(DNS_VALID, dns_validate_query(msg, len, &query), "%d");
    }
    PASS();
}

/* ---- 6. the upstream response ------------------------------------------------------------------------------ */

static DNSQuestion question_of(const char *name, uint16_t qtype, uint16_t qclass) {
    DNSQuery q;
    uint8_t buf[512], wire[300];
    size_t wire_len = tu_name(wire, name);
    size_t len = tu_query_wire(buf, 1, TU_FLAG_RD, wire, wire_len, qtype, qclass);

    dns_validate_query(buf, len, &q);
    return q.question;
}

/* A response for example.com A with the given flags (QR set, RD copied). */
static size_t response_with(uint16_t flags) {
    size_t len = valid_query();
    tu_put16(msg + 2, flags);
    return len;
}

/* "It is valid if it has 12..65535 octets": 12 octets are a header only (no question: invalid), the
 * largest message is 65535 and 65536 is rejected by length alone. */
TEST response_length_limits(void) {
    DNSQuestion expected = question_of("example.com", 1, 1);
    size_t len = response_with(FLAG_QR);

    ASSERT_FALSE(dns_validate_response(msg, 12, &expected));                        /* QDCOUNT=1 but no question */
    ASSERT_FALSE(dns_validate_response(msg, 11, &expected));

    memset(msg + len, 0, 65535 - len);                                               /* pad to the maximum */
    ASSERT(dns_validate_response(msg, 65535, &expected));
    memset(msg + 65535, 0, 1);
    ASSERT_FALSE(dns_validate_response(msg, 65536, &expected));
    PASS();
}

/* The question must be the forwarded one: QNAME (case-insensitively), QTYPE and QCLASS each decide. */
TEST response_question_must_equal_the_forwarded_one(void) {
    DNSQuestion expected = question_of("example.com", 1, 1);
    size_t len = response_with(FLAG_QR);
    ASSERT(dns_validate_response(msg, len, &expected));

    DNSQuestion other_type = question_of("example.com", 28, 1);
    ASSERT_FALSE(dns_validate_response(msg, len, &other_type));
    DNSQuestion other_class = question_of("example.com", 1, 3);
    ASSERT_FALSE(dns_validate_response(msg, len, &other_class));
    DNSQuestion other_name = question_of("example.org", 1, 1);
    ASSERT_FALSE(dns_validate_response(msg, len, &other_name));
    DNSQuestion longer = question_of("example.comx", 1, 1);                          /* differs in length only */
    ASSERT_FALSE(dns_validate_response(msg, len, &longer));
    DNSQuestion shorter = question_of("example.co", 1, 1);
    ASSERT_FALSE(dns_validate_response(msg, len, &shorter));

    DNSQuestion upper = question_of("EXAMPLE.COM", 1, 1);                            /* case only: still equal */
    ASSERT(dns_validate_response(msg, len, &upper));

    size_t wire_len = tu_name(msg + 12, "EXAMPLE.com");                               /* the response uses capitals */
    tu_put16(msg + 12 + wire_len, 1);
    tu_put16(msg + 12 + wire_len + 2, 1);
    ASSERT(dns_validate_response(msg, 12 + wire_len + 4, &expected));
    PASS();
}

/* "...whatever its RCODE": every RCODE and the flags TC, AA, RA, AD, CD are accepted. */
TEST response_rcode_and_flags_do_not_matter(void) {
    DNSQuestion expected = question_of("example.com", 1, 1);

    for (int rcode = 0; rcode <= 15; rcode++) {
        size_t len = response_with((uint16_t)(FLAG_QR | TU_FLAG_RD | 0x0200 | 0x0400 | 0x0080 | 0x0020 | 0x0010 | rcode));
        ASSERT(dns_validate_response(msg, len, &expected));
    }
    PASS();
}

/* Only header and question are checked: a response with records, an OPT, trailing octets or even a broken
 * record section is relayed (assignment.md lists nothing beyond 12..65535, QR, OPCODE, QDCOUNT, question). */
TEST response_record_sections_are_not_checked(void) {
    DNSQuestion expected = question_of("example.com", 1, 1);
    size_t len = response_with(FLAG_QR);

    len = add_raw_rr(msg, len, TU_AN, PTR_TO_QNAME, 2, 1, 1, 60, 4, 4);
    len = tu_add_opt(msg, len, 1232);
    ASSERT(dns_validate_response(msg, len, &expected));

    len = response_with(FLAG_QR);
    tu_put16(msg + 6, 7);                                                              /* ANCOUNT 7, none present */
    msg[len++] = 0xAB;                                                                 /* and a stray octet */
    ASSERT(dns_validate_response(msg, len, &expected));
    PASS();
}

/* "QR = 1, OPCODE = QUERY, QDCOUNT = 1": each of the three is required on its own. */
TEST response_header_requirements_each_decide(void) {
    DNSQuestion expected = question_of("example.com", 1, 1);
    size_t len = response_with(FLAG_QR);

    ASSERT(dns_validate_response(msg, len, &expected));
    tu_put16(msg + 2, 0);                                                              /* QR = 0 */
    ASSERT_FALSE(dns_validate_response(msg, len, &expected));
    for (int opcode = 1; opcode <= 15; opcode++) {
        tu_put16(msg + 2, (uint16_t)(FLAG_QR | OPCODE(opcode)));
        ASSERT_FALSE(dns_validate_response(msg, len, &expected));
    }
    tu_put16(msg + 2, FLAG_QR);
    for (uint16_t qd = 0; qd <= 3; qd++) {
        tu_put16(msg + 4, qd);
        ASSERT_EQ(qd == 1, dns_validate_response(msg, len, &expected));
    }
    PASS();
}

SUITE(order_of_checks) {
    RUN_TEST(first_failing_check_decides);
    RUN_TEST(short_message_is_dropped_whatever_it_contains);
}

SUITE(question_names) {
    RUN_TEST(wire_name_of_254_is_valid);
    RUN_TEST(root_name_is_a_valid_question);
    RUN_TEST(name_without_terminator_or_with_overlong_label_is_formerr);
}

SUITE(record_sections) {
    RUN_TEST(records_with_rdata_are_skipped_by_rdlength);
    RUN_TEST(rdlength_beyond_the_message_is_formerr);
    RUN_TEST(truncated_record_header_is_formerr);
    RUN_TEST(malformed_record_owner_is_formerr);
    RUN_TEST(compression_pointers_in_record_owners);
    RUN_TEST(every_section_count_larger_than_its_records_is_formerr);
    RUN_TEST(records_beyond_the_counts_are_currently_formerr);
}

SUITE(edns_opt) {
    RUN_TEST(opt_in_authority_section_is_formerr);
    RUN_TEST(step_6_failures_do_not_record_an_opt);
    RUN_TEST(udp_size_is_recorded_exactly);
    RUN_TEST(opt_version_flags_and_options_are_not_checked);
    RUN_TEST(opt_after_other_additional_records);
    RUN_TEST(opt_is_kept_when_step_7_or_8_rejects);
}

SUITE(class_and_type) {
    RUN_TEST(every_class_except_in_is_notimp);
    RUN_TEST(edge_qtypes_are_valid);
}

SUITE(upstream_response) {
    RUN_TEST(response_length_limits);
    RUN_TEST(response_question_must_equal_the_forwarded_one);
    RUN_TEST(response_rcode_and_flags_do_not_matter);
    RUN_TEST(response_record_sections_are_not_checked);
    RUN_TEST(response_header_requirements_each_decide);
}

GREATEST_MAIN_DEFS();

int main(int argc, char **argv) {
    GREATEST_MAIN_BEGIN();
    RUN_SUITE(order_of_checks);
    RUN_SUITE(question_names);
    RUN_SUITE(record_sections);
    RUN_SUITE(edns_opt);
    RUN_SUITE(class_and_type);
    RUN_SUITE(upstream_response);
    GREATEST_MAIN_END();
}
