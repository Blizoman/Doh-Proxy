/* AI-ASSISTED: test cases drafted with an AI assistant. */

/**
 * @file test_dns_response.c
 * @brief Exact bytes of the responses the proxy builds itself (src/dns/dns_response.c), checked against
 *        the "Responses" section of assignment.md:
 *
 *   "Every response the proxy builds (local, blocked, invalid, forwarded SERVFAIL) MUST have QR = 1;
 *    OPCODE, RD, CD copied from the query; RA = 1; AD = Z = 0; AA = 1 only for local; the client's ID;
 *    and the question copied byte-for-byte if it was parsed, otherwise QDCOUNT = 0."
 *   "If a query that passed step 6 carries an OPT, every response the proxy builds MUST carry an OPT
 *    with version 0, no options, payload size >= 1232; otherwise it MUST NOT carry one."
 *
 * The expected flags are computed in this file from those sentences, not from the implementation.
 * The cases that process_message() already covers (test_process.c) are not repeated; here the builder is
 * driven directly.
 */
#include <stdio.h>
#include <string.h>

#include "greatest.h"
#include "test_util.h"
#include "dns_response.h"

#define QR 0x8000
#define AA 0x0400
#define TC 0x0200
#define RD 0x0100
#define RA 0x0080
#define Z  0x0040
#define AD 0x0020
#define CD 0x0010

static uint8_t request[1024];
static uint8_t response[2048];
static DNSQuery query;

/** Expected flags word by the sentences of the assignment. */
static uint16_t expected_flags(uint16_t request_flags, bool authoritative, int rcode) {
    return (uint16_t)(QR | (request_flags & 0x7800) | (request_flags & RD) | (request_flags & CD) | RA |
                      (authoritative ? AA : 0) | (rcode & 0x0F));
}

/* ---- flags ------------------------------------------------------------------------------------------ */

/* QR = 1, OPCODE/RD/CD copied, RA = 1, AA only when asked, RCODE as given, and NOTHING else carried over:
 * the request has TC, AA, RA, AD and Z set on purpose, and none of them may reach the response. */
TEST flags_follow_the_assignment_for_every_combination(void) {
    size_t checked = 0;

    for (int rd = 0; rd < 2; rd++) {
        for (int cd = 0; cd < 2; cd++) {
            for (int junk = 0; junk < 2; junk++) {
                for (int aa = 0; aa < 2; aa++) {
                    for (int rcode = 0; rcode <= 5; rcode++) {
                        uint16_t flags = (uint16_t)((rd ? RD : 0) | (cd ? CD : 0) | (junk ? (AA | TC | RA | AD | Z) : 0));
                        size_t len = tu_query(request, "example.com", 1);
                        tu_put16(request + 2, flags);
                        ASSERT_EQ_FMT(DNS_VALID, dns_validate_query(request, len, &query), "%d");

                        size_t out = dns_build_response(request, &query, (uint8_t)rcode, aa != 0, response, sizeof(response));
                        ASSERT(out > 0);
                        uint16_t want = expected_flags(flags, aa != 0, rcode);
                        if (tu_get16(response + 2) != want) {
                            printf("    rd=%d cd=%d junk=%d aa=%d rcode=%d: flags 0x%04X, expected 0x%04X\n", rd, cd,
                                   junk, aa, rcode, tu_get16(response + 2), want);
                            FAILm("wrong flags");
                        }
                        ASSERT_FALSE(tu_get16(response + 2) & (TC | AD | Z));
                        checked++;
                    }
                }
            }
        }
    }
    ASSERT_EQ_FMT((size_t)96, checked, "%zu");
    PASS();
}

/* The OPCODE is copied: a NOTIMP answer to OPCODE n carries n (the question is not parsed then). */
TEST opcode_is_copied_into_the_response(void) {
    for (int opcode = 1; opcode <= 15; opcode++) {
        size_t len = tu_query(request, "example.com", 1);
        tu_put16(request + 2, (uint16_t)((opcode << 11) | RD));
        ASSERT_EQ_FMT(DNS_NOTIMP, dns_validate_query(request, len, &query), "%d");

        size_t out = dns_build_response(request, &query, RCODE_NOTIMP, false, response, sizeof(response));
        ASSERT_EQ_FMT((size_t)12, out, "%zu");
        ASSERT_EQ_FMT(expected_flags((uint16_t)((opcode << 11) | RD), false, RCODE_NOTIMP), tu_get16(response + 2), "%u");
        ASSERT_EQ_FMT(opcode, (response[2] >> 3) & 0x0F, "%d");
    }
    PASS();
}

/* ---- header, question, counts ---------------------------------------------------------------------------- */

/* The 12-octet header: the client's ID, QDCOUNT 1 for a parsed question, no records, and the question
 * copied byte for byte (capitals, class and type included) right behind it. */
TEST header_and_question_are_exact(void) {
    size_t len = tu_query(request, "ExAmPlE.CoM", 28);
    tu_put16(request, 0xBEEF);
    ASSERT_EQ_FMT(DNS_VALID, dns_validate_query(request, len, &query), "%d");

    size_t out = dns_build_response(request, &query, RCODE_NXDOMAIN, true, response, sizeof(response));
    ASSERT_EQ_FMT(len, out, "%zu");                                          /* header + question, nothing else */
    ASSERT_EQ_FMT(0xBEEF, tu_get16(response), "%d");
    ASSERT_EQ_FMT(1, tu_get16(response + 4), "%d");                          /* QDCOUNT */
    ASSERT_EQ_FMT(0, tu_get16(response + 6), "%d");                          /* ANCOUNT */
    ASSERT_EQ_FMT(0, tu_get16(response + 8), "%d");                          /* NSCOUNT */
    ASSERT_EQ_FMT(0, tu_get16(response + 10), "%d");                         /* ARCOUNT */
    ASSERT_EQ(0, memcmp(response + 12, request + 12, len - 12));             /* byte for byte */
    ASSERT_EQ(0, memcmp(response + 12, "\x07" "ExAmPlE" "\x03" "CoM", 12));  /* capitals untouched */
    PASS();
}

/* A question with an unusual class and type (REFUSED / NOTIMP cases) is copied as it was. */
TEST question_with_unusual_class_and_type_is_copied(void) {
    uint8_t wire[64];
    size_t wire_len = tu_name(wire, "example.com");
    size_t len = tu_query_wire(request, 7, RD, wire, wire_len, 252, 3);      /* AXFR, class CH */

    ASSERT_EQ_FMT(DNS_NOTIMP, dns_validate_query(request, len, &query), "%d");
    ASSERT(query.question_parsed);
    size_t out = dns_build_response(request, &query, RCODE_NOTIMP, false, response, sizeof(response));
    ASSERT_EQ_FMT(len, out, "%zu");
    ASSERT_EQ(0, memcmp(response + 12, request + 12, len - 12));
    PASS();
}

/* If the question was not parsed the response has QDCOUNT = 0 and no question: whatever bytes followed
 * the header are not echoed. */
TEST unparsed_question_is_not_echoed(void) {
    size_t len = tu_query(request, "example.com", 1);
    tu_put16(request + 4, 2);                                                /* QDCOUNT 2: step 4 fails */
    ASSERT_EQ_FMT(DNS_FORMERR, dns_validate_query(request, len, &query), "%d");
    ASSERT_FALSE(query.question_parsed);

    size_t out = dns_build_response(request, &query, RCODE_FORMERR, false, response, sizeof(response));
    ASSERT_EQ_FMT((size_t)12, out, "%zu");
    ASSERT_EQ_FMT(0, tu_get16(response + 4), "%d");
    ASSERT_EQ_FMT(RCODE_FORMERR, response[3] & 0x0F, "%d");
    PASS();
}

/* The longest question (255 octets on the wire) is copied whole. */
TEST longest_question_is_copied(void) {
    uint8_t wire[300];
    size_t pos = 0;
    const size_t labels[] = {63, 63, 63, 61};

    for (size_t i = 0; i < 4; i++) {
        wire[pos++] = (uint8_t)labels[i];
        memset(wire + pos, 'a' + (int)i, labels[i]);
        pos += labels[i];
    }
    wire[pos++] = 0;
    size_t len = tu_query_wire(request, 1, RD, wire, pos, 1, 1);
    ASSERT_EQ_FMT(DNS_VALID, dns_validate_query(request, len, &query), "%d");

    size_t out = dns_build_response(request, &query, RCODE_SERVFAIL, false, response, sizeof(response));
    ASSERT_EQ_FMT(len, out, "%zu");
    ASSERT_EQ(0, memcmp(response + 12, request + 12, len - 12));
    PASS();
}

/* ---- EDNS OPT -------------------------------------------------------------------------------------------- */

/* Without an OPT in the query there is none in the response and ARCOUNT is 0. */
TEST no_opt_in_the_query_means_no_opt_in_the_response(void) {
    size_t len = tu_query(request, "example.com", 1);
    ASSERT_EQ_FMT(DNS_VALID, dns_validate_query(request, len, &query), "%d");
    size_t out = dns_build_response(request, &query, RCODE_NOERROR, false, response, sizeof(response));
    ASSERT_EQ_FMT(len, out, "%zu");
    ASSERT_EQ_FMT(0, tu_get16(response + 10), "%d");
    PASS();
}

/* With an OPT in the query the response ends with exactly one bare OPT: root owner, TYPE 41, payload
 * size >= 1232, TTL 0 (extended RCODE 0, version 0, no flags), RDLENGTH 0; ARCOUNT is 1. */
TEST opt_in_the_query_gives_one_bare_opt(void) {
    size_t len = tu_add_opt(request, tu_query(request, "example.com", 1), 4096);
    ASSERT_EQ_FMT(DNS_VALID, dns_validate_query(request, len, &query), "%d");
    size_t question_len = query.question_end;

    size_t out = dns_build_response(request, &query, RCODE_REFUSED, false, response, sizeof(response));
    ASSERT_EQ_FMT(question_len + 11, out, "%zu");                            /* question + 11 octets of OPT */
    ASSERT_EQ_FMT(1, tu_get16(response + 10), "%d");
    const uint8_t *opt = response + question_len;
    ASSERT_EQ_FMT(0, opt[0], "%d");                                          /* root owner */
    ASSERT_EQ_FMT(41, tu_get16(opt + 1), "%d");                              /* TYPE OPT */
    ASSERT(tu_get16(opt + 3) >= 1232);                                       /* payload size */
    ASSERT_EQ_FMT(0, opt[5], "%d");                                          /* extended RCODE */
    ASSERT_EQ_FMT(0, opt[6], "%d");                                          /* version 0 */
    ASSERT_EQ_FMT(0, tu_get16(opt + 7), "%d");                               /* DO and Z flags */
    ASSERT_EQ_FMT(0, tu_get16(opt + 9), "%d");                               /* RDLENGTH: no options */
    PASS();
}

/* Whatever UDP size the client advertises, the response's OPT is a bare one with a size of at least
 * 1232 (the client's value is only used for truncation, not echoed). */
TEST opt_payload_size_is_at_least_1232_for_every_advertised_size(void) {
    static const uint16_t sizes[] = {0, 511, 512, 1232, 1233, 4096, 65535};

    for (size_t i = 0; i < sizeof(sizes) / sizeof(sizes[0]); i++) {
        size_t len = tu_add_opt(request, tu_query(request, "example.com", 1), sizes[i]);
        ASSERT_EQ_FMT(DNS_VALID, dns_validate_query(request, len, &query), "%d");
        size_t out = dns_build_response(request, &query, RCODE_NOERROR, false, response, sizeof(response));
        ASSERT_EQ_FMT(query.question_end + 11, out, "%zu");
        ASSERT(tu_get16(response + query.question_end + 3) >= 1232);
        ASSERT_EQ_FMT(0, tu_get16(response + query.question_end + 9), "%d");
    }
    PASS();
}

/* An OPT is only answered when it was recorded: a query rejected in step 6 has has_opt false and so gets
 * none ("Responses to messages rejected in steps 1-6 carry no OPT"). */
TEST rejected_step_6_query_gets_no_opt(void) {
    size_t len = tu_add_opt(request, tu_add_opt(request, tu_query(request, "example.com", 1), 1232), 1232);
    ASSERT_EQ_FMT(DNS_FORMERR, dns_validate_query(request, len, &query), "%d");
    ASSERT(query.question_parsed);                                           /* the question WAS parsed ... */
    ASSERT_FALSE(query.has_opt);

    size_t out = dns_build_response(request, &query, RCODE_FORMERR, false, response, sizeof(response));
    ASSERT_EQ_FMT(query.question_end, out, "%zu");                           /* ... and is echoed, without OPT */
    ASSERT_EQ_FMT(1, tu_get16(response + 4), "%d");
    ASSERT_EQ_FMT(0, tu_get16(response + 10), "%d");
    PASS();
}

/* ---- records added by the caller and the counts ------------------------------------------------------------ */

/* resp_begin / resp_finish are used by the zone code: the counts in the header follow what was committed,
 * and the OPT is added after the caller's records and counted with them. */
TEST header_counts_follow_the_committed_records(void) {
    DNSWriter w;
    size_t len = tu_add_opt(request, tu_query(request, "example.com", 1), 1232);
    ASSERT_EQ_FMT(DNS_VALID, dns_validate_query(request, len, &query), "%d");

    w_init(&w, response, sizeof(response));
    ASSERT(resp_begin(&w, request, &query));
    for (int i = 0; i < 2; i++) {                                            /* 2 answers */
        w_owner(&w, (const uint8_t *)"\xC0\x0C", 2, NULL);
        size_t p = w_rr_begin(&w, 1, 300);
        w_u32(&w, 0x0A000001u + (uint32_t)i);
        rr_commit(&w, p, &w.an);
    }
    w_owner(&w, NULL, 0, "example.com");                                      /* 1 authority record */
    size_t p = w_rr_begin(&w, 2, 300);
    w_name(&w, "ns1.example.com");
    rr_commit(&w, p, &w.ns);
    w_owner(&w, (const uint8_t *)"\xC0\x0C", 2, NULL);                       /* 1 additional record */
    p = w_rr_begin(&w, 1, 300);
    w_u32(&w, 0x0A000009u);
    rr_commit(&w, p, &w.ar);

    size_t out = resp_finish(&w, &query, RCODE_NOERROR, true);
    ASSERT(out > 0);
    ASSERT_EQ_FMT(1, tu_get16(response + 4), "%d");                          /* QDCOUNT */
    ASSERT_EQ_FMT(2, tu_get16(response + 6), "%d");                          /* ANCOUNT */
    ASSERT_EQ_FMT(1, tu_get16(response + 8), "%d");                          /* NSCOUNT */
    ASSERT_EQ_FMT(2, tu_get16(response + 10), "%d");                         /* ARCOUNT = 1 record + the OPT */
    ASSERT_EQ_FMT(out, w.off, "%zu");
    ASSERT_EQ_FMT(0, response[out - 11], "%d");                              /* the OPT is the last record */
    ASSERT_EQ_FMT(41, tu_get16(response + out - 10), "%d");
    PASS();
}

/* ---- capacity ---------------------------------------------------------------------------------------------------- */

/* The builder reports failure (0) when the buffer is too small and succeeds with exactly enough. */
TEST capacity_limits(void) {
    size_t len = tu_add_opt(request, tu_query(request, "example.com", 1), 1232);
    ASSERT_EQ_FMT(DNS_VALID, dns_validate_query(request, len, &query), "%d");
    size_t need = query.question_end + 11;

    ASSERT_EQ_FMT(need, dns_build_response(request, &query, RCODE_NOERROR, false, response, need), "%zu");
    ASSERT_EQ_FMT((size_t)0, dns_build_response(request, &query, RCODE_NOERROR, false, response, need - 1), "%zu");
    ASSERT_EQ_FMT((size_t)0, dns_build_response(request, &query, RCODE_NOERROR, false, response, query.question_end), "%zu");
    ASSERT_EQ_FMT((size_t)0, dns_build_response(request, &query, RCODE_NOERROR, false, response, 12), "%zu");
    ASSERT_EQ_FMT((size_t)0, dns_build_response(request, &query, RCODE_NOERROR, false, response, 11), "%zu");
    ASSERT_EQ_FMT((size_t)0, dns_build_response(request, &query, RCODE_NOERROR, false, response, 0), "%zu");
    PASS();
}

/* Internal safety: a DNSQuery claiming a parsed question that ends inside the header is refused. */
TEST inconsistent_question_end_is_refused(void) {
    size_t len = tu_query(request, "example.com", 1);
    ASSERT_EQ_FMT(DNS_VALID, dns_validate_query(request, len, &query), "%d");
    query.question_end = 5;
    ASSERT_EQ_FMT((size_t)0, dns_build_response(request, &query, RCODE_NOERROR, false, response, sizeof(response)), "%zu");
    PASS();
}

/* ---- the error responses ---------------------------------------------------------------------------------------------- */

typedef struct {
    const char *what;
    int rcode;
    bool authoritative;
    const char *requirement;
} ErrorCase;

/* FORMERR, NOTIMP, REFUSED, SERVFAIL and the blocked NXDOMAIN are built by the proxy and are not
 * authoritative; the NXDOMAIN of a zone is. Each is checked on the wire: QR, RCODE, AA, RA and no records. */
TEST each_error_response_has_the_required_header(void) {
    static const ErrorCase cases[] = {
        {"FORMERR (invalid)",             RCODE_FORMERR,  false, "invalid -> FORMERR, AA only for local"},
        {"NOTIMP (invalid)",              RCODE_NOTIMP,   false, "invalid -> NOTIMP"},
        {"REFUSED (invalid)",             RCODE_REFUSED,  false, "invalid -> REFUSED"},
        {"SERVFAIL (forwarded failure)",  RCODE_SERVFAIL, false, "forwarded -> SERVFAIL on failure"},
        {"NXDOMAIN (blocked)",            RCODE_NXDOMAIN, false, "blocked -> NXDOMAIN, no AA"},
        {"NXDOMAIN (local)",              RCODE_NXDOMAIN, true,  "local -> NXDOMAIN with AA = 1"},
    };

    for (size_t i = 0; i < sizeof(cases) / sizeof(cases[0]); i++) {
        size_t len = tu_query(request, "example.com", 1);
        tu_put16(request + 2, RD | CD);
        ASSERT_EQ_FMT(DNS_VALID, dns_validate_query(request, len, &query), "%d");

        size_t out = dns_build_response(request, &query, (uint8_t)cases[i].rcode, cases[i].authoritative,
                                        response, sizeof(response));
        ASSERT_EQ_FMT(len, out, "%zu");
        uint16_t flags = tu_get16(response + 2);
        if ((flags & QR) == 0 || (flags & RA) == 0 || (flags & 0x0F) != cases[i].rcode ||
            ((flags & AA) != 0) != cases[i].authoritative || (flags & (AD | Z | TC)) != 0 ||
            (flags & (RD | CD)) != (RD | CD) || tu_get16(response + 6) != 0 || tu_get16(response + 8) != 0) {
            printf("    %s: flags 0x%04X (%s)\n", cases[i].what, flags, cases[i].requirement);
            FAILm(cases[i].what);
        }
    }
    PASS();
}

SUITE(flags) {
    RUN_TEST(flags_follow_the_assignment_for_every_combination);
    RUN_TEST(opcode_is_copied_into_the_response);
}

SUITE(header_and_question) {
    RUN_TEST(header_and_question_are_exact);
    RUN_TEST(question_with_unusual_class_and_type_is_copied);
    RUN_TEST(unparsed_question_is_not_echoed);
    RUN_TEST(longest_question_is_copied);
}

SUITE(edns) {
    RUN_TEST(no_opt_in_the_query_means_no_opt_in_the_response);
    RUN_TEST(opt_in_the_query_gives_one_bare_opt);
    RUN_TEST(opt_payload_size_is_at_least_1232_for_every_advertised_size);
    RUN_TEST(rejected_step_6_query_gets_no_opt);
}

SUITE(records_and_capacity) {
    RUN_TEST(header_counts_follow_the_committed_records);
    RUN_TEST(capacity_limits);
    RUN_TEST(inconsistent_question_end_is_refused);
}

SUITE(error_responses) {
    RUN_TEST(each_error_response_has_the_required_header);
}

GREATEST_MAIN_DEFS();

int main(int argc, char **argv) {
    GREATEST_MAIN_BEGIN();
    RUN_SUITE(flags);
    RUN_SUITE(header_and_question);
    RUN_SUITE(edns);
    RUN_SUITE(records_and_capacity);
    RUN_SUITE(error_responses);
    GREATEST_MAIN_END();
}
