/* AI-ASSISTED: test cases and scaffolding drafted with an AI assistant. */

/**
 * @file test_dns_parsing.c
 * @brief Unit tests of the query validation: steps 1-8 of "Message processing"
 *        in assignment.md, plus the checks applied to the upstream response.
 */
#include "greatest.h"
#include "test_util.h"
#include "dns_parsing.h"

#define FLAG_QR 0x8000
#define OPCODE(n) ((uint16_t)((n) << 11))

static uint8_t msg[1024];
static DNSQuery query;

/* A valid query for example.com A; helpers below damage it in one way each. */
static size_t valid_query(void) {
    return tu_query(msg, "example.com", 1);
}

/* ---- steps 1 and 2: dropped ---------------------------------------------- */

/* Step 1: a message shorter than 12 octets (including an empty datagram) is dropped. */
TEST short_message_is_dropped(void) {
    for (size_t len = 0; len < TU_HEADER_SIZE; len++) {
        ASSERT_EQ_FMT(DNS_DROP, dns_validate_query(msg, len, &query), "%d");
    }
    PASS();
}

/* Step 2: a message with QR = 1 is a response, not a query, and is dropped. */
TEST response_flag_is_dropped(void) {
    size_t len = valid_query();
    tu_put16(msg + 2, FLAG_QR | TU_FLAG_RD);
    ASSERT_EQ_FMT(DNS_DROP, dns_validate_query(msg, len, &query), "%d");
    PASS();
}

/* ---- steps 3 and 4: header checks ---------------------------------------- */

/* Step 3: every OPCODE other than QUERY (0) gets NOTIMP. */
TEST non_query_opcode_is_notimp(void) {
    for (int opcode = 1; opcode <= 15; opcode++) {
        size_t len = valid_query();
        tu_put16(msg + 2, OPCODE(opcode));
        ASSERT_EQ_FMT(DNS_NOTIMP, dns_validate_query(msg, len, &query), "%d");
    }
    PASS();
}

/* Step 4: QDCOUNT must be exactly 1 (0 and 2 are FORMERR). */
TEST qdcount_other_than_one_is_formerr(void) {
    size_t len = valid_query();
    tu_put16(msg + 4, 0);
    ASSERT_EQ_FMT(DNS_FORMERR, dns_validate_query(msg, len, &query), "%d");
    tu_put16(msg + 4, 2);
    ASSERT_EQ_FMT(DNS_FORMERR, dns_validate_query(msg, len, &query), "%d");
    PASS();
}

/* The checks are ordered: a wrong OPCODE wins over a wrong QDCOUNT (step 3 before 4). */
TEST opcode_is_checked_before_qdcount(void) {
    size_t len = valid_query();
    tu_put16(msg + 2, OPCODE(5));
    tu_put16(msg + 4, 0);
    ASSERT_EQ_FMT(DNS_NOTIMP, dns_validate_query(msg, len, &query), "%d");
    PASS();
}

/* The question is only parsed after steps 3 and 4 pass. */
TEST question_not_parsed_for_header_errors(void) {
    size_t len = valid_query();
    tu_put16(msg + 4, 2);
    dns_validate_query(msg, len, &query);
    ASSERT_FALSE(query.question_parsed);
    PASS();
}

/* ---- step 5: the question ------------------------------------------------- */

/* A label of 63 octets is the maximum; 64 octets is not a valid label length. */
TEST label_63_is_valid_64_is_not(void) {
    char name[100];

    memset(name, 'a', 63);
    strcpy(name + 63, ".com");
    size_t len = tu_query(msg, name, 1);
    ASSERT_EQ_FMT(DNS_VALID, dns_validate_query(msg, len, &query), "%d");

    memset(name, 'a', 64);
    strcpy(name + 64, ".com");
    len = tu_query(msg, name, 1);
    ASSERT_EQ_FMT(DNS_FORMERR, dns_validate_query(msg, len, &query), "%d");
    PASS();
}

/* Label length octets 64..191 are rejected (and 192.. is a compression pointer). */
TEST reserved_label_lengths_are_formerr(void) {
    for (int first = 64; first <= 255; first++) {
        size_t len = valid_query();
        msg[TU_HEADER_SIZE] = (uint8_t)first;
        ASSERT_EQ_FMT(DNS_FORMERR, dns_validate_query(msg, len, &query), "%d");
    }
    PASS();
}

/* A compression pointer in the question is a parse error. */
TEST compression_pointer_in_question_is_formerr(void) {
    uint8_t wire[] = {0xC0, 0x0C};
    size_t len = tu_query_wire(msg, 1, TU_FLAG_RD, wire, sizeof(wire), 1, 1);
    ASSERT_EQ_FMT(DNS_FORMERR, dns_validate_query(msg, len, &query), "%d");
    PASS();
}

/* Build a wire name from labels of the given lengths (filled with 'a'); returns its length. */
static size_t wire_name_of_labels(uint8_t *wire, const size_t *lengths, size_t count) {
    size_t pos = 0;

    for (size_t i = 0; i < count; i++) {
        wire[pos++] = (uint8_t)lengths[i];
        memset(wire + pos, 'a', lengths[i]);
        pos += lengths[i];
    }
    wire[pos++] = 0;                         /* root label */
    return pos;
}

/* The name may be 255 octets in wire form (with the root label), 256 is too long. */
TEST name_255_is_valid_256_is_not(void) {
    uint8_t wire[300];
    const size_t ok_labels[]  = {63, 63, 63, 61};   /* 64 + 64 + 64 + 62 + 1 = 255 */
    const size_t bad_labels[] = {63, 63, 63, 62};   /* 64 + 64 + 64 + 63 + 1 = 256 */

    size_t wire_len = wire_name_of_labels(wire, ok_labels, 4);
    ASSERT_EQ_FMT((size_t)255, wire_len, "%zu");
    size_t len = tu_query_wire(msg, 1, TU_FLAG_RD, wire, wire_len, 1, 1);
    ASSERT_EQ_FMT(DNS_VALID, dns_validate_query(msg, len, &query), "%d");

    wire_len = wire_name_of_labels(wire, bad_labels, 4);
    ASSERT_EQ_FMT((size_t)256, wire_len, "%zu");
    len = tu_query_wire(msg, 1, TU_FLAG_RD, wire, wire_len, 1, 1);
    ASSERT_EQ_FMT(DNS_FORMERR, dns_validate_query(msg, len, &query), "%d");
    PASS();
}

/* The name, QTYPE or QCLASS running past the end of the message is FORMERR. */
TEST truncated_question_is_formerr(void) {
    size_t full = valid_query();
    /* cut anywhere between "no question at all" and "QCLASS missing its last octet" */
    for (size_t len = TU_HEADER_SIZE; len < full; len++) {
        ASSERT_EQ_FMT(DNS_FORMERR, dns_validate_query(msg, len, &query), "%d");
    }
    PASS();
}

/* ---- step 6: remaining sections and OPT ----------------------------------- */

/* A single OPT in the additional section is accepted; its class is the UDP payload size. */
TEST single_opt_is_accepted_and_size_recorded(void) {
    size_t len = tu_add_opt(msg, valid_query(), 1232);
    ASSERT_EQ_FMT(DNS_VALID, dns_validate_query(msg, len, &query), "%d");
    ASSERT(query.has_opt);
    ASSERT_EQ_FMT((uint16_t)1232, query.udp_size, "%u");
    PASS();
}

/* More than one OPT is FORMERR. */
TEST two_opt_records_are_formerr(void) {
    size_t len = tu_add_opt(msg, valid_query(), 1232);
    len = tu_add_opt(msg, len, 1232);
    ASSERT_EQ_FMT(DNS_FORMERR, dns_validate_query(msg, len, &query), "%d");
    PASS();
}

/* OPT with a non-root owner name is FORMERR. */
TEST opt_with_non_root_owner_is_formerr(void) {
    size_t len = tu_add_rr(msg, valid_query(), TU_AR, "a", 41, 1232);
    ASSERT_EQ_FMT(DNS_FORMERR, dns_validate_query(msg, len, &query), "%d");
    PASS();
}

/* OPT outside the additional section is FORMERR. */
TEST opt_in_answer_section_is_formerr(void) {
    size_t len = tu_add_rr(msg, valid_query(), TU_AN, "", 41, 1232);
    ASSERT_EQ_FMT(DNS_FORMERR, dns_validate_query(msg, len, &query), "%d");
    PASS();
}

/* Records of the other sections are skipped and must not be treated as errors. */
TEST other_records_are_skipped(void) {
    size_t len = tu_add_rr(msg, valid_query(), TU_AN, "x.example.com", 1, 1);
    len = tu_add_rr(msg, len, TU_NS, "example.com", 2, 1);
    len = tu_add_rr(msg, len, TU_AR, "y.example.com", 1, 1);
    ASSERT_EQ_FMT(DNS_VALID, dns_validate_query(msg, len, &query), "%d");
    ASSERT_FALSE(query.has_opt);
    PASS();
}

/* Counts that promise more records than the message holds cannot be skipped. */
TEST section_count_beyond_message_is_formerr(void) {
    size_t len = valid_query();
    tu_put16(msg + 10, 1);                   /* ARCOUNT = 1, but no record follows */
    ASSERT_EQ_FMT(DNS_FORMERR, dns_validate_query(msg, len, &query), "%d");
    PASS();
}

/* TC, AA, RA, AD, Z and CD in a query must not be treated as errors. */
TEST unusual_header_flags_are_not_errors(void) {
    size_t len = valid_query();
    tu_put16(msg + 2, 0x0200 | 0x0400 | 0x0080 | 0x0020 | 0x0040 | 0x0010 | TU_FLAG_RD);
    ASSERT_EQ_FMT(DNS_VALID, dns_validate_query(msg, len, &query), "%d");
    PASS();
}

/* Documents the current behaviour for octets after the last record: FORMERR.
 * assignment.md does not say what to do (see TODO in dns_parsing.c). */
TEST trailing_octets_are_currently_formerr(void) {
    size_t len = valid_query();
    msg[len++] = 0;
    ASSERT_EQ_FMT(DNS_FORMERR, dns_validate_query(msg, len, &query), "%d");
    PASS();
}

/* ---- steps 7 and 8 -------------------------------------------------------- */

/* Step 7: any class other than IN (CH, ANY) is NOTIMP. */
TEST class_other_than_in_is_notimp(void) {
    uint8_t wire[64];
    size_t wire_len = tu_name(wire, "example.com");
    uint16_t classes[] = {3 /* CH */, 255 /* ANY */};

    for (size_t i = 0; i < sizeof(classes) / sizeof(classes[0]); i++) {
        size_t len = tu_query_wire(msg, 1, TU_FLAG_RD, wire, wire_len, 1, classes[i]);
        ASSERT_EQ_FMT(DNS_NOTIMP, dns_validate_query(msg, len, &query), "%d");
    }
    PASS();
}

/* Step 8: AXFR and IXFR are REFUSED. */
TEST zone_transfer_types_are_refused(void) {
    ASSERT_EQ_FMT(DNS_REFUSED, dns_validate_query(msg, tu_query(msg, "example.com", 252), &query), "%d");
    ASSERT_EQ_FMT(DNS_REFUSED, dns_validate_query(msg, tu_query(msg, "example.com", 251), &query), "%d");
    PASS();
}

/* Step 7 comes before step 8: class CH with AXFR is NOTIMP, not REFUSED. */
TEST class_is_checked_before_type(void) {
    uint8_t wire[64];
    size_t wire_len = tu_name(wire, "example.com");
    size_t len = tu_query_wire(msg, 1, TU_FLAG_RD, wire, wire_len, 252, 3);
    ASSERT_EQ_FMT(DNS_NOTIMP, dns_validate_query(msg, len, &query), "%d");
    PASS();
}

/* Other QTYPEs (HTTPS, ANY, unknown) are valid and simply forwarded. */
TEST ordinary_types_are_valid(void) {
    uint16_t types[] = {1, 28, 15, 255, 65, 12345};

    for (size_t i = 0; i < sizeof(types) / sizeof(types[0]); i++) {
        size_t len = tu_query(msg, "example.com", types[i]);
        ASSERT_EQ_FMT(DNS_VALID, dns_validate_query(msg, len, &query), "%d");
        ASSERT_EQ_FMT(types[i], query.question.qtype, "%u");
    }
    PASS();
}

/* A valid query yields the parsed header and question. */
TEST valid_query_is_parsed(void) {
    size_t len = valid_query();
    ASSERT_EQ_FMT(DNS_VALID, dns_validate_query(msg, len, &query), "%d");
    ASSERT(query.question_parsed);
    ASSERT_EQ_FMT((uint16_t)0x1234, query.header.id, "%u");
    ASSERT_EQ_FMT((size_t)13, query.question.name_length, "%zu");   /* 7example3com0 */
    ASSERT_EQ_FMT(len, query.question_end, "%zu");
    PASS();
}

/* ---- upstream response checks (forwarding) -------------------------------- */

static DNSQuestion question_of(const char *name, uint16_t qtype) {
    DNSQuery q;
    uint8_t buf[512];
    size_t len = tu_query(buf, name, qtype);
    dns_validate_query(buf, len, &q);
    return q.question;
}

/* Names are compared case-insensitively; type and class must match. */
TEST question_equality_ignores_case_only(void) {
    DNSQuestion a = question_of("example.com", 1);
    ASSERT(dns_question_equal(&a, &a));

    DNSQuestion upper = question_of("EXAMPLE.Com", 1);
    ASSERT(dns_question_equal(&a, &upper));

    DNSQuestion other_type = question_of("example.com", 28);
    ASSERT_FALSE(dns_question_equal(&a, &other_type));

    DNSQuestion other_name = question_of("example.org", 1);
    ASSERT_FALSE(dns_question_equal(&a, &other_name));
    PASS();
}

/* A valid upstream response has QR=1, OPCODE=0, QDCOUNT=1 and the same question. */
TEST upstream_response_validation(void) {
    DNSQuestion expected = question_of("example.com", 1);
    size_t len = valid_query();

    tu_put16(msg + 2, FLAG_QR | TU_FLAG_RD);
    ASSERT(dns_validate_response(msg, len, &expected));

    tu_put16(msg + 2, TU_FLAG_RD);                          /* QR = 0 */
    ASSERT_FALSE(dns_validate_response(msg, len, &expected));

    tu_put16(msg + 2, FLAG_QR | OPCODE(4));                 /* OPCODE != 0 */
    ASSERT_FALSE(dns_validate_response(msg, len, &expected));

    tu_put16(msg + 2, FLAG_QR);
    tu_put16(msg + 4, 0);                                   /* QDCOUNT != 1 */
    ASSERT_FALSE(dns_validate_response(msg, len, &expected));
    tu_put16(msg + 4, 1);

    ASSERT_FALSE(dns_validate_response(msg, 11, &expected)); /* shorter than a header */

    DNSQuestion different = question_of("example.org", 1);   /* answers another question */
    ASSERT_FALSE(dns_validate_response(msg, len, &different));
    PASS();
}

SUITE(message_processing) {
    RUN_TEST(short_message_is_dropped);
    RUN_TEST(response_flag_is_dropped);
    RUN_TEST(non_query_opcode_is_notimp);
    RUN_TEST(qdcount_other_than_one_is_formerr);
    RUN_TEST(opcode_is_checked_before_qdcount);
    RUN_TEST(question_not_parsed_for_header_errors);
    RUN_TEST(label_63_is_valid_64_is_not);
    RUN_TEST(reserved_label_lengths_are_formerr);
    RUN_TEST(compression_pointer_in_question_is_formerr);
    RUN_TEST(name_255_is_valid_256_is_not);
    RUN_TEST(truncated_question_is_formerr);
    RUN_TEST(single_opt_is_accepted_and_size_recorded);
    RUN_TEST(two_opt_records_are_formerr);
    RUN_TEST(opt_with_non_root_owner_is_formerr);
    RUN_TEST(opt_in_answer_section_is_formerr);
    RUN_TEST(other_records_are_skipped);
    RUN_TEST(section_count_beyond_message_is_formerr);
    RUN_TEST(unusual_header_flags_are_not_errors);
    RUN_TEST(trailing_octets_are_currently_formerr);
    RUN_TEST(class_other_than_in_is_notimp);
    RUN_TEST(zone_transfer_types_are_refused);
    RUN_TEST(class_is_checked_before_type);
    RUN_TEST(ordinary_types_are_valid);
    RUN_TEST(valid_query_is_parsed);
}

SUITE(upstream_response) {
    RUN_TEST(question_equality_ignores_case_only);
    RUN_TEST(upstream_response_validation);
}

GREATEST_MAIN_DEFS();

int main(int argc, char **argv) {
    GREATEST_MAIN_BEGIN();
    RUN_SUITE(message_processing);
    RUN_SUITE(upstream_response);
    GREATEST_MAIN_END();
}
