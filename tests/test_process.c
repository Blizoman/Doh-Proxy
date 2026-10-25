/* AI-ASSISTED: test cases and scaffolding drafted with an AI assistant. */

/**
 * @file test_process.c
 * @brief Unit tests of process_message(): the verdict (local / blocked / forwarded /
 *        invalid / dropped) and the response the proxy builds for every query.
 *
 * Zones and the blocklist are loaded from tests/data/ (the tests run from the
 * repository root, see `make test`).
 */
#include "greatest.h"
#include "test_util.h"
#include "server.h"
#include "process.h"
#include "block_list.h"
#include "zone_list.h"

static ServerContext ctx;
static uint8_t request[1024];
static uint8_t response[65535];

static ProcessResult run(size_t request_len) {
    return process_message(&ctx, request, request_len, response, sizeof(response));
}

static ProcessResult ask(const char *name, uint16_t qtype) {
    return run(tu_query(request, name, qtype));
}

#define RCODE_OF(msg) ((msg)[3] & 0x0F)
#define FLAGS_OF(msg) tu_get16((msg) + 2)
#define AA 0x0400
#define RA 0x0080
#define QR 0x8000

/* ---- local (zones) -------------------------------------------------------- */

/* A name in a zone is answered locally and authoritatively (AA = 1). */
TEST zone_name_is_local_and_authoritative(void) {
    ProcessResult r = ask("c.home.lan", 1);
    ASSERT_EQ(PROCESS_READY, r.status);
    ASSERT_EQ(VERDICT_LOCAL, r.verdict);
    ASSERT_EQ(RCODE_NOERROR, r.rcode);
    ASSERT(FLAGS_OF(response) & AA);
    ASSERT_EQ_FMT((uint16_t)1, tu_get16(response + 6), "%u");        /* one answer */
    PASS();
}

/* A missing name inside a zone is NXDOMAIN, still local and authoritative. */
TEST missing_name_in_zone_is_local_nxdomain(void) {
    ProcessResult r = ask("missing.home.lan", 1);
    ASSERT_EQ(VERDICT_LOCAL, r.verdict);
    ASSERT_EQ(RCODE_NXDOMAIN, r.rcode);
    ASSERT(FLAGS_OF(response) & AA);
    PASS();
}

/* A name that is both in a zone and on the blocklist is never blocked (it stays local). */
TEST zone_wins_over_blocklist(void) {
    ProcessResult r = ask("ns1.home.lan", 1);        /* ns1.home.lan is in tests/data/blocklists/basic.txt */
    ASSERT_EQ(PROCESS_READY, r.status);
    ASSERT_EQ(VERDICT_LOCAL, r.verdict);
    ASSERT_EQ(RCODE_NOERROR, r.rcode);
    PASS();
}

/* ---- blocked -------------------------------------------------------------- */

/* A blocked name gets NXDOMAIN for every QTYPE, with empty answer and authority. */
TEST blocked_name_is_nxdomain_for_every_type(void) {
    uint16_t types[] = {1, 28, 15, 16, 255, 65};

    for (size_t i = 0; i < sizeof(types) / sizeof(types[0]); i++) {
        ProcessResult r = ask("ads.example.com", types[i]);
        ASSERT_EQ(PROCESS_READY, r.status);
        ASSERT_EQ(VERDICT_BLOCKED, r.verdict);
        ASSERT_EQ(RCODE_NXDOMAIN, r.rcode);
        ASSERT_EQ_FMT(RCODE_NXDOMAIN, RCODE_OF(response), "%d");  /* what is on the wire */
        ASSERT_EQ_FMT((uint16_t)0, tu_get16(response + 6), "%u");    /* ANCOUNT */
        ASSERT_EQ_FMT((uint16_t)0, tu_get16(response + 8), "%u");    /* NSCOUNT */
        ASSERT_FALSE(FLAGS_OF(response) & AA);
    }
    PASS();
}

/* A blocklist entry blocks its whole subtree, case-insensitively. */
TEST blocked_subtree_and_case(void) {
    ASSERT_EQ(VERDICT_BLOCKED, ask("www.ads.example.com", 1).verdict);
    ASSERT_EQ(VERDICT_BLOCKED, ask("a.b.ADS.Example.COM", 1).verdict);
    PASS();
}

/* The match is on a label boundary: bads.example.com is NOT below ads.example.com. */
TEST blocking_respects_label_boundary(void) {
    ASSERT_EQ(PROCESS_FORWARD, ask("bads.example.com", 1).status);
    ASSERT_EQ(PROCESS_FORWARD, ask("example.com", 1).status);          /* the parent is not blocked */
    PASS();
}

/* ---- forwarded ------------------------------------------------------------ */

/* Everything else is forwarded (no response is built here). */
TEST other_names_are_forwarded(void) {
    ProcessResult r = ask("www.fit.vut.cz", 1);
    ASSERT_EQ(PROCESS_FORWARD, r.status);
    ASSERT_EQ(VERDICT_FORWARDED, r.verdict);
    PASS();
}

/* ---- invalid -------------------------------------------------------------- */

/* Steps 3-8: the proxy answers with the RCODE of the failed check. */
TEST invalid_messages_get_error_responses(void) {
    size_t len = tu_query(request, "example.com", 1);
    tu_put16(request + 2, 5 << 11);                                   /* OPCODE 5 */
    ProcessResult r = run(len);
    ASSERT_EQ(VERDICT_INVALID, r.verdict);
    ASSERT_EQ(RCODE_NOTIMP, r.rcode);

    len = tu_query(request, "example.com", 1);
    tu_put16(request + 4, 2);                                         /* QDCOUNT 2 */
    r = run(len);
    ASSERT_EQ(VERDICT_INVALID, r.verdict);
    ASSERT_EQ(RCODE_FORMERR, r.rcode);

    r = ask("example.com", 252);                                      /* AXFR */
    ASSERT_EQ(VERDICT_INVALID, r.verdict);
    ASSERT_EQ(RCODE_REFUSED, r.rcode);
    PASS();
}

/* Common header rules for every response the proxy builds. */
TEST error_response_header_rules(void) {
    size_t len = tu_query(request, "example.com", 252);               /* REFUSED */
    tu_put16(request, 0xBEEF);
    tu_put16(request + 2, TU_FLAG_RD | 0x0010);                       /* RD and CD set */
    ProcessResult r = run(len);

    ASSERT_EQ(PROCESS_READY, r.status);
    ASSERT_EQ_FMT((uint16_t)0xBEEF, tu_get16(response), "%u");        /* ID copied */
    ASSERT(FLAGS_OF(response) & QR);
    ASSERT(FLAGS_OF(response) & RA);                                  /* RA = 1 */
    ASSERT(FLAGS_OF(response) & TU_FLAG_RD);                          /* RD copied */
    ASSERT(FLAGS_OF(response) & 0x0010);                              /* CD copied */
    ASSERT_FALSE(FLAGS_OF(response) & 0x0020);                        /* AD = 0 */
    ASSERT_FALSE(FLAGS_OF(response) & 0x0040);                        /* Z = 0 */
    ASSERT_FALSE(FLAGS_OF(response) & AA);                            /* AA only for local */
    ASSERT_EQ_FMT((uint16_t)1, tu_get16(response + 4), "%u");         /* question copied */
    ASSERT_EQ_FMT(0, memcmp(response + 12, request + 12, len - 12), "%d");
    PASS();
}

/* If the question was never parsed (QDCOUNT != 1), the response has QDCOUNT = 0. */
TEST unparsed_question_gives_qdcount_zero(void) {
    size_t len = tu_query(request, "example.com", 1);
    tu_put16(request + 4, 2);
    ProcessResult r = run(len);
    ASSERT_EQ_FMT(RCODE_FORMERR, r.rcode, "%d");
    ASSERT_EQ_FMT((uint16_t)0, tu_get16(response + 4), "%u");
    ASSERT_EQ_FMT((size_t)12, r.response_len, "%zu");
    PASS();
}

/* OPT: echoed only when the query carried one and passed step 6. */
TEST opt_is_echoed_only_for_queries_that_passed_step_6(void) {
    size_t len = tu_add_opt(request, tu_query(request, "example.com", 252), 4096);
    ProcessResult r = run(len);                                       /* REFUSED, but step 6 passed */
    ASSERT_EQ(RCODE_REFUSED, r.rcode);
    ASSERT_EQ_FMT((uint16_t)1, tu_get16(response + 10), "%u");        /* ARCOUNT = 1 */
    const uint8_t *opt = response + r.response_len - 11;
    ASSERT_EQ_FMT(41, tu_get16(opt + 1), "%d");                       /* TYPE OPT */
    ASSERT_EQ_FMT(1232, tu_get16(opt + 3), "%d");                     /* payload size */
    ASSERT_EQ_FMT(0, opt[5], "%d");                                   /* extended RCODE */
    ASSERT_EQ_FMT(0, opt[6], "%d");                                   /* version 0 */

    len = tu_add_opt(request, tu_query(request, "example.com", 1), 1232);
    len = tu_add_opt(request, len, 1232);                             /* two OPT = FORMERR (step 6) */
    r = run(len);
    ASSERT_EQ(RCODE_FORMERR, r.rcode);
    ASSERT_EQ_FMT((uint16_t)0, tu_get16(response + 10), "%u");        /* no OPT in the answer */
    PASS();
}

/* ---- dropped -------------------------------------------------------------- */

/* Steps 1-2: no response at all. */
TEST dropped_messages_have_no_response(void) {
    ProcessResult r = run(5);
    ASSERT_EQ(PROCESS_DROP, r.status);
    ASSERT_EQ(VERDICT_DROPPED, r.verdict);

    size_t len = tu_query(request, "example.com", 1);
    tu_put16(request + 2, QR);
    r = run(len);
    ASSERT_EQ(PROCESS_DROP, r.status);
    ASSERT_EQ(VERDICT_DROPPED, r.verdict);
    PASS();
}

SUITE(local) {
    RUN_TEST(zone_name_is_local_and_authoritative);
    RUN_TEST(missing_name_in_zone_is_local_nxdomain);
    RUN_TEST(zone_wins_over_blocklist);
}

SUITE(blocked) {
    RUN_TEST(blocked_name_is_nxdomain_for_every_type);
    RUN_TEST(blocked_subtree_and_case);
    RUN_TEST(blocking_respects_label_boundary);
}

SUITE(forwarded_and_invalid) {
    RUN_TEST(other_names_are_forwarded);
    RUN_TEST(invalid_messages_get_error_responses);
    RUN_TEST(error_response_header_rules);
    RUN_TEST(unparsed_question_gives_qdcount_zero);
    RUN_TEST(opt_is_echoed_only_for_queries_that_passed_step_6);
    RUN_TEST(dropped_messages_have_no_response);
}

GREATEST_MAIN_DEFS();

int main(int argc, char **argv) {
    GREATEST_MAIN_BEGIN();

    char zone1[] = "tests/data/zones/ok/chain.zone";
    char zone2[] = "tests/data/zones/ok/lab.zone";
    char blocklist[] = "tests/data/blocklists/basic.txt";

    ctx.zone_root = createNode();
    ctx.block_root = createNode();
    load_zonelist(ctx.zone_root, zone1);
    load_zonelist(ctx.zone_root, zone2);
    load_blocklist(ctx.block_root, blocklist);

    RUN_SUITE(local);
    RUN_SUITE(blocked);
    RUN_SUITE(forwarded_and_invalid);

    freeNode(ctx.zone_root);
    freeNode(ctx.block_root);
    GREATEST_MAIN_END();
}
