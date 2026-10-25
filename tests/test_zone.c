/* AI-ASSISTED: test cases drafted with an AI assistant. */

/**
 * @file test_zone.c
 * @brief Unit tests of local (zone) answers, following the "Zones" section of assignment.md.
 *
 * Zones come from tests/data/zones/ok/home_scenarios.zone (apex home.lan.) and the nested
 * zone lab_scenarios.zone (apex lab.home.lan.). The nested zone is loaded FIRST on purpose:
 * the result must not depend on the order in which zone files are given.
 * The tests run from the repository root (see `make test`).
 */
#include "greatest.h"
#include "test_util.h"
#include "test_dns_view.h"
#include "server.h"
#include "process.h"
#include "zone_list.h"

#define AA 0x0400

#define T_A     1
#define T_NS    2
#define T_CNAME 5
#define T_SOA   6
#define T_MX    15
#define T_TXT   16
#define T_AAAA  28
#define T_ANY   255

static ServerContext ctx;
static uint8_t request[1024];
static uint8_t response[65535];
static TvView view;

/* Ask the proxy for name/type; the parsed response lands in `view`. */
static ProcessResult ask(const char *name, uint16_t qtype) {
    size_t len = tu_query(request, name, qtype);
    ProcessResult r = process_message(&ctx, request, len, response, sizeof(response));
    if (r.status == PROCESS_READY) {
        tv_parse(response, r.response_len, &view);
    }
    return r;
}

/* ---- supported record types ----------------------------------------------- */

/* SOA, NS, A, AAAA, CNAME and MX are all answered from the zone, authoritatively. */
TEST supported_record_types_are_answered(void) {
    ProcessResult r = ask("home.lan", T_SOA);
    ASSERT_EQ(VERDICT_LOCAL, r.verdict);
    ASSERT(view.flags & AA);
    ASSERT_EQ_FMT((size_t)1, tv_count(view.an, view.an_count, T_SOA), "%zu");

    ask("home.lan", T_NS);
    ASSERT(tv_has(&view, view.an, view.an_count, "home.lan.", T_NS, "ns1.home.lan."));

    ask("home.lan", T_MX);
    ASSERT(tv_has(&view, view.an, view.an_count, "home.lan.", T_MX, "10 mail.home.lan."));

    ask("ns1.home.lan", T_A);
    ASSERT(tv_has(&view, view.an, view.an_count, "ns1.home.lan.", T_A, "192.168.1.254"));

    ask("router.home.lan", T_AAAA);
    ASSERT(tv_has(&view, view.an, view.an_count, "router.home.lan.", T_AAAA, "fd00::1"));

    ask("www.home.lan", T_CNAME);
    ASSERT(tv_has(&view, view.an, view.an_count, "www.home.lan.", T_CNAME, "router.home.lan."));
    PASS();
}

/* A record of a registered but unsupported type (TXT) is skipped: no data is returned,
 * but its owner still exists, so the answer is NOERROR (NODATA) and not NXDOMAIN. */
TEST unsupported_type_is_skipped_but_owner_exists(void) {
    for (uint16_t type = 0; type < 3; type++) {
        uint16_t qtype = type == 0 ? T_TXT : (type == 1 ? T_A : T_ANY);
        ProcessResult r = ask("notes.home.lan", qtype);

        ASSERT_EQ(VERDICT_LOCAL, r.verdict);
        ASSERT_EQ_FMT(RCODE_NOERROR, view.rcode, "%d");
        ASSERT_EQ_FMT((size_t)0, view.an_count, "%zu");
        ASSERT_EQ_FMT((size_t)1, tv_count(view.ns, view.ns_count, T_SOA), "%zu");   /* NODATA carries the SOA */
    }
    PASS();
}

/* ---- 1. membership: apex or below, case-insensitive ------------------------ */

/* "A name belongs to a zone if it is the apex or below it, case-insensitively." */
TEST names_in_zone_are_local_others_are_not(void) {
    ASSERT_EQ(VERDICT_LOCAL, ask("home.lan", T_SOA).verdict);                /* the apex */
    ASSERT_EQ(VERDICT_LOCAL, ask("router.home.lan", T_A).verdict);           /* below it */
    ASSERT_EQ(VERDICT_LOCAL, ask("x.router.home.lan", T_A).verdict);         /* deeper below it */
    ASSERT_EQ(VERDICT_LOCAL, ask("ROUTER.HOME.LAN", T_A).verdict);           /* case-insensitive */
    ASSERT_EQ(PROCESS_FORWARD, ask("other.lan", T_A).status);                /* another zone */
    ASSERT_EQ(PROCESS_FORWARD, ask("fakehome.lan", T_A).status);             /* same suffix, not a label boundary */
    ASSERT_EQ(PROCESS_FORWARD, ask("lan", T_A).status);                      /* a parent of the apex */
    PASS();
}

/* A name that belongs to the zone but owns nothing does not exist: local NXDOMAIN, never forwarded. */
TEST name_in_zone_without_records_is_nxdomain(void) {
    ProcessResult r = ask("x.router.home.lan", T_A);
    ASSERT_EQ(PROCESS_READY, r.status);
    ASSERT_EQ_FMT(RCODE_NXDOMAIN, view.rcode, "%d");
    ASSERT(view.flags & AA);
    ASSERT_EQ_FMT((size_t)1, tv_count(view.ns, view.ns_count, T_SOA), "%zu");
    PASS();
}

/* ---- 2. nested zones: the longest apex wins -------------------------------- */

/* server.lab.home.lan belongs to both zones; the answer comes from lab.home.lan. */
TEST nested_zone_answers_from_longest_apex(void) {
    ask("server.lab.home.lan", T_A);
    ASSERT_EQ_FMT(RCODE_NOERROR, view.rcode, "%d");
    ASSERT(tv_has(&view, view.an, view.an_count, "server.lab.home.lan.", T_A, "192.168.2.10"));
    PASS();
}

/* A missing name in the nested zone is NXDOMAIN with the SOA of the NESTED zone. */
TEST nested_zone_nxdomain_carries_its_own_soa(void) {
    ask("missing.lab.home.lan", T_A);
    ASSERT_EQ_FMT(RCODE_NXDOMAIN, view.rcode, "%d");
    ASSERT_EQ_FMT((size_t)1, view.ns_count, "%zu");
    ASSERT_STR_EQ("lab.home.lan.", view.ns[0].owner);        /* not home.lan. */
    ASSERT_EQ_FMT(T_SOA, view.ns[0].type, "%d");
    ASSERT_EQ_FMT((uint32_t)120, view.ns[0].ttl, "%u");      /* min(600, minimum 120) of the nested zone */

    ask("missing.home.lan", T_A);                            /* and the parent still uses its own SOA */
    ASSERT_STR_EQ("home.lan.", view.ns[0].owner);
    ASSERT_EQ_FMT((uint32_t)3600, view.ns[0].ttl, "%u");
    PASS();
}

/* ---- 3. existence: own record, skipped record or in-zone ancestor ---------- */

/* office.home.lan owns nothing, but server.office.home.lan exists below it (empty non-terminal):
 * NOERROR, empty answer, SOA in authority. */
TEST empty_non_terminal_is_noerror_nodata(void) {
    ask("office.home.lan", T_A);
    ASSERT_EQ_FMT(RCODE_NOERROR, view.rcode, "%d");
    ASSERT_EQ_FMT((size_t)0, view.an_count, "%zu");
    ASSERT_EQ_FMT((size_t)1, tv_count(view.ns, view.ns_count, T_SOA), "%zu");
    ASSERT_STR_EQ("home.lan.", view.ns[0].owner);
    PASS();
}

/* A sibling that does not exist below the ancestor is NXDOMAIN; the existing child is answered. */
TEST unknown_name_below_ancestor_is_nxdomain(void) {
    ask("unknown.office.home.lan", T_A);
    ASSERT_EQ_FMT(RCODE_NXDOMAIN, view.rcode, "%d");

    ask("server.office.home.lan", T_A);
    ASSERT_EQ_FMT(RCODE_NOERROR, view.rcode, "%d");
    ASSERT(tv_has(&view, view.an, view.an_count, "server.office.home.lan.", T_A, "192.168.1.10"));
    PASS();
}

/* ---- 4. NS below the apex is an ordinary record ---------------------------- */

/* No delegation: a name below an NS owner is still answered locally from the zone. */
TEST ns_below_apex_does_not_delegate(void) {
    ProcessResult r = ask("server.delegated.home.lan", T_A);
    ASSERT_EQ(PROCESS_READY, r.status);                      /* answered here, not forwarded */
    ASSERT_EQ(VERDICT_LOCAL, r.verdict);
    ASSERT(tv_has(&view, view.an, view.an_count, "server.delegated.home.lan.", T_A, "192.168.1.20"));

    ask("delegated.home.lan", T_NS);                         /* the NS itself is returned as plain data */
    ASSERT(tv_has(&view, view.an, view.an_count, "delegated.home.lan.", T_NS, "ns2.home.lan."));
    PASS();
}

/* ---- records of the queried type, ANY -------------------------------------- */

/* All records of the queried type are returned, not only the first. */
TEST all_records_of_the_queried_type_are_returned(void) {
    ask("router.home.lan", T_A);
    ASSERT_EQ_FMT(RCODE_NOERROR, view.rcode, "%d");
    ASSERT_EQ_FMT((size_t)2, view.an_count, "%zu");
    ASSERT(tv_has(&view, view.an, view.an_count, "router.home.lan.", T_A, "192.168.1.1"));
    ASSERT(tv_has(&view, view.an, view.an_count, "router.home.lan.", T_A, "192.168.1.2"));
    PASS();
}

/* Only the queried type appears in the answer: AAAA returns the IPv6 address and no A records. */
TEST only_the_queried_type_is_returned(void) {
    ask("router.home.lan", T_AAAA);
    ASSERT_EQ_FMT((size_t)1, view.an_count, "%zu");
    ASSERT_EQ_FMT((size_t)0, tv_count(view.an, view.an_count, T_A), "%zu");
    ASSERT(tv_has(&view, view.an, view.an_count, "router.home.lan.", T_AAAA, "fd00::1"));
    PASS();
}

/* ANY returns every record set of THAT name (2 x A and AAAA), not the SOA or NS of the apex. */
TEST any_returns_every_record_set_of_the_name(void) {
    ask("router.home.lan", T_ANY);
    ASSERT_EQ_FMT(RCODE_NOERROR, view.rcode, "%d");
    ASSERT_EQ_FMT((size_t)3, view.an_count, "%zu");
    ASSERT_EQ_FMT((size_t)2, tv_count(view.an, view.an_count, T_A), "%zu");
    ASSERT_EQ_FMT((size_t)1, tv_count(view.an, view.an_count, T_AAAA), "%zu");
    ASSERT_EQ_FMT((size_t)0, tv_count(view.an, view.an_count, T_SOA), "%zu");
    ASSERT_EQ_FMT((size_t)0, tv_count(view.an, view.an_count, T_NS), "%zu");
    PASS();
}

SUITE(supported_types) {
    RUN_TEST(supported_record_types_are_answered);
    RUN_TEST(unsupported_type_is_skipped_but_owner_exists);
}

SUITE(zone_membership) {
    RUN_TEST(names_in_zone_are_local_others_are_not);
    RUN_TEST(name_in_zone_without_records_is_nxdomain);
    RUN_TEST(nested_zone_answers_from_longest_apex);
    RUN_TEST(nested_zone_nxdomain_carries_its_own_soa);
}

SUITE(name_existence) {
    RUN_TEST(empty_non_terminal_is_noerror_nodata);
    RUN_TEST(unknown_name_below_ancestor_is_nxdomain);
    RUN_TEST(ns_below_apex_does_not_delegate);
}

SUITE(queried_type_and_any) {
    RUN_TEST(all_records_of_the_queried_type_are_returned);
    RUN_TEST(only_the_queried_type_is_returned);
    RUN_TEST(any_returns_every_record_set_of_the_name);
}

GREATEST_MAIN_DEFS();

int main(int argc, char **argv) {
    GREATEST_MAIN_BEGIN();

    char lab[] = "tests/data/zones/ok/lab_scenarios.zone";
    char home[] = "tests/data/zones/ok/home_scenarios.zone";

    ctx.zone_root = createNode();
    ctx.block_root = createNode();
    load_zonelist(ctx.zone_root, lab);      /* nested zone first, then its parent */
    load_zonelist(ctx.zone_root, home);

    RUN_SUITE(supported_types);
    RUN_SUITE(zone_membership);
    RUN_SUITE(name_existence);
    RUN_SUITE(queried_type_and_any);

    freeNode(ctx.zone_root);
    freeNode(ctx.block_root);
    GREATEST_MAIN_END();
}
