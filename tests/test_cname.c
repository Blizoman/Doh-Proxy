/* AI-ASSISTED: test cases drafted with an AI assistant. */

/**
 * @file test_cname.c
 * @brief Unit tests of CNAME handling (assignment.md, "Zones"): when QTYPE is neither CNAME nor ANY,
 *        the CNAME is returned and the chain is followed for up to 8 hops while the target is in a
 *        loaded zone; the last name reached decides the RCODE.
 *
 * Zones: tests/data/zones/ok/cname.zone (apex cname.lan.) and cname_sub.zone (apex sub.cname.lan.).
 */
#include "greatest.h"
#include "test_util.h"
#include "test_dns_view.h"
#include "server.h"
#include "process.h"
#include "zone_list.h"

#define T_A     1
#define T_CNAME 5
#define T_SOA   6
#define T_AAAA  28
#define T_ANY   255

static ServerContext ctx;
static uint8_t request[1024];
static uint8_t response[65535];
static TvView view;

static ProcessResult ask(const char *name, uint16_t qtype) {
    size_t len = tu_query(request, name, qtype);
    ProcessResult r = process_message(&ctx, request, len, response, sizeof(response));
    if (r.status == PROCESS_READY) {
        tv_parse(response, r.response_len, &view);
    }
    return r;
}

/* The i-th answer record has this owner, type and rdata (checks the ORDER of the chain). */
static bool answer_is(size_t i, const char *owner, uint16_t type, const char *rdata) {
    char text[256];
    if (i >= view.an_count || view.an[i].type != type || strcmp(view.an[i].owner, owner) != 0) {
        return false;
    }
    tv_rdata(&view, &view.an[i], text, sizeof(text));
    return strcmp(text, rdata) == 0;
}

/* Append the CNAME hops "<prefix>1 -> <prefix>2 ..." and check the first `count` answers are exactly them. */
static bool chain_is(const char *prefix, size_t count) {
    char owner[64], target[64];
    for (size_t i = 1; i <= count; i++) {
        snprintf(owner, sizeof(owner), "%s%zu.cname.lan.", prefix, i);
        snprintf(target, sizeof(target), "%s%zu.cname.lan.", prefix, i + 1);
        if (!answer_is(i - 1, owner, T_CNAME, target)) {
            return false;
        }
    }
    return true;
}

/* ---- the basic alias ------------------------------------------------------ */

/* media -> nas: the CNAME is returned first, then the A record of the target. */
TEST cname_is_followed_to_the_target_address(void) {
    ProcessResult r = ask("media.cname.lan", T_A);
    ASSERT_EQ(VERDICT_LOCAL, r.verdict);
    ASSERT_EQ_FMT(RCODE_NOERROR, view.rcode, "%d");
    ASSERT_EQ_FMT((size_t)2, view.an_count, "%zu");
    ASSERT(answer_is(0, "media.cname.lan.", T_CNAME, "nas.cname.lan."));
    ASSERT(answer_is(1, "nas.cname.lan.", T_A, "192.168.1.20"));
    ASSERT_EQ_FMT((uint32_t)3600, view.an[0].ttl, "%u");           /* TTLs are returned unchanged */
    ASSERT_EQ_FMT((uint32_t)3600, view.an[1].ttl, "%u");
    PASS();
}

/* The chain follows the QTYPE: AAAA gives the CNAME and the AAAA record of the target. */
TEST cname_chain_follows_the_queried_type(void) {
    ask("media.cname.lan", T_AAAA);
    ASSERT_EQ_FMT((size_t)2, view.an_count, "%zu");
    ASSERT(answer_is(0, "media.cname.lan.", T_CNAME, "nas.cname.lan."));
    ASSERT(answer_is(1, "nas.cname.lan.", T_AAAA, "fd00::20"));
    PASS();
}

/* a -> b -> c -> d: three CNAMEs, then the A record. */
TEST cname_to_cname_to_address(void) {
    ask("a.cname.lan", T_A);
    ASSERT_EQ_FMT(RCODE_NOERROR, view.rcode, "%d");
    ASSERT_EQ_FMT((size_t)4, view.an_count, "%zu");
    ASSERT(answer_is(0, "a.cname.lan.", T_CNAME, "b.cname.lan."));
    ASSERT(answer_is(1, "b.cname.lan.", T_CNAME, "c.cname.lan."));
    ASSERT(answer_is(2, "c.cname.lan.", T_CNAME, "d.cname.lan."));
    ASSERT(answer_is(3, "d.cname.lan.", T_A, "192.168.1.50"));
    PASS();
}

/* ---- QTYPE = CNAME and ANY: the chain is not followed ----------------------- */

/* QTYPE=CNAME returns only the first CNAME. */
TEST qtype_cname_returns_only_the_first_cname(void) {
    ask("a.cname.lan", T_CNAME);
    ASSERT_EQ_FMT(RCODE_NOERROR, view.rcode, "%d");
    ASSERT_EQ_FMT((size_t)1, view.an_count, "%zu");
    ASSERT(answer_is(0, "a.cname.lan.", T_CNAME, "b.cname.lan."));
    PASS();
}

/* ANY returns every record set of the queried name (here only the CNAME), nothing from the target. */
TEST qtype_any_returns_only_the_records_of_the_name(void) {
    ask("media.cname.lan", T_ANY);
    ASSERT_EQ_FMT(RCODE_NOERROR, view.rcode, "%d");
    ASSERT_EQ_FMT((size_t)1, view.an_count, "%zu");
    ASSERT(answer_is(0, "media.cname.lan.", T_CNAME, "nas.cname.lan."));
    PASS();
}

/* ---- the last name decides the RCODE ---------------------------------------- */

/* The target exists but has no record of the type: NOERROR, the CNAME, and the SOA in authority. */
TEST target_without_the_queried_type_is_noerror_with_soa(void) {
    ask("tosolo.cname.lan", T_AAAA);
    ASSERT_EQ_FMT(RCODE_NOERROR, view.rcode, "%d");
    ASSERT_EQ_FMT((size_t)1, view.an_count, "%zu");
    ASSERT(answer_is(0, "tosolo.cname.lan.", T_CNAME, "solo.cname.lan."));
    ASSERT_EQ_FMT((size_t)1, view.ns_count, "%zu");
    ASSERT_EQ_FMT(T_SOA, view.ns[0].type, "%d");
    ASSERT_STR_EQ("cname.lan.", view.ns[0].owner);
    ASSERT_EQ_FMT((uint32_t)900, view.ns[0].ttl, "%u");            /* min(zone TTL 3600, SOA minimum 900) */
    PASS();
}

/* The target is in the zone but does not exist: NXDOMAIN, the CNAME, and the SOA in authority. */
TEST missing_target_in_zone_is_nxdomain_with_soa(void) {
    ask("tomissing.cname.lan", T_A);
    ASSERT_EQ_FMT(RCODE_NXDOMAIN, view.rcode, "%d");
    ASSERT_EQ_FMT((size_t)1, view.an_count, "%zu");
    ASSERT(answer_is(0, "tomissing.cname.lan.", T_CNAME, "missing.cname.lan."));
    ASSERT_EQ_FMT((size_t)1, view.ns_count, "%zu");
    ASSERT_STR_EQ("cname.lan.", view.ns[0].owner);
    PASS();
}

/* The chain ends in another loaded zone: that zone's SOA is used, and it decides the RCODE. */
TEST chain_into_nested_zone_uses_its_soa(void) {
    ask("cross.cname.lan", T_A);
    ASSERT_EQ_FMT(RCODE_NOERROR, view.rcode, "%d");
    ASSERT_EQ_FMT((size_t)2, view.an_count, "%zu");
    ASSERT(answer_is(1, "host.sub.cname.lan.", T_A, "10.9.9.9"));
    ASSERT_EQ_FMT((uint32_t)100, view.an[1].ttl, "%u");            /* TTL of the nested zone */

    ask("crossbad.cname.lan", T_A);
    ASSERT_EQ_FMT(RCODE_NXDOMAIN, view.rcode, "%d");
    ASSERT_EQ_FMT((size_t)1, view.ns_count, "%zu");
    ASSERT_STR_EQ("sub.cname.lan.", view.ns[0].owner);             /* not cname.lan. */
    ASSERT_EQ_FMT((uint32_t)77, view.ns[0].ttl, "%u");
    PASS();
}

/* ---- the chain ends ---------------------------------------------------------- */

/* A target outside every loaded zone ends the chain: NOERROR, the CNAME, no SOA, and no forwarding. */
TEST target_outside_all_zones_ends_the_chain(void) {
    ProcessResult r = ask("outside.cname.lan", T_A);
    ASSERT_EQ(PROCESS_READY, r.status);                            /* answered locally, never forwarded */
    ASSERT_EQ(VERDICT_LOCAL, r.verdict);
    ASSERT_EQ_FMT(RCODE_NOERROR, view.rcode, "%d");
    ASSERT_EQ_FMT((size_t)1, view.an_count, "%zu");
    ASSERT(answer_is(0, "outside.cname.lan.", T_CNAME, "www.google.com."));
    ASSERT_EQ_FMT((size_t)0, view.ns_count, "%zu");                /* no SOA */
    PASS();
}

/* A loop is detected: NOERROR, each CNAME exactly once, no SOA. */
TEST cname_loop_returns_each_cname_once(void) {
    ask("loop1.cname.lan", T_A);
    ASSERT_EQ_FMT(RCODE_NOERROR, view.rcode, "%d");
    ASSERT_EQ_FMT((size_t)2, view.an_count, "%zu");
    ASSERT(answer_is(0, "loop1.cname.lan.", T_CNAME, "loop2.cname.lan."));
    ASSERT(answer_is(1, "loop2.cname.lan.", T_CNAME, "loop1.cname.lan."));
    ASSERT_EQ_FMT((size_t)0, view.ns_count, "%zu");
    PASS();
}

/* ---- the 8 hop limit --------------------------------------------------------- */

/* Eight hops are followed completely: h1 ... h8 (8 CNAMEs) and then the A record of h9. */
TEST chain_of_8_hops_is_followed_to_the_address(void) {
    ask("h1.cname.lan", T_A);
    ASSERT_EQ_FMT(RCODE_NOERROR, view.rcode, "%d");
    ASSERT_EQ_FMT((size_t)9, view.an_count, "%zu");
    ASSERT_EQ_FMT((size_t)8, tv_count(view.an, view.an_count, T_CNAME), "%zu");
    ASSERT(chain_is("h", 8));
    ASSERT(answer_is(8, "h9.cname.lan.", T_A, "10.8.0.9"));        /* the target after the 8th hop is answered */
    PASS();
}

/* A ninth hop is NOT followed: only j1 ... j8 are returned, j9's CNAME and the address behind it are not. */
TEST chain_of_9_hops_stops_after_the_eighth(void) {
    ProcessResult r = ask("j1.cname.lan", T_A);
    ASSERT_EQ(VERDICT_LOCAL, r.verdict);
    ASSERT_EQ_FMT(RCODE_NOERROR, view.rcode, "%d");                /* the limit ends the chain like a loop */
    ASSERT_EQ_FMT((size_t)8, view.an_count, "%zu");
    ASSERT_EQ_FMT((size_t)8, tv_count(view.an, view.an_count, T_CNAME), "%zu");
    ASSERT(chain_is("j", 8));
    ASSERT_EQ_FMT((size_t)0, tv_count(view.an, view.an_count, T_A), "%zu");
    ASSERT_FALSE(tv_has(&view, view.an, view.an_count, "j9.cname.lan.", T_CNAME, "j10.cname.lan."));
    ASSERT_EQ_FMT((size_t)0, view.ns_count, "%zu");                /* no SOA */
    PASS();
}

SUITE(cname_basics) {
    RUN_TEST(cname_is_followed_to_the_target_address);
    RUN_TEST(cname_chain_follows_the_queried_type);
    RUN_TEST(cname_to_cname_to_address);
    RUN_TEST(qtype_cname_returns_only_the_first_cname);
    RUN_TEST(qtype_any_returns_only_the_records_of_the_name);
}

SUITE(cname_rcode) {
    RUN_TEST(target_without_the_queried_type_is_noerror_with_soa);
    RUN_TEST(missing_target_in_zone_is_nxdomain_with_soa);
    RUN_TEST(chain_into_nested_zone_uses_its_soa);
}

SUITE(cname_chain_end) {
    RUN_TEST(target_outside_all_zones_ends_the_chain);
    RUN_TEST(cname_loop_returns_each_cname_once);
    RUN_TEST(chain_of_8_hops_is_followed_to_the_address);
    RUN_TEST(chain_of_9_hops_stops_after_the_eighth);
}

GREATEST_MAIN_DEFS();

int main(int argc, char **argv) {
    GREATEST_MAIN_BEGIN();

    char main_zone[] = "tests/data/zones/ok/cname.zone";
    char sub_zone[] = "tests/data/zones/ok/cname_sub.zone";

    ctx.zone_root = createNode();
    ctx.block_root = createNode();
    load_zonelist(ctx.zone_root, main_zone);
    load_zonelist(ctx.zone_root, sub_zone);

    RUN_SUITE(cname_basics);
    RUN_SUITE(cname_rcode);
    RUN_SUITE(cname_chain_end);

    freeNode(ctx.zone_root);
    freeNode(ctx.block_root);
    GREATEST_MAIN_END();
}
