/* AI-ASSISTED: test cases drafted with an AI assistant. */

/**
 * @file test_local_first.c
 * @brief Names in a loaded zone are always `local` (never blocked, never forwarded), and lookups
 *        ignore the case of letters (assignment.md: "Names in a loaded zone MUST NOT be blocked or
 *        forwarded, even if a blocklist entry covers them").
 *
 * The blocklist here contains `lan` (ABOVE the apex) and `home.lan` (EQUAL to the apex).
 * Not repeated here: ns1.home.lan in a zone and on a blocklist -> test_process.c.
 */
#include "greatest.h"
#include "test_env.h"

#define T_A 1
#define T_SOA 6
#define T_MX 15
#define AA 0x0400

static TzEnv env;

static const char *HOME_ZONE =
    "$ORIGIN home.lan.\n$TTL 3600\n"
    "@ IN SOA ns1 admin 1 7200 3600 1209600 900\n"
    "@ IN MX 10 mail\n"
    "router IN A 192.168.1.1\n";

static const char *NESTED_ZONE =
    "$ORIGIN lab.home.lan.\n$TTL 600\n"
    "@ IN SOA ns1 admin 1 7200 3600 1209600 120\n"
    "server IN A 192.168.2.10\n";

static const char *BLOCKLIST = "lan\nhome.lan\nads.example.com\n";

static void setup(void *unused) {
    (void)unused;
    const char *zones[] = {HOME_ZONE, NESTED_ZONE};
    tz_init(&env, zones, 2, BLOCKLIST);
}

static void teardown(void *unused) {
    (void)unused;
    tz_free(&env);
}

/* ---- zone beats blocklist ---------------------------------------------------- */

/* Everything below home.lan is `local` although home.lan is on the blocklist: the apex, existing
 * names, missing names (local NXDOMAIN, authoritative) and deep names. Nothing is `blocked`/`forwarded`. */
TEST names_in_a_zone_are_local_even_if_the_blocklist_covers_them(void) {
    ProcessResult r = tz_ask(&env, "home.lan", T_SOA);
    ASSERT_EQ(VERDICT_LOCAL, r.verdict);
    ASSERT_EQ_FMT(RCODE_NOERROR, env.view.rcode, "%d");

    r = tz_ask(&env, "router.home.lan", T_A);
    ASSERT_EQ(VERDICT_LOCAL, r.verdict);
    ASSERT_EQ_FMT((size_t)1, env.view.an_count, "%zu");

    r = tz_ask(&env, "missing.home.lan", T_A);                         /* does not exist: still local */
    ASSERT_EQ(PROCESS_READY, r.status);
    ASSERT_EQ(VERDICT_LOCAL, r.verdict);
    ASSERT_EQ_FMT(RCODE_NXDOMAIN, env.view.rcode, "%d");
    ASSERT(env.view.flags & AA);

    r = tz_ask(&env, "a.b.c.missing.home.lan", T_MX);
    ASSERT_EQ(VERDICT_LOCAL, r.verdict);
    ASSERT_EQ_FMT(RCODE_NXDOMAIN, env.view.rcode, "%d");
    PASS();
}

/* The nested zone is local as well. */
TEST names_in_a_nested_zone_are_local(void) {
    ProcessResult r = tz_ask(&env, "missing.lab.home.lan", T_A);
    ASSERT_EQ(VERDICT_LOCAL, r.verdict);
    ASSERT_EQ_FMT(RCODE_NXDOMAIN, env.view.rcode, "%d");
    PASS();
}

/* The blocklist entry `lan` above the apex still blocks names that are NOT in a zone. */
TEST blocklist_above_the_apex_blocks_only_outside_the_zone(void) {
    ProcessResult r = tz_ask(&env, "other.lan", T_A);
    ASSERT_EQ(VERDICT_BLOCKED, r.verdict);
    ASSERT_EQ_FMT(RCODE_NXDOMAIN, env.view.rcode, "%d");
    ASSERT_FALSE(env.view.flags & AA);                                 /* blocked is not authoritative */

    r = tz_ask(&env, "fakehome.lan", T_A);                             /* same suffix, other label */
    ASSERT_EQ(VERDICT_BLOCKED, r.verdict);

    r = tz_ask(&env, "ads.example.com", T_A);
    ASSERT_EQ(VERDICT_BLOCKED, r.verdict);
    PASS();
}

/* ---- case-insensitive lookups ------------------------------------------------ */

/* Zone names are found whatever the case of the query. */
TEST zone_lookup_ignores_case(void) {
    ProcessResult r = tz_ask(&env, "RoUtEr.HoMe.LaN", T_A);
    ASSERT_EQ(VERDICT_LOCAL, r.verdict);
    ASSERT_EQ_FMT(RCODE_NOERROR, env.view.rcode, "%d");
    ASSERT_EQ_FMT((size_t)1, env.view.an_count, "%zu");
    ASSERT(tv_has(&env.view, env.view.an, env.view.an_count, "router.home.lan.", T_A, "192.168.1.1"));

    r = tz_ask(&env, "SERVER.Lab.HOME.lan", T_A);                       /* the nested zone too */
    ASSERT_EQ_FMT((size_t)1, env.view.an_count, "%zu");
    PASS();
}

/* Blocklist names are found whatever the case of the query. */
TEST blocklist_lookup_ignores_case(void) {
    ASSERT_EQ(VERDICT_BLOCKED, tz_ask(&env, "ADS.Example.COM", T_A).verdict);
    ASSERT_EQ(VERDICT_BLOCKED, tz_ask(&env, "WWW.Ads.EXAMPLE.com", T_A).verdict);
    PASS();
}

SUITE(local_first) {
    SET_SETUP(setup, NULL);
    SET_TEARDOWN(teardown, NULL);
    RUN_TEST(names_in_a_zone_are_local_even_if_the_blocklist_covers_them);
    RUN_TEST(names_in_a_nested_zone_are_local);
    RUN_TEST(blocklist_above_the_apex_blocks_only_outside_the_zone);
}

SUITE(case_insensitive) {
    SET_SETUP(setup, NULL);
    SET_TEARDOWN(teardown, NULL);
    RUN_TEST(zone_lookup_ignores_case);
    RUN_TEST(blocklist_lookup_ignores_case);
}

GREATEST_MAIN_DEFS();

int main(int argc, char **argv) {
    GREATEST_MAIN_BEGIN();
    RUN_SUITE(local_first);
    RUN_SUITE(case_insensitive);
    GREATEST_MAIN_END();
}
