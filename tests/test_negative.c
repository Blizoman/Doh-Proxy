/* AI-ASSISTED: test cases drafted with an AI assistant. */

/**
 * @file test_negative.c
 * @brief Negative answers from a zone (assignment.md, "Zones"): an existing name without the queried
 *        type is NOERROR (NODATA), a missing name is NXDOMAIN; both carry the zone's SOA in the
 *        authority section with TTL = min(SOA TTL, SOA MINIMUM).
 *
 * Not repeated here (already covered): empty non-terminal -> test_zone.c, the SOA of a nested zone and
 * of the zone holding the LAST name of a CNAME chain -> test_zone.c and test_cname.c.
 * Zone files are given as strings so that the SOA values are visible next to the assertions.
 */
#include "greatest.h"
#include "test_env.h"

#define T_A    1
#define T_SOA  6
#define T_AAAA 28
#define T_ANY  255
#define AA     0x0400

static TzEnv env;

/* SOA TTL 3600 (from $TTL), MINIMUM 900. */
static const char *ZONE_MIN_SMALLER =
    "$ORIGIN home.lan.\n$TTL 3600\n"
    "@ IN SOA ns1 admin 1 7200 3600 1209600 900\n"
    "router IN A 192.168.1.1\n";

/* SOA TTL 300 (written on the record), MINIMUM 900. */
static const char *ZONE_TTL_SMALLER =
    "$ORIGIN home.lan.\n$TTL 3600\n"
    "@ 300 IN SOA ns1 admin 1 7200 3600 1209600 900\n"
    "router IN A 192.168.1.1\n";

/* MINIMUM 0 is a valid value and gives TTL 0. */
static const char *ZONE_MIN_ZERO =
    "$ORIGIN home.lan.\n$TTL 3600\n"
    "@ IN SOA ns1 admin 1 7200 3600 1209600 0\n"
    "router IN A 192.168.1.1\n";

static enum greatest_test_res check_negative(const char *name, uint16_t qtype, int rcode, unsigned long soa_ttl) {
    tz_ask(&env, name, qtype);
    ASSERT_EQ_FMT(rcode, env.view.rcode, "%d");
    ASSERT(env.view.flags & AA);                                         /* local = authoritative */
    ASSERT_EQ_FMT((size_t)0, env.view.an_count, "%zu");                  /* empty answer */
    ASSERT_EQ_FMT((size_t)1, env.view.ns_count, "%zu");                  /* exactly the SOA */
    ASSERT_EQ_FMT(T_SOA, env.view.ns[0].type, "%d");
    ASSERT_STR_EQ("home.lan.", env.view.ns[0].owner);
    ASSERT_EQ_FMT(soa_ttl, (unsigned long)env.view.ns[0].ttl, "%lu");
    return GREATEST_TEST_RES_PASS;
}

/* ---- NOERROR / NODATA / NXDOMAIN ------------------------------------------- */

/* router.home.lan exists but owns no AAAA: NOERROR, empty ANSWER, SOA in AUTHORITY. */
TEST existing_name_without_the_type_is_noerror_with_soa(void) {
    tz_init1(&env, ZONE_MIN_SMALLER);
    CHECK_CALL(check_negative("router.home.lan", T_AAAA, RCODE_NOERROR, 900));
    tz_free(&env);
    PASS();
}

/* printer.home.lan does not exist: NXDOMAIN, empty ANSWER, SOA in AUTHORITY. */
TEST missing_name_is_nxdomain_with_soa(void) {
    tz_init1(&env, ZONE_MIN_SMALLER);
    CHECK_CALL(check_negative("printer.home.lan", T_A, RCODE_NXDOMAIN, 900));
    tz_free(&env);
    PASS();
}

/* The same name with a type it does own is a normal positive answer, with no SOA. */
TEST positive_answer_has_no_soa(void) {
    tz_init1(&env, ZONE_MIN_SMALLER);
    tz_ask(&env, "router.home.lan", T_A);
    ASSERT_EQ_FMT(RCODE_NOERROR, env.view.rcode, "%d");
    ASSERT_EQ_FMT((size_t)1, env.view.an_count, "%zu");
    ASSERT_EQ_FMT((size_t)0, env.view.ns_count, "%zu");
    tz_free(&env);
    PASS();
}

/* ---- TTL of the negative SOA = min(SOA TTL, MINIMUM) ------------------------ */

/* SOA TTL 3600 and MINIMUM 900 -> 900 (for both NODATA and NXDOMAIN). */
TEST negative_ttl_is_minimum_when_minimum_is_smaller(void) {
    tz_init1(&env, ZONE_MIN_SMALLER);
    CHECK_CALL(check_negative("router.home.lan", T_AAAA, RCODE_NOERROR, 900));
    CHECK_CALL(check_negative("printer.home.lan", T_A, RCODE_NXDOMAIN, 900));
    tz_free(&env);
    PASS();
}

/* SOA TTL 300 and MINIMUM 900 -> 300 (the other side of min()). */
TEST negative_ttl_is_soa_ttl_when_soa_ttl_is_smaller(void) {
    tz_init1(&env, ZONE_TTL_SMALLER);
    CHECK_CALL(check_negative("router.home.lan", T_AAAA, RCODE_NOERROR, 300));
    CHECK_CALL(check_negative("printer.home.lan", T_A, RCODE_NXDOMAIN, 300));
    tz_free(&env);
    PASS();
}

/* MINIMUM 0 -> TTL 0. */
TEST negative_ttl_can_be_zero(void) {
    tz_init1(&env, ZONE_MIN_ZERO);
    CHECK_CALL(check_negative("printer.home.lan", T_A, RCODE_NXDOMAIN, 0));
    tz_free(&env);
    PASS();
}

/* The min() rule is only for the SOA of NEGATIVE answers: positive records and a directly requested SOA
 * keep their own TTL (3600 here although MINIMUM is 900). */
TEST min_rule_does_not_change_other_ttls(void) {
    tz_init1(&env, ZONE_MIN_SMALLER);
    tz_ask(&env, "router.home.lan", T_A);
    ASSERT_EQ_FMT(3600L, tz_answer_ttl(&env, T_A), "%ld");
    tz_ask(&env, "home.lan", T_SOA);
    ASSERT_EQ_FMT(3600L, tz_answer_ttl(&env, T_SOA), "%ld");
    tz_ask(&env, "home.lan", T_ANY);
    ASSERT_EQ_FMT(3600L, tz_answer_ttl(&env, T_SOA), "%ld");
    tz_free(&env);
    PASS();
}

SUITE(negative_answers) {
    RUN_TEST(existing_name_without_the_type_is_noerror_with_soa);
    RUN_TEST(missing_name_is_nxdomain_with_soa);
    RUN_TEST(positive_answer_has_no_soa);
}

SUITE(negative_ttl) {
    RUN_TEST(negative_ttl_is_minimum_when_minimum_is_smaller);
    RUN_TEST(negative_ttl_is_soa_ttl_when_soa_ttl_is_smaller);
    RUN_TEST(negative_ttl_can_be_zero);
    RUN_TEST(min_rule_does_not_change_other_ttls);
}

GREATEST_MAIN_DEFS();

int main(int argc, char **argv) {
    GREATEST_MAIN_BEGIN();
    RUN_SUITE(negative_answers);
    RUN_SUITE(negative_ttl);
    GREATEST_MAIN_END();
}
