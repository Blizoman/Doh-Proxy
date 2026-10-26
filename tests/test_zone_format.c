/* AI-ASSISTED: test cases drafted with an AI assistant. */

/**
 * @file test_zone_format.c
 * @brief Valid zone files (assignment.md, "Zone file format"): the parser must ACCEPT them and the
 *        loaded data must be what the file says. Invalid files are in test_e2e_zone_errors.c.
 *
 * Every test contains the zone text, loads it like the proxy does at start-up and asks the proxy.
 */
#include "greatest.h"
#include "test_env.h"

#define T_A     1
#define T_NS    2
#define T_CNAME 5
#define T_SOA   6
#define T_MX    15
#define T_AAAA  28

static TzEnv env;

static bool has(const char *owner, uint16_t type, const char *rdata) {
    return tv_has(&env.view, env.view.an, env.view.an_count, owner, type, rdata);
}

/* ---- $ORIGIN, $TTL ------------------------------------------------------------ */

/* $ORIGIN makes relative owners absolute: `router` is router.home.lan. */
TEST origin_makes_relative_names_absolute(void) {
    tz_init1(&env,
        "$ORIGIN home.lan.\n$TTL 3600\n"
        "@ IN SOA ns1 admin 1 7200 3600 1209600 900\n"
        "router IN A 192.168.1.1\n");
    tz_ask(&env, "router.home.lan", T_A);
    ASSERT(has("router.home.lan.", T_A, "192.168.1.1"));
    tz_ask(&env, "home.lan", T_SOA);
    ASSERT(has("home.lan.", T_SOA, "ns1.home.lan. admin.home.lan. 1 7200 3600 1209600 900"));
    tz_free(&env);
    PASS();
}

/* Without $ORIGIN the first record is the SOA with an absolute owner, which becomes the origin. */
TEST soa_first_with_absolute_owner_becomes_the_origin(void) {
    tz_init1(&env,
        "$TTL 3600\n"
        "home.lan. IN SOA ns1 admin 1 7200 3600 1209600 900\n"
        "router IN A 192.168.1.1\n");
    tz_ask(&env, "router.home.lan", T_A);
    ASSERT(has("router.home.lan.", T_A, "192.168.1.1"));
    tz_ask(&env, "home.lan", T_SOA);
    ASSERT(has("home.lan.", T_SOA, "ns1.home.lan. admin.home.lan. 1 7200 3600 1209600 900"));
    tz_free(&env);
    PASS();
}

/* $TTL gives the default to the records that FOLLOW it; earlier records keep the old default. */
TEST default_ttl_applies_only_to_following_records(void) {
    tz_init1(&env,
        "$ORIGIN home.lan.\n$TTL 100\n"
        "@ IN SOA ns1 admin 1 7200 3600 1209600 900\n"
        "first IN A 10.0.0.1\n"
        "$TTL 200\n"
        "second IN A 10.0.0.2\n"
        "third 50 IN A 10.0.0.3\n");
    tz_ask(&env, "first.home.lan", T_A);
    ASSERT_EQ_FMT(100L, tz_answer_ttl(&env, T_A), "%ld");
    tz_ask(&env, "second.home.lan", T_A);
    ASSERT_EQ_FMT(200L, tz_answer_ttl(&env, T_A), "%ld");
    tz_ask(&env, "third.home.lan", T_A);                      /* an explicit TTL beats the default */
    ASSERT_EQ_FMT(50L, tz_answer_ttl(&env, T_A), "%ld");
    tz_free(&env);
    PASS();
}

/* Zone TTLs are returned unchanged: explicit 120, inherited 3600, and the extremes 0 and 2147483647. */
TEST zone_ttls_are_returned_unchanged(void) {
    tz_init1(&env,
        "$ORIGIN home.lan.\n$TTL 3600\n"
        "@ IN SOA ns1 admin 1 7200 3600 1209600 900\n"
        "router 120 IN A 192.168.1.1\n"
        "router 120 IN AAAA fd00::1\n"
        "nas IN A 192.168.1.20\n"
        "zero 0 IN A 10.0.0.1\n"
        "max 2147483647 IN A 10.0.0.2\n");
    tz_ask(&env, "router.home.lan", T_A);
    ASSERT_EQ_FMT(120L, tz_answer_ttl(&env, T_A), "%ld");
    tz_ask(&env, "router.home.lan", T_AAAA);
    ASSERT_EQ_FMT(120L, tz_answer_ttl(&env, T_AAAA), "%ld");
    tz_ask(&env, "nas.home.lan", T_A);
    ASSERT_EQ_FMT(3600L, tz_answer_ttl(&env, T_A), "%ld");
    tz_ask(&env, "zero.home.lan", T_A);
    ASSERT_EQ_FMT(0L, tz_answer_ttl(&env, T_A), "%ld");
    tz_ask(&env, "max.home.lan", T_A);
    ASSERT_EQ_FMT(2147483647L, tz_answer_ttl(&env, T_A), "%ld");
    tz_free(&env);
    PASS();
}

/* ---- the record form: [owner] [ttl] [IN] type rdata ---------------------------- */

/* Owner, TTL and class are optional, the order is fixed; a line starting with whitespace repeats the owner. */
TEST optional_fields_and_repeated_owner(void) {
    tz_init1(&env,
        "$ORIGIN home.lan.\n$TTL 3600\n"
        "@ IN SOA ns1 admin 1 7200 3600 1209600 900\n"
        "full 300 IN A 10.0.0.1\n"
        "nottl IN A 10.0.0.2\n"
        "noclass 300 A 10.0.0.3\n"
        "minimal A 10.0.0.4\n"
        "repeat IN A 10.0.0.5\n"
        "       IN AAAA fd00::5\n"
        "\tA 10.0.0.55\n");
    tz_ask(&env, "full.home.lan", T_A);
    ASSERT_EQ_FMT(300L, tz_answer_ttl(&env, T_A), "%ld");
    tz_ask(&env, "nottl.home.lan", T_A);
    ASSERT_EQ_FMT(3600L, tz_answer_ttl(&env, T_A), "%ld");
    tz_ask(&env, "noclass.home.lan", T_A);
    ASSERT_EQ_FMT(300L, tz_answer_ttl(&env, T_A), "%ld");
    tz_ask(&env, "minimal.home.lan", T_A);
    ASSERT(has("minimal.home.lan.", T_A, "10.0.0.4"));

    tz_ask(&env, "repeat.home.lan", T_A);                      /* both continuation lines belong to `repeat` */
    ASSERT(has("repeat.home.lan.", T_A, "10.0.0.5"));
    ASSERT(has("repeat.home.lan.", T_A, "10.0.0.55"));
    tz_ask(&env, "repeat.home.lan", T_AAAA);
    ASSERT(has("repeat.home.lan.", T_AAAA, "fd00::5"));
    tz_free(&env);
    PASS();
}

/* Record types are case-insensitive: a, Aaaa, Mx, cNaMe, nS, soa. */
TEST type_mnemonics_are_case_insensitive(void) {
    tz_init1(&env,
        "$ORIGIN home.lan.\n$TTL 3600\n"
        "@ IN soa ns1 admin 1 7200 3600 1209600 900\n"
        "@ IN nS ns1\n"
        "t1 IN a 10.0.0.1\n"
        "t2 IN Aaaa fd00::2\n"
        "t3 IN Mx 10 mail\n"
        "t4 IN cNaMe t1\n");
    tz_ask(&env, "home.lan", T_SOA);
    ASSERT(has("home.lan.", T_SOA, "ns1.home.lan. admin.home.lan. 1 7200 3600 1209600 900"));
    tz_ask(&env, "home.lan", T_NS);
    ASSERT(has("home.lan.", T_NS, "ns1.home.lan."));
    tz_ask(&env, "t1.home.lan", T_A);
    ASSERT(has("t1.home.lan.", T_A, "10.0.0.1"));
    tz_ask(&env, "t2.home.lan", T_AAAA);
    ASSERT(has("t2.home.lan.", T_AAAA, "fd00::2"));
    tz_ask(&env, "t3.home.lan", T_MX);
    ASSERT(has("t3.home.lan.", T_MX, "10 mail.home.lan."));
    tz_ask(&env, "t4.home.lan", T_CNAME);
    ASSERT(has("t4.home.lan.", T_CNAME, "t1.home.lan."));
    tz_free(&env);
    PASS();
}

/* ---- relative and absolute names (owners AND rdata) ------------------------------ */

/* A trailing dot makes a name absolute; otherwise it is relative to the origin; `@` is the origin. */
TEST relative_and_absolute_names_in_owners_and_rdata(void) {
    tz_init1(&env,
        "$ORIGIN home.lan.\n$TTL 3600\n"
        "@ IN SOA ns1 admin.example.org. 1 7200 3600 1209600 900\n"
        "@ IN NS ns1\n"
        "@ IN NS ns9.other.org.\n"
        "@ IN MX 10 mail\n"
        "@ IN MX 20 mx.other.org.\n"
        "router.home.lan. IN A 10.0.0.2\n"
        "rel IN A 10.0.0.1\n"
        "a IN CNAME nas\n"
        "b IN CNAME nas.home.lan.\n"
        "c IN CNAME www.google.com.\n");
    tz_ask(&env, "home.lan", T_SOA);
    ASSERT(has("home.lan.", T_SOA, "ns1.home.lan. admin.example.org. 1 7200 3600 1209600 900"));
    tz_ask(&env, "home.lan", T_NS);
    ASSERT(has("home.lan.", T_NS, "ns1.home.lan."));
    ASSERT(has("home.lan.", T_NS, "ns9.other.org."));
    tz_ask(&env, "home.lan", T_MX);
    ASSERT(has("home.lan.", T_MX, "10 mail.home.lan."));
    ASSERT(has("home.lan.", T_MX, "20 mx.other.org."));
    tz_ask(&env, "router.home.lan", T_A);                      /* an absolute owner */
    ASSERT(has("router.home.lan.", T_A, "10.0.0.2"));
    tz_ask(&env, "rel.home.lan", T_A);                         /* a relative owner */
    ASSERT(has("rel.home.lan.", T_A, "10.0.0.1"));
    tz_ask(&env, "a.home.lan", T_CNAME);
    ASSERT(has("a.home.lan.", T_CNAME, "nas.home.lan."));
    tz_ask(&env, "b.home.lan", T_CNAME);
    ASSERT(has("b.home.lan.", T_CNAME, "nas.home.lan."));
    tz_ask(&env, "c.home.lan", T_CNAME);
    ASSERT(has("c.home.lan.", T_CNAME, "www.google.com."));
    tz_free(&env);
    PASS();
}

/* ---- numeric ranges: the boundaries are accepted ------------------------------------ */

/* TTL 0..2147483647, SOA counters 0..4294967295, SOA minimum 0..2147483647, MX preference 0..65535. */
TEST numeric_range_limits_are_accepted(void) {
    const char *zones[] = {
        "$ORIGIN max.lan.\n"
        "@ 2147483647 IN SOA ns1 admin 4294967295 4294967295 4294967295 4294967295 2147483647\n"
        "@ 3600 IN MX 65535 mail\n"
        "@ 3600 IN MX 0 other\n"
        "t 0 IN A 10.0.0.1\n",
        "$ORIGIN zero.lan.\n"
        "@ 0 IN SOA ns1 admin 0 0 0 0 0\n"};
    tz_init(&env, zones, 2, NULL);

    tz_ask(&env, "max.lan", T_SOA);
    ASSERT(has("max.lan.", T_SOA, "ns1.max.lan. admin.max.lan. 4294967295 4294967295 4294967295 4294967295 2147483647"));
    ASSERT_EQ_FMT(2147483647L, tz_answer_ttl(&env, T_SOA), "%ld");
    tz_ask(&env, "max.lan", T_MX);
    ASSERT(has("max.lan.", T_MX, "65535 mail.max.lan."));
    ASSERT(has("max.lan.", T_MX, "0 other.max.lan."));
    tz_ask(&env, "t.max.lan", T_A);
    ASSERT_EQ_FMT(0L, tz_answer_ttl(&env, T_A), "%ld");

    tz_ask(&env, "zero.lan", T_SOA);
    ASSERT(has("zero.lan.", T_SOA, "ns1.zero.lan. admin.zero.lan. 0 0 0 0 0"));
    tz_free(&env);
    PASS();
}

/* ---- comments, blank lines, CRLF ----------------------------------------------------- */

/* `;` starts a comment (own line or after a record), blank lines are ignored, and so is a trailing \r. */
TEST comments_blank_lines_and_crlf_are_ignored(void) {
    tz_init1(&env,
        "; a comment on the first line\r\n"
        "$ORIGIN home.lan.   ; the origin\r\n"
        "\r\n"
        "$TTL 3600\r\n"
        "@ IN SOA ns1 admin 1 7200 3600 1209600 900 ; the SOA\r\n"
        "   ; an indented comment is not a record\r\n"
        "\r\n"
        "router IN A 192.168.1.1 ; Router in living room\r\n"
        "nas IN A 192.168.1.20\r\n");
    tz_ask(&env, "router.home.lan", T_A);
    ASSERT(has("router.home.lan.", T_A, "192.168.1.1"));
    tz_ask(&env, "nas.home.lan", T_A);
    ASSERT(has("nas.home.lan.", T_A, "192.168.1.20"));
    tz_ask(&env, "home.lan", T_SOA);
    ASSERT(has("home.lan.", T_SOA, "ns1.home.lan. admin.home.lan. 1 7200 3600 1209600 900"));
    tz_free(&env);
    PASS();
}

SUITE(origin_and_ttl) {
    RUN_TEST(origin_makes_relative_names_absolute);
    RUN_TEST(soa_first_with_absolute_owner_becomes_the_origin);
    RUN_TEST(default_ttl_applies_only_to_following_records);
    RUN_TEST(zone_ttls_are_returned_unchanged);
}

SUITE(record_form) {
    RUN_TEST(optional_fields_and_repeated_owner);
    RUN_TEST(type_mnemonics_are_case_insensitive);
    RUN_TEST(relative_and_absolute_names_in_owners_and_rdata);
    RUN_TEST(numeric_range_limits_are_accepted);
    RUN_TEST(comments_blank_lines_and_crlf_are_ignored);
}

/* Tabs and runs of blanks separate the fields everywhere: directives, owner, ttl, class, type, rdata. */
TEST tabs_and_runs_of_blanks_separate_fields(void) {
    tz_init1(&env,
        "$ORIGIN\thome.lan.\n$TTL \t 3600\n"
        "@\tIN\tSOA\tns1\t admin \t1\t7200  3600\t1209600 900\n"
        "router\t\t300\t \tIN\tA\t192.168.1.1\n"
        "@  \t MX\t10 \tmail\n");
    tz_ask(&env, "router.home.lan", T_A);
    ASSERT(has("router.home.lan.", T_A, "192.168.1.1"));
    ASSERT_EQ_FMT(300L, tz_answer_ttl(&env, T_A), "%ld");
    tz_ask(&env, "home.lan", T_MX);
    ASSERT(has("home.lan.", T_MX, "10 mail.home.lan."));
    tz_free(&env);
    PASS();
}

/* A line that starts with blanks repeats the owner; blank-only lines and indented comments do not. */
TEST indented_lines_repeat_the_owner(void) {
    tz_init1(&env,
        "$ORIGIN home.lan.\n$TTL 3600\n"
        "@ IN SOA ns1 admin 1 7200 3600 1209600 900\n"
        "host A 10.0.0.1\n"
        "  \t \n"                                          /* blanks only: no record */
        " A 10.0.0.2\n"                                     /* one space */
        "\t\tA 10.0.0.3\n"                                  /* tabs */
        " \t ; indented comment\n"
        "\t IN AAAA fd00::1\n"
        "other A 10.0.0.9\n");
    tz_ask(&env, "host.home.lan", T_A);
    ASSERT_EQ_FMT((size_t)3, env.view.an_count, "%zu");
    ASSERT(has("host.home.lan.", T_A, "10.0.0.1"));
    ASSERT(has("host.home.lan.", T_A, "10.0.0.2"));
    ASSERT(has("host.home.lan.", T_A, "10.0.0.3"));
    tz_ask(&env, "host.home.lan", T_AAAA);
    ASSERT(has("host.home.lan.", T_AAAA, "fd00::1"));
    tz_ask(&env, "other.home.lan", T_A);
    ASSERT_EQ_FMT((size_t)1, env.view.an_count, "%zu");
    tz_free(&env);
    PASS();
}

/* `;` cuts the line wherever it is: touching rdata, glued to a name, or in the middle of a comment. */
TEST comment_may_touch_the_record_and_contains_anything(void) {
    tz_init1(&env,
        "$ORIGIN home.lan.;origin\n$TTL 3600;ttl\n"
        "@ IN SOA ns1 admin 1 7200 3600 1209600 900;soa\n"
        ";router IN A 10.0.0.99\n"
        "router IN A 10.0.0.1;no space ; second ; third\n"
        "alias IN CNAME router;nas IN A 10.0.0.5\n");
    tz_ask(&env, "router.home.lan", T_A);
    ASSERT_EQ_FMT((size_t)1, env.view.an_count, "%zu");
    ASSERT(has("router.home.lan.", T_A, "10.0.0.1"));
    tz_ask(&env, "alias.home.lan", T_A);
    ASSERT(has("alias.home.lan.", T_CNAME, "router.home.lan."));
    tz_ask(&env, "nas.home.lan", T_A);
    ASSERT_EQ_FMT(RCODE_NXDOMAIN, env.view.rcode, "%d");        /* the commented record does not exist */
    tz_free(&env);
    PASS();
}

/* A whole file with CRLF, including continuation lines, a blank CRLF line and no newline at the end. */
TEST crlf_file_with_continuation_and_no_final_newline(void) {
    tz_init1(&env,
        "$ORIGIN home.lan.\r\n$TTL 3600\r\n"
        "@ IN SOA ns1 admin 1 7200 3600 1209600 900\r\n"
        "\r\n"
        "host A 10.0.0.1\r\n"
        "     A 10.0.0.2\r\n"
        "\t\r\n"
        "last A 10.0.0.7");                                   /* no \n at all */
    tz_ask(&env, "host.home.lan", T_A);
    ASSERT_EQ_FMT((size_t)2, env.view.an_count, "%zu");
    ASSERT(has("host.home.lan.", T_A, "10.0.0.2"));
    tz_ask(&env, "last.home.lan", T_A);
    ASSERT(has("last.home.lan.", T_A, "10.0.0.7"));
    tz_free(&env);
    PASS();
}

SUITE(whitespace_and_comments) {
    RUN_TEST(tabs_and_runs_of_blanks_separate_fields);
    RUN_TEST(indented_lines_repeat_the_owner);
    RUN_TEST(comment_may_touch_the_record_and_contains_anything);
    RUN_TEST(crlf_file_with_continuation_and_no_final_newline);
}

GREATEST_MAIN_DEFS();

int main(int argc, char **argv) {
    GREATEST_MAIN_BEGIN();
    RUN_SUITE(origin_and_ttl);
    RUN_SUITE(record_form);
    RUN_SUITE(whitespace_and_comments);
    GREATEST_MAIN_END();
}
