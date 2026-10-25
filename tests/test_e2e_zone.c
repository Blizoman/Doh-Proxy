/* AI-ASSISTED: test cases drafted with an AI assistant. */

/**
 * @file test_e2e_zone.c
 * @brief End-to-end tests of start-up with zone files (assignment.md, "Zone file format"
 *        and "Start-up, shutdown, and time limits").
 *
 * Every test starts the real ./isa-dnsproxy, so `make test` builds the binary first.
 * A valid zone must lead to the "listening on" lines; an invalid one must make the proxy
 * print "<file>:<line>: <message>" on stderr and exit with EX_CONFIG (78) before serving.
 */
#include <stdio.h>

#include "greatest.h"
#include "e2e_common.h"

#define EX_CONFIG 78

/* Start the proxy with the given zone files and port; the upstream is never contacted. */
static bool start_with_zones(E2EProxy *proxy, const char *zone1, const char *zone2) {
    static char port_text[16];
    const char *args[16];
    size_t n = 0;

    snprintf(port_text, sizeof(port_text), "%d", e2e_free_port());
    args[n++] = "-u"; args[n++] = "http://127.0.0.1:1/dns-query";
    args[n++] = "-p"; args[n++] = port_text;
    args[n++] = "-z"; args[n++] = zone1;
    if (zone2 != NULL) {
        args[n++] = "-z"; args[n++] = zone2;
    }
    args[n] = NULL;
    return e2e_proxy_start(proxy, args);
}

/* A valid zone is accepted: the proxy reaches "listening on" and keeps running. */
TEST valid_zone_is_accepted(void) {
    E2EProxy proxy;
    ASSERT(start_with_zones(&proxy, "tests/data/zones/ok/valid.zone", NULL));

    bool listening = e2e_wait_for_text(&proxy, "listening on", 5000);
    bool still_running = !proxy.exited;
    e2e_proxy_stop(&proxy);

    ASSERT(listening);
    ASSERT(still_running);
    ASSERT_EQ(0, proxy.exit_code);              /* SIGTERM after start-up => exit 0 */
    PASS();
}

/* A record of an unsupported (but registered) type is skipped with a warning, the zone is accepted. */
TEST unsupported_type_is_skipped_with_warning(void) {
    E2EProxy proxy;
    ASSERT(start_with_zones(&proxy, "tests/data/zones/ok/unsupported_valid.zone", NULL));

    bool listening = e2e_wait_for_text(&proxy, "listening on", 5000);
    e2e_proxy_stop(&proxy);

    ASSERT(listening);
    ASSERT_NEQ(NULL, strstr(proxy.err, "Warning: Unsupported RR type"));
    PASS();
}

/* Nested zones (lab.home.lan under home.lan) are both loaded. */
TEST nested_zones_are_accepted(void) {
    E2EProxy proxy;
    ASSERT(start_with_zones(&proxy, "tests/data/zones/ok/valid.zone", "tests/data/zones/ok/nested.zone"));

    bool listening = e2e_wait_for_text(&proxy, "listening on", 5000);
    e2e_proxy_stop(&proxy);

    ASSERT(listening);
    PASS();
}

/* The start-up must fail with exit 78 and "<file>:<line>: message", and serve nothing. */
static enum greatest_test_res rejects_with(const char *zone, const char *zone2, const char *expected_prefix) {
    E2EProxy proxy;
    int code = -1;

    ASSERT(start_with_zones(&proxy, zone, zone2));
    bool exited = e2e_wait_exit(&proxy, 5000, &code);
    e2e_proxy_stop(&proxy);

    ASSERT(exited);
    ASSERT_EQ(EX_CONFIG, code);
    ASSERT_NEQ(NULL, strstr(proxy.err, expected_prefix));
    ASSERT_EQ(NULL, strstr(proxy.err, "listening on"));
    return GREATEST_TEST_RES_PASS;
}

#define REJECTED_ZONE(NAME, FILE, LINE_PREFIX)                                     \
    TEST NAME(void) {                                                              \
        CHECK_CALL(rejects_with("tests/data/zones/bad/" FILE, NULL, "tests/data/zones/bad/" FILE LINE_PREFIX)); \
        PASS();                                                                    \
    }

REJECTED_ZONE(ttl_out_of_range_is_rejected,        "invalid_ttl.zone",         ":2: ")
REJECTED_ZONE(soa_with_invalid_name_is_rejected,   "invalid_soa.zone",         ":3: ")
REJECTED_ZONE(soa_counter_overflow_is_rejected,    "overflow_soa.zone",        ":3: ")
REJECTED_ZONE(mx_preference_out_of_range_is_rejected, "invalid_mx.zone",       ":4: ")
REJECTED_ZONE(cname_with_other_record_is_rejected, "cname_conflict.zone",      ":5: ")
REJECTED_ZONE(cname_conflicts_with_unsupported_record, "unsupported_conflict.zone", ":5: ")

/* Two zones with the same apex are rejected at start-up. */
TEST duplicate_apex_is_rejected(void) {
    CHECK_CALL(rejects_with("tests/data/zones/ok/valid.zone", "tests/data/zones/ok/valid.zone", "Duplicate zone apex"));
    PASS();
}

/* A zone file that cannot be read is a start-up error too. */
TEST unreadable_zone_file_is_rejected(void) {
    E2EProxy proxy;
    int code = -1;

    ASSERT(start_with_zones(&proxy, "tests/data/zones/ok/does_not_exist.zone", NULL));
    bool exited = e2e_wait_exit(&proxy, 5000, &code);
    e2e_proxy_stop(&proxy);

    ASSERT(exited);
    ASSERT_EQ(EX_CONFIG, code);
    ASSERT_EQ(NULL, strstr(proxy.err, "listening on"));
    PASS();
}

SUITE(zone_startup) {
    RUN_TEST(valid_zone_is_accepted);
    RUN_TEST(unsupported_type_is_skipped_with_warning);
    RUN_TEST(nested_zones_are_accepted);
    RUN_TEST(ttl_out_of_range_is_rejected);
    RUN_TEST(soa_with_invalid_name_is_rejected);
    RUN_TEST(soa_counter_overflow_is_rejected);
    RUN_TEST(mx_preference_out_of_range_is_rejected);
    RUN_TEST(cname_with_other_record_is_rejected);
    RUN_TEST(cname_conflicts_with_unsupported_record);
    RUN_TEST(duplicate_apex_is_rejected);
    RUN_TEST(unreadable_zone_file_is_rejected);
}

GREATEST_MAIN_DEFS();

int main(int argc, char **argv) {
    GREATEST_MAIN_BEGIN();
    RUN_SUITE(zone_startup);
    GREATEST_MAIN_END();
}
