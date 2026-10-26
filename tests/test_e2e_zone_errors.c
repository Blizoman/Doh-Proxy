/* AI-ASSISTED: test cases drafted with an AI assistant. */

/**
 * @file test_e2e_zone_errors.c
 * @brief Zone files that MUST be rejected at start-up (assignment.md, "Zone file format", "Errors"):
 *        the proxy prints `<file>:<line>: <message>` on stderr, exits with EX_CONFIG (78) and does not
 *        start listening.
 *
 * Each test writes one small zone file and starts the real ./isa-dnsproxy with it. A rejection is
 * detected by the exit status 78, so the proxy never has to be stopped.
 * The expected line number is the line of the offending record (0 = only `<file>:` is checked).
 */
#include <stdio.h>
#include <unistd.h>

#include "greatest.h"
#include "e2e_common.h"

#define EX_CONFIG 78

/* A valid zone header: origin, default TTL and the SOA. Lines 1-3, so the first record is line 4. */
#define HEAD "$ORIGIN home.lan.\n$TTL 3600\n@ IN SOA ns1 admin 1 7200 3600 1209600 900\n"

static enum greatest_test_res rejected(const char *zone_text, int expected_line) {
    char path[64], port_text[16], expected[128];
    E2EProxy proxy;
    int code = -1;

    ASSERT(e2e_write_temp(zone_text, path));
    snprintf(port_text, sizeof(port_text), "%d", e2e_free_port());
    const char *args[] = {"-u", "http://127.0.0.1:1/dns-query", "-p", port_text, "-z", path, NULL};

    ASSERT(e2e_proxy_start(&proxy, args));
    bool exited = e2e_wait_exit(&proxy, 5000, &code);
    e2e_proxy_stop(&proxy);
    unlink(path);

    ASSERT(exited);
    ASSERT_EQ_FMT(EX_CONFIG, code, "%d");
    ASSERT_EQ(NULL, strstr(proxy.err, "listening on"));            /* nothing is served */
    if (expected_line > 0) {
        snprintf(expected, sizeof(expected), "%s:%d: ", path, expected_line);
    } else {
        snprintf(expected, sizeof(expected), "%s:", path);
    }
    ASSERT_NEQ(NULL, strstr(proxy.err, expected));                  /* file:line: message */
    return GREATEST_TEST_RES_PASS;
}

#define REJECT(NAME, LINE, TEXT) \
    TEST NAME(void) { CHECK_CALL(rejected(TEXT, LINE)); PASS(); }

/* ---- SOA ------------------------------------------------------------------------ */

REJECT(zone_without_soa,            0, "$ORIGIN home.lan.\n$TTL 3600\nrouter IN A 10.0.0.1\n")
REJECT(zone_with_two_soa,           4, HEAD "@ IN SOA ns1 admin 2 7200 3600 1209600 900\n")
REJECT(soa_owner_is_not_the_origin, 3, "$ORIGIN home.lan.\n$TTL 3600\nother IN SOA ns1 admin 1 7200 3600 1209600 900\n")
REJECT(soa_without_origin_needs_an_absolute_owner, 0, "$TTL 3600\n@ IN SOA ns1 admin 1 7200 3600 1209600 900\n")
REJECT(soa_with_parentheses,        3, "$ORIGIN home.lan.\n$TTL 3600\n@ IN SOA ns1 admin ( 1 7200 3600 1209600 900 )\n")
REJECT(soa_with_missing_fields,     3, "$ORIGIN home.lan.\n$TTL 3600\n@ IN SOA ns1 admin 1 7200 3600\n")

/* ---- the record form ----------------------------------------------------------- */

REJECT(owner_outside_the_zone,      4, HEAD "router.other.lan. IN A 10.0.0.1\n")
REJECT(fields_in_the_wrong_order,   4, HEAD "router IN 300 A 10.0.0.1\n")
REJECT(unregistered_record_type,    4, HEAD "router IN MOJTYPE hello\n")
REJECT(unregistered_type_in_lowercase, 4, HEAD "router IN mojtype hello\n")
REJECT(generic_type_notation_is_not_a_mnemonic, 4, HEAD "router IN TYPE99999 hello\n")
REJECT(first_record_without_owner,  1, "   IN A 10.0.0.1\n" HEAD)
REJECT(record_without_ttl_and_without_default_ttl, 3, "$ORIGIN home.lan.\n"
       "@ 3600 IN SOA ns1 admin 1 7200 3600 1209600 900\nrouter IN A 10.0.0.1\n")
REJECT(ttl_with_unit_suffix,        4, HEAD "router 1h IN A 10.0.0.1\n")

/* ---- $ORIGIN and $TTL ------------------------------------------------------------ */

REJECT(origin_appears_twice,        2, "$ORIGIN home.lan.\n$ORIGIN lan.\n$TTL 3600\n@ IN SOA ns1 admin 1 7200 3600 1209600 900\n")
REJECT(origin_after_the_first_record, 4, HEAD "$ORIGIN lab.home.lan.\n")
REJECT(origin_is_not_absolute,      1, "$ORIGIN home.lan\n$TTL 3600\n@ IN SOA ns1 admin 1 7200 3600 1209600 900\n")

/* ---- RDATA of the mandatory types ----------------------------------------------------- */

REJECT(a_with_invalid_address,      4, HEAD "router IN A 999.1.1.1\n")
REJECT(a_with_too_few_octets,       4, HEAD "router IN A 10.0.1\n")
REJECT(aaaa_with_invalid_address,   4, HEAD "router IN AAAA fd00::zz\n")
REJECT(mx_without_exchange,         4, HEAD "@ IN MX 10\n")
REJECT(ns_without_name,             4, HEAD "@ IN NS\n")
REJECT(cname_without_target,        4, HEAD "media IN CNAME\n")

/* ---- numeric ranges: one above the maximum --------------------------------------------- */

REJECT(ttl_above_2147483647,        4, HEAD "router 2147483648 IN A 10.0.0.1\n")
REJECT(mx_preference_above_65535,   4, HEAD "@ IN MX 65536 mail\n")
REJECT(soa_serial_above_4294967295, 3, "$ORIGIN home.lan.\n$TTL 3600\n@ IN SOA ns1 admin 4294967296 7200 3600 1209600 900\n")
REJECT(soa_expire_above_4294967295, 3, "$ORIGIN home.lan.\n$TTL 3600\n@ IN SOA ns1 admin 1 7200 3600 4294967296 900\n")
REJECT(soa_minimum_above_2147483647, 3, "$ORIGIN home.lan.\n$TTL 3600\n@ IN SOA ns1 admin 1 7200 3600 1209600 2147483648\n")
REJECT(negative_number,             4, HEAD "router -1 IN A 10.0.0.1\n")

/* ---- consistency ---------------------------------------------------------------------- */

REJECT(different_ttls_in_one_rrset, 5, HEAD "router 100 IN A 10.0.0.1\nrouter 200 IN A 10.0.0.2\n")
REJECT(cname_after_another_type,    5, HEAD "media IN A 10.0.0.1\nmedia IN CNAME nas\n")
REJECT(another_type_after_cname,    5, HEAD "media IN CNAME nas\nmedia IN A 10.0.0.1\n")

/* ---- current behaviour (NOT a requirement of the assignment) -------------------------------- */

/* The assignment does not say that \v or \f separate fields in a zone file. The parser separates
 * fields by space and tab only, so this line is one unknown token. Documented, not demanded. */
REJECT(vertical_tab_and_form_feed_are_not_field_separators_currently, 4,
       HEAD "router\vIN\fA\v192.168.1.1\n")

SUITE(soa_errors) {
    RUN_TEST(zone_without_soa);
    RUN_TEST(zone_with_two_soa);
    RUN_TEST(soa_owner_is_not_the_origin);
    RUN_TEST(soa_without_origin_needs_an_absolute_owner);
    RUN_TEST(soa_with_parentheses);
    RUN_TEST(soa_with_missing_fields);
}

SUITE(record_form_errors) {
    RUN_TEST(owner_outside_the_zone);
    RUN_TEST(fields_in_the_wrong_order);
    RUN_TEST(unregistered_record_type);
    RUN_TEST(unregistered_type_in_lowercase);
    RUN_TEST(generic_type_notation_is_not_a_mnemonic);
    RUN_TEST(first_record_without_owner);
    RUN_TEST(record_without_ttl_and_without_default_ttl);
    RUN_TEST(ttl_with_unit_suffix);
}

SUITE(current_behaviour) {
    RUN_TEST(vertical_tab_and_form_feed_are_not_field_separators_currently);
}

SUITE(directive_errors) {
    RUN_TEST(origin_appears_twice);
    RUN_TEST(origin_after_the_first_record);
    RUN_TEST(origin_is_not_absolute);
}

SUITE(rdata_errors) {
    RUN_TEST(a_with_invalid_address);
    RUN_TEST(a_with_too_few_octets);
    RUN_TEST(aaaa_with_invalid_address);
    RUN_TEST(mx_without_exchange);
    RUN_TEST(ns_without_name);
    RUN_TEST(cname_without_target);
}

SUITE(range_errors) {
    RUN_TEST(ttl_above_2147483647);
    RUN_TEST(mx_preference_above_65535);
    RUN_TEST(soa_serial_above_4294967295);
    RUN_TEST(soa_expire_above_4294967295);
    RUN_TEST(soa_minimum_above_2147483647);
    RUN_TEST(negative_number);
}

SUITE(consistency_errors) {
    RUN_TEST(different_ttls_in_one_rrset);
    RUN_TEST(cname_after_another_type);
    RUN_TEST(another_type_after_cname);
}

GREATEST_MAIN_DEFS();

int main(int argc, char **argv) {
    GREATEST_MAIN_BEGIN();
    RUN_SUITE(soa_errors);
    RUN_SUITE(record_form_errors);
    RUN_SUITE(current_behaviour);
    RUN_SUITE(directive_errors);
    RUN_SUITE(rdata_errors);
    RUN_SUITE(range_errors);
    RUN_SUITE(consistency_errors);
    GREATEST_MAIN_END();
}
