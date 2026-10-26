/* AI-ASSISTED: test cases drafted with an AI assistant. */

/**
 * @file test_zone_types.c
 * @brief Record types in zone files (assignment.md: "SOA, NS, A, AAAA, CNAME and MX MUST be supported;
 *        other IANA-registered types MAY be. A record of a registered but unsupported type MUST be skipped
 *        with a warning on stderr, its owner still existing").
 *
 * The list below is every named type of the IANA registry "Resource Record (RR) TYPEs"
 * (https://www.iana.org/assignments/dns-parameters, registry updated 2026-10-16) except the six supported
 * ones and `*` (the QTYPE ANY, which is not a record type). It includes the meta types OPT, TKEY, TSIG,
 * IXFR, AXFR, MAILB and MAILA: the assignment only asks whether a type is registered, and they are.
 * Types that are not registered (e.g. MOJTYPE, TYPE99999) are rejected: see test_e2e_zone_errors.c.
 */
#include <stdio.h>
#include <unistd.h>

#include "greatest.h"
#include "test_env.h"

#define T_A 1
#define MAX_TYPES 128

static const char *const IANA_UNSUPPORTED_TYPES[] = {
    "MD", "MF", "MB", "MG", "MR", "NULL", "WKS", "PTR",
    "HINFO", "MINFO", "TXT", "RP", "AFSDB", "X25", "ISDN", "RT",
    "NSAP", "NSAP-PTR", "SIG", "KEY", "PX", "GPOS", "LOC", "NXT",
    "EID", "NIMLOC", "SRV", "ATMA", "NAPTR", "KX", "CERT", "A6",
    "DNAME", "SINK", "OPT", "APL", "DS", "SSHFP", "IPSECKEY", "RRSIG",
    "NSEC", "DNSKEY", "DHCID", "NSEC3", "NSEC3PARAM", "TLSA", "SMIMEA", "DELEGPARAM",
    "HIP", "NINFO", "RKEY", "TALINK", "CDS", "CDNSKEY", "OPENPGPKEY", "CSYNC",
    "ZONEMD", "SVCB", "HTTPS", "DSYNC", "HHIT", "BRID", "UNECE", "ISO",
    "SPF", "UINFO", "UID", "GID", "UNSPEC", "NID", "L32", "L64",
    "LP", "EUI48", "EUI64", "NXNAME", "TKEY", "TSIG", "IXFR", "AXFR",
    "MAILB", "MAILA", "URI", "CAA", "AVC", "DOA", "AMTRELAY", "RESINFO",
    "WALLET", "CLA", "IPN", "TA", "DLV", "DELEG",
};

#define TYPE_COUNT (sizeof(IANA_UNSUPPORTED_TYPES) / sizeof(IANA_UNSUPPORTED_TYPES[0]))

static TzEnv env;
static char captured[65536];

/* Build a zone with one record of every listed type; type names alternate between upper and lower case. */
static void build_zone(char *text, size_t cap) {
    size_t n = (size_t)snprintf(text, cap,
        "$ORIGIN home.lan.\n$TTL 3600\n@ IN SOA ns1 admin 1 7200 3600 1209600 900\n");
    for (size_t i = 0; i < TYPE_COUNT; i++) {
        char type[32];
        snprintf(type, sizeof(type), "%s", IANA_UNSUPPORTED_TYPES[i]);
        if (i % 2 == 1) {
            for (char *p = type; *p; p++) if (*p >= 'A' && *p <= 'Z') *p = (char)(*p + 32);
        }
        n += (size_t)snprintf(text + n, cap - n, "t%zu IN %s some rdata the proxy does not look at\n", i, type);
    }
}

/* The loader calls exit() on a zone error (that is what a rejected type would do). If that happens while
 * stderr is captured, this handler restores stderr and prints the captured message, so the failure is visible. */
static int saved_stderr = -1;
static int capture_read_end = -1;

static void show_captured_message_on_exit(void) {
    if (saved_stderr < 0) {
        return;
    }
    dup2(saved_stderr, STDERR_FILENO);
    char text[2048];
    ssize_t n = read(capture_read_end, text, sizeof(text) - 1);
    if (n > 0 && write(STDERR_FILENO, text, (size_t)n) < 0) {
        /* nothing more to do */
    }
}

/* Load the zone text with stderr redirected into `captured`. */
static void load_capturing_stderr(const char *zone_text) {
    int fds[2];
    fflush(stderr);
    int saved = dup(STDERR_FILENO);
    if (pipe(fds) != 0 || saved < 0) {
        captured[0] = '\0';
        return;
    }
    dup2(fds[1], STDERR_FILENO);
    close(fds[1]);
    saved_stderr = saved;
    capture_read_end = fds[0];
    atexit(show_captured_message_on_exit);

    tz_init1(&env, zone_text);

    fflush(stderr);
    dup2(saved, STDERR_FILENO);
    saved_stderr = -1;
    close(saved);
    ssize_t n = read(fds[0], captured, sizeof(captured) - 1);
    close(fds[0]);
    captured[n > 0 ? n : 0] = '\0';
}

static size_t count_text(const char *haystack, const char *needle) {
    size_t n = 0;
    for (const char *p = haystack; (p = strstr(p, needle)) != NULL; p += strlen(needle)) n++;
    return n;
}

/* Every registered type is accepted (the zone loads, no exit) and each gives exactly one warning. */
TEST every_iana_type_is_accepted_with_one_warning(void) {
    static char zone[16384];
    build_zone(zone, sizeof(zone));
    load_capturing_stderr(zone);

    ASSERT_EQ_FMT(TYPE_COUNT, count_text(captured, "Warning: Unsupported RR type"), "%zu");
    ASSERT_EQ_FMT((size_t)0, count_text(captured, "Unknown record type"), "%zu");
    tz_free(&env);
    PASS();
}

/* The skipped records are not served, but their owners exist: NOERROR (NODATA), never NXDOMAIN. */
TEST owners_of_skipped_records_still_exist(void) {
    static char zone[16384];
    build_zone(zone, sizeof(zone));
    load_capturing_stderr(zone);

    for (size_t i = 0; i < TYPE_COUNT; i++) {
        char name[32];
        snprintf(name, sizeof(name), "t%zu.home.lan", i);
        tz_ask(&env, name, T_A);
        ASSERT_EQ_FMT(RCODE_NOERROR, env.view.rcode, "%d");
        ASSERT_EQ_FMT((size_t)0, env.view.an_count, "%zu");
    }
    tz_ask(&env, "t9999.home.lan", T_A);                      /* a name that was never in the file */
    ASSERT_EQ_FMT(RCODE_NXDOMAIN, env.view.rcode, "%d");
    tz_free(&env);
    PASS();
}

/* The six supported types are parsed, not skipped: no warning at all. */
TEST supported_types_give_no_warning(void) {
    load_capturing_stderr(
        "$ORIGIN home.lan.\n$TTL 3600\n"
        "@ IN SOA ns1 admin 1 7200 3600 1209600 900\n"
        "@ IN NS ns1\n"
        "@ IN MX 10 mail\n"
        "router IN A 10.0.0.1\n"
        "router IN AAAA fd00::1\n"
        "media IN CNAME router\n");
    ASSERT_EQ_FMT((size_t)0, count_text(captured, "Warning"), "%zu");
    tz_free(&env);
    PASS();
}

SUITE(registered_types) {
    RUN_TEST(every_iana_type_is_accepted_with_one_warning);
    RUN_TEST(owners_of_skipped_records_still_exist);
    RUN_TEST(supported_types_give_no_warning);
}

GREATEST_MAIN_DEFS();

int main(int argc, char **argv) {
    GREATEST_MAIN_BEGIN();
    RUN_SUITE(registered_types);
    GREATEST_MAIN_END();
}
