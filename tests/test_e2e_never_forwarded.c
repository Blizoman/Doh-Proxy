/* AI-ASSISTED: test cases drafted with an AI assistant. */

/**
 * @file test_e2e_never_forwarded.c
 * @brief Local and blocked names never reach the DoH upstream (assignment.md: "Names in a loaded zone
 *        MUST NOT be blocked or forwarded", "blocked names are never forwarded").
 *
 * The real proxy runs with a zone, a blocklist and build/mock_upstream, which logs one `REQ` line per
 * HTTP request it receives. After a series of local and blocked queries the upstream must have seen
 * NOTHING; one control query for an outside name proves that the counting works.
 */
#include <stdio.h>
#include <unistd.h>

#include "greatest.h"
#include "e2e_common.h"
#include "test_util.h"

#define T_A 1
#define T_AAAA 28
#define T_MX 15
#define T_SOA 6
#define T_ANY 255

/* home.lan is ALSO on the blocklist; `outside` is a CNAME leaving every zone. */
static const char *ZONE =
    "$ORIGIN home.lan.\n$TTL 3600\n"
    "@ IN SOA ns1 admin 1 7200 3600 1209600 900\n"
    "router IN A 192.168.1.1\n"
    "outside IN CNAME www.google.com.\n";
static const char *BLOCKLIST = "home.lan\nads.example.com\n";

static size_t count_text(const char *haystack, const char *needle) {
    size_t n = 0;
    for (const char *p = haystack; (p = strstr(p, needle)) != NULL; p += strlen(needle)) n++;
    return n;
}

/* Send one query and return the RCODE of the answer (-1 if there was none). */
static int query_rcode(int port, const char *name, uint16_t type) {
    uint8_t request[512], response[1024];
    size_t len = tu_query(request, name, type);
    ssize_t n = e2e_udp_query(port, request, len, response, sizeof(response), 5000);
    return n < 12 ? -1 : (response[3] & 0x0F);
}

TEST local_and_blocked_names_do_not_reach_the_upstream(void) {
    char zone_path[64], block_path[64], proxy_port[16], mock_port[16], url[96];
    E2EProxy mock, proxy;

    ASSERT(e2e_write_temp(ZONE, zone_path));
    ASSERT(e2e_write_temp(BLOCKLIST, block_path));
    int mock_number = e2e_free_port();
    int port = e2e_free_port();
    snprintf(mock_port, sizeof(mock_port), "%d", mock_number);
    snprintf(proxy_port, sizeof(proxy_port), "%d", port);
    snprintf(url, sizeof(url), "http://127.0.0.1:%d/dns-query", mock_number);

    const char *mock_args[] = {mock_port, NULL};
    ASSERT(e2e_spawn(&mock, "build/mock_upstream", mock_args));
    ASSERT(e2e_wait_for_text(&mock, "mock ready", 5000));

    const char *proxy_args[] = {"-u", url, "-p", proxy_port, "-z", zone_path, "-b", block_path, NULL};
    ASSERT(e2e_proxy_start(&proxy, proxy_args));
    ASSERT(e2e_wait_for_text(&proxy, "listening on", 5000));

    /* local names: existing, other type (NODATA), missing (NXDOMAIN), apex, ANY, CNAME out of the zone */
    int rc_local[8];
    rc_local[0] = query_rcode(port, "router.home.lan", T_A);
    rc_local[1] = query_rcode(port, "router.home.lan", T_AAAA);
    rc_local[2] = query_rcode(port, "missing.home.lan", T_A);
    rc_local[3] = query_rcode(port, "home.lan", T_SOA);
    rc_local[4] = query_rcode(port, "router.home.lan", T_ANY);
    rc_local[5] = query_rcode(port, "outside.home.lan", T_A);
    rc_local[6] = query_rcode(port, "a.b.c.home.lan", T_MX);
    /* blocked names */
    int rc_blocked1 = query_rcode(port, "ads.example.com", T_A);
    int rc_blocked2 = query_rcode(port, "www.ads.example.com", T_AAAA);

    /* no request may have reached the upstream so far */
    char mock_log_before[E2E_TEXT_MAX];
    e2e_wait_for_text(&mock, "REQ ", 400);   /* waits up to 0.4 s for a request that must NOT come */
    snprintf(mock_log_before, sizeof(mock_log_before), "%s", mock.out);

    /* the control query: an outside name IS forwarded and logged by the mock */
    int rc_forwarded = query_rcode(port, "www.example.org", T_A);
    bool control_seen = e2e_wait_for_text(&mock, "REQ www.example.org. 1", 3000);

    e2e_proxy_stop(&proxy);
    e2e_proxy_stop(&mock);
    unlink(zone_path);
    unlink(block_path);

    ASSERT_EQ_FMT(0, rc_local[0], "%d");                     /* NOERROR */
    ASSERT_EQ_FMT(0, rc_local[1], "%d");                     /* NODATA */
    ASSERT_EQ_FMT(3, rc_local[2], "%d");                     /* NXDOMAIN, answered locally */
    ASSERT_EQ_FMT(0, rc_local[3], "%d");
    ASSERT_EQ_FMT(0, rc_local[4], "%d");
    ASSERT_EQ_FMT(0, rc_local[5], "%d");
    ASSERT_EQ_FMT(3, rc_local[6], "%d");
    ASSERT_EQ_FMT(3, rc_blocked1, "%d");                     /* NXDOMAIN */
    ASSERT_EQ_FMT(3, rc_blocked2, "%d");

    ASSERT_EQ_FMT((size_t)0, count_text(mock_log_before, "REQ "), "%zu");   /* nothing was forwarded */
    ASSERT(control_seen);
    ASSERT_EQ_FMT(0, rc_forwarded, "%d");
    ASSERT_EQ_FMT((size_t)1, count_text(mock.out, "REQ "), "%zu");           /* exactly the control query */

    /* the query log agrees: 7 local, 2 blocked, 1 forwarded */
    ASSERT_EQ_FMT((size_t)7, count_text(proxy.out, " local "), "%zu");
    ASSERT_EQ_FMT((size_t)2, count_text(proxy.out, " blocked "), "%zu");
    ASSERT_EQ_FMT((size_t)1, count_text(proxy.out, " forwarded "), "%zu");
    PASS();
}

SUITE(never_forwarded) {
    RUN_TEST(local_and_blocked_names_do_not_reach_the_upstream);
}

GREATEST_MAIN_DEFS();

int main(int argc, char **argv) {
    GREATEST_MAIN_BEGIN();
    RUN_SUITE(never_forwarded);
    GREATEST_MAIN_END();
}
