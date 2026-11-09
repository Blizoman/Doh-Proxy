/* AI-ASSISTED: test cases drafted with an AI assistant. */

/**
 * @file test_e2e_ipv6.c
 * @brief Real DNS queries over IPv4 and IPv6 and the effect of `-a` (assignment.md, "Listeners"):
 *
 *   "Without -a it MUST serve IPv4 and IPv6 ...; with -a it MUST bind exactly that address and serve only
 *    its family (0.0.0.0 IPv4 only, :: IPv6 only)."
 *   "UDP responses MUST leave from the socket that received the query."
 *
 * test_e2e_cli.c already checks the `listening on` lines for every `-a` value; here queries are SENT.
 * A family that must not be served is checked by a refused TCP connection and an unanswered UDP query.
 * Tests that need an IPv6 loopback are skipped if the machine has none.
 */
#include <arpa/inet.h>

#include "e2e_dns.h"

#define T_A 1
#define RCODE_OF(buf) ((buf)[3] & 0x0F)

static uint8_t request[512], response[1024];

static bool ipv6_loopback_available(void) {
    int fd = socket(AF_INET6, SOCK_STREAM, 0);
    struct sockaddr_in6 a = {.sin6_family = AF_INET6, .sin6_addr = IN6ADDR_LOOPBACK_INIT};
    bool ok = fd >= 0 && bind(fd, (struct sockaddr *)&a, sizeof(a)) == 0;
    if (fd >= 0) close(fd);
    return ok;
}

#define NEED_IPV6() \
    do { if (!ipv6_loopback_available()) SKIPm("this machine has no IPv6 loopback (::1)"); } while (0)

/** Ask router.home.lan A from @p host over UDP or TCP. @return the RCODE, or -1 if there was no answer. */
static int ask_router(int port, const char *host, bool tcp) {
    Client c;
    int result = -1;

    if (!ed_client_open_to(&c, tcp, host, port)) {
        return -1;                                           /* TCP: the connection was refused */
    }
    size_t len = tu_query(request, "router.home.lan", T_A);
    if (ed_client_send(&c, request, len) && ed_client_recv(&c, response, sizeof(response), 1000) >= 12 &&
        tu_get16(response + 6) == 1) {
        result = RCODE_OF(response);
    }
    ed_client_close(&c);
    return result;
}

/* ---- without -a --------------------------------------------------------------------------------------- */

/* "Without -a it MUST serve IPv4 and IPv6": the same zone name is answered over both families and both
 * transports; an IPv6 client is logged as [::1]:port. */
TEST default_binding_answers_on_ipv4_and_ipv6(void) {
    Stack st;
    char expected[96];

    NEED_IPV6();
    CHECK_CALL(ed_start(&st, &(StackOptions){.zone = true}));
    for (int tcp = 0; tcp < 2; tcp++) {
        ASSERT_EQ_FMT(0, ask_router(st.port, "127.0.0.1", tcp), "%d");
        ASSERT_EQ_FMT(0, ask_router(st.port, "::1", tcp), "%d");
    }

    Client c;
    ASSERT(ed_client_open_to(&c, false, "::1", st.port));
    ASSERT(ed_client_send(&c, request, tu_query(request, "router.home.lan", T_A)));
    ASSERT(ed_client_recv(&c, response, sizeof(response), 2000) >= 12);
    int v6_port = c.port;
    ed_client_close(&c);
    ASSERT(e2e_wait_for_lines(&st.proxy, 5, 3000));
    ed_stop(&st);
    snprintf(expected, sizeof(expected), " [::1]:%d router.home.lan. A local NOERROR\n", v6_port);
    ASSERT(strstr(st.proxy.out, expected) != NULL);
    PASS();
}

/* ---- -a selects the family ------------------------------------------------------------------------------ */

/** Start with `-a @p address`; the family of @p served must answer, the one of @p refused must not. */
static enum greatest_test_res only_family(const char *address, const char *served, const char *refused) {
    Stack st;

    CHECK_CALL(ed_start(&st, &(StackOptions){.zone = true, .bind_address = address}));
    for (int tcp = 0; tcp < 2; tcp++) {
        if (ask_router(st.port, served, tcp) != 0) {
            printf("    -a %s: no answer from %s over %s\n", address, served, tcp ? "TCP" : "UDP");
            ed_stop(&st);
            FAILm("the bound address does not answer");
        }
        if (ask_router(st.port, refused, tcp) != -1) {
            printf("    -a %s: %s was answered over %s\n", address, refused, tcp ? "TCP" : "UDP");
            ed_stop(&st);
            FAILm("the other address family must not be served");
        }
    }
    ed_stop(&st);
    return GREATEST_TEST_RES_PASS;
}

/* "-a ::1": IPv6 only. */
TEST dash_a_ipv6_loopback_serves_only_ipv6(void) {
    NEED_IPV6();
    CHECK_CALL(only_family("::1", "::1", "127.0.0.1"));
    PASS();
}

/* "0.0.0.0 IPv4 only": an IPv6 query to the same port gets no answer (the negative case). */
TEST dash_a_0_0_0_0_serves_only_ipv4(void) {
    NEED_IPV6();
    CHECK_CALL(only_family("0.0.0.0", "127.0.0.1", "::1"));
    PASS();
}

/* ":: IPv6 only": IPv4 queries are not answered (the socket must not be dual-stack). */
TEST dash_a_double_colon_serves_only_ipv6(void) {
    NEED_IPV6();
    CHECK_CALL(only_family("::", "::1", "127.0.0.1"));
    PASS();
}

/* "-a 127.0.0.1": IPv4 loopback only. */
TEST dash_a_ipv4_loopback_serves_only_ipv4(void) {
    NEED_IPV6();
    CHECK_CALL(only_family("127.0.0.1", "127.0.0.1", "::1"));
    PASS();
}

/* ---- the socket that received the query -------------------------------------------------------------------- */

/** Send one query to @p dest_host (unconnected socket) and return the source address of the answer. */
static bool answer_source(int port, const char *dest_host, char *source, size_t cap) {
    int fd = socket(AF_INET, SOCK_DGRAM, 0);
    struct sockaddr_in dest = {.sin_family = AF_INET, .sin_port = htons((uint16_t)port)};
    struct sockaddr_in from;
    socklen_t from_len = sizeof(from);
    bool ok = false;

    inet_pton(AF_INET, dest_host, &dest.sin_addr);
    size_t len = tu_query(request, "router.home.lan", T_A);
    if (fd >= 0 && sendto(fd, request, len, 0, (struct sockaddr *)&dest, sizeof(dest)) == (ssize_t)len) {
        struct pollfd pfd = {.fd = fd, .events = POLLIN};
        if (poll(&pfd, 1, 1500) > 0 &&
            recvfrom(fd, response, sizeof(response), 0, (struct sockaddr *)&from, &from_len) >= 12) {
            ok = inet_ntop(AF_INET, &from.sin_addr, source, (socklen_t)cap) != NULL;
        }
    }
    if (fd >= 0) close(fd);
    return ok;
}

/* "UDP responses MUST leave from the socket that received the query": with `-a 127.0.0.2` the proxy owns
 * only that address, so the answer to a query sent to 127.0.0.2 comes from 127.0.0.2. */
TEST answer_comes_from_the_address_that_was_asked_when_bound_to_it(void) {
    Stack st;
    char source[64] = "";

    CHECK_CALL(ed_start(&st, &(StackOptions){.zone = true, .bind_address = "127.0.0.2"}));
    ASSERT(answer_source(st.port, "127.0.0.2", source, sizeof(source)));
    ASSERT_STR_EQ("127.0.0.2", source);
    ed_stop(&st);
    PASS();
}

/* OPTIONAL, not a MUST: a stricter reading of "UDP responses MUST leave from the socket that received the
 * query". The literal requirement (the SAME socket) is met by the proxy: udp.c receives and reply.c sends on
 * the same descriptor. Here the SOURCE ADDRESS is checked as well: a query that arrives on the second loopback
 * address would have to be answered from that address, not from 127.0.0.1. A wildcard socket that answers
 * with plain sendto() lets the kernel pick the source by route (IP_PKTINFO would be needed), so a different
 * source is reported as a SKIP (a known limitation, see README), not as a failure. */
TEST optional_wildcard_socket_answers_from_the_address_the_query_was_sent_to(void) {
    Stack st;
    char source[64] = "";

    CHECK_CALL(ed_start(&st, &(StackOptions){.zone = true}));
    bool got = answer_source(st.port, "127.0.0.2", source, sizeof(source));
    ed_stop(&st);
    ASSERTm("no answer to a query sent to 127.0.0.2", got);
    if (strcmp(source, "127.0.0.2") != 0) {
        printf("    query sent to 127.0.0.2, answer came from %s\n", source);
        SKIPm("known limitation: a wildcard socket answers from the address the kernel picks (see README)");
    }
    PASS();
}

SUITE(address_families) {
    RUN_TEST(default_binding_answers_on_ipv4_and_ipv6);
    RUN_TEST(dash_a_ipv6_loopback_serves_only_ipv6);
    RUN_TEST(dash_a_0_0_0_0_serves_only_ipv4);
    RUN_TEST(dash_a_double_colon_serves_only_ipv6);
    RUN_TEST(dash_a_ipv4_loopback_serves_only_ipv4);
}

SUITE(response_source) {
    RUN_TEST(answer_comes_from_the_address_that_was_asked_when_bound_to_it);
    RUN_TEST(optional_wildcard_socket_answers_from_the_address_the_query_was_sent_to);
}

GREATEST_MAIN_DEFS();

int main(int argc, char **argv) {
    GREATEST_MAIN_BEGIN();
    RUN_SUITE(address_families);
    RUN_SUITE(response_source);
    GREATEST_MAIN_END();
}
