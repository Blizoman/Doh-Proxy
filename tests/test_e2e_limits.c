/* AI-ASSISTED: test cases drafted with an AI assistant. */

/**
 * @file test_e2e_limits.c
 * @brief Limits on the UDP response size and the response time (assignment.md, "Responses" and "Start-up,
 *        shutdown, and time limits") measured on the real proxy:
 *
 *   "The UDP response limit is 512 octets without OPT, or the client's advertised size clamped to 512..1232
 *    with OPT (RFC 6891 §6.2.3). A larger response MUST be replaced by its own header with TC = 1 and
 *    ANCOUNT = NSCOUNT = 0, the question, and its own OPT if the query had one ... TCP responses MUST NOT
 *    be truncated."
 *   "local, blocked, and invalid responses MUST arrive within 200 ms (after one warm-up query)".
 *
 * Truncation of FORWARDED answers is in test_e2e_forwarding.c; here the answers come from a zone.
 */
#include "e2e_dns.h"

#define T_A 1
#define RCODE_OF(buf) ((buf)[3] & 0x0F)
#define TC_BIT 0x0200
#define OPT_OCTETS 11

static char zone_text[8192];

/** m30.home.lan has 30 A records (~870 octets), m50.home.lan has 50 (~1430): both above 512, one below 1232;
 *  the two 18-character names sit right at the 512-octet limit. */
static const char *make_zone(void) {
    size_t n = (size_t)snprintf(zone_text, sizeof(zone_text),
        "$ORIGIN home.lan.\n$TTL 3600\n@ IN SOA ns1 admin 1 7200 3600 1209600 900\nrouter IN A 192.168.1.1\n");
    for (int i = 1; i <= 30; i++) n += (size_t)snprintf(zone_text + n, sizeof(zone_text) - n, "m30 IN A 10.3.0.%d\n", i);
    for (int i = 1; i <= 50; i++) n += (size_t)snprintf(zone_text + n, sizeof(zone_text) - n, "m50 IN A 10.5.0.%d\n", i);
    /* two names of 18 characters: 14 records make an answer of exactly 512 octets, 15 records one of 546 */
    for (int i = 1; i <= 14; i++) n += (size_t)snprintf(zone_text + n, sizeof(zone_text) - n, "aaaaaaaaa IN A 10.9.0.%d\n", i);
    for (int i = 1; i <= 15; i++) n += (size_t)snprintf(zone_text + n, sizeof(zone_text) - n, "bbbbbbbbb IN A 10.8.0.%d\n", i);
    return zone_text;
}

static enum greatest_test_res start_stack(Stack *st) {
    StackOptions opt = {.mock_up = true, .zone_text = make_zone(), .blocklist = true};
    return ed_start(st, &opt);
}

/** One query (with an OPT advertising @p opt_size if it is non-zero) over UDP or TCP; returns the answer length. */
static ssize_t query_with_opt(int port, bool tcp, const char *name, uint16_t opt_size, uint8_t *query_out,
                              size_t *query_len, uint8_t *response, size_t cap) {
    Client c;
    uint8_t q[600];

    if (!ed_client_open(&c, tcp, port)) return -1;
    size_t len = tu_query(q, name, T_A);
    if (opt_size != 0) len = tu_add_opt(q, len, opt_size);
    memcpy(query_out, q, len);
    *query_len = len;
    ssize_t n = ed_client_send(&c, q, len) ? ed_client_recv(&c, response, cap, 3000) : -1;
    ed_client_close(&c);
    return n;
}

/* ---- truncation of an answer from a zone ------------------------------------------------------------------- */

/* The limit is 512 without OPT and the advertised size clamped to 512..1232 with one. For every advertised
 * size, including the sizes right around the real length of the answer, the UDP answer is the whole answer if it
 * fits (limit inclusive) and otherwise its own header with TC = 1, AN = NS = 0, the question and, if the query had
 * an OPT, a bare OPT. The TCP answer is always whole. */
TEST udp_limit_follows_the_advertised_size_for_a_zone_answer(void) {
    Stack st;
    uint8_t q[600], udp[4096], tcp[4096];
    size_t qlen;

    CHECK_CALL(start_stack(&st));
    static const char *const names[] = {"m30.home.lan", "m50.home.lan", "aaaaaaaaa.home.lan", "bbbbbbbbb.home.lan"};
    static const uint16_t base_sizes[] = {0, 100, 511, 512, 513, 523, 524, 600, 1000, 1232, 1233, 4096, 65535};

    for (size_t n = 0; n < sizeof(names) / sizeof(names[0]); n++) {
        ssize_t whole = query_with_opt(st.port, true, names[n], 0, q, &qlen, tcp, sizeof(tcp));      /* TCP: never truncated */
        ASSERT(whole >= 512);
        ASSERT_FALSE(tu_get16(tcp + 2) & TC_BIT);
        if (n == 2) ASSERT_EQ_FMT((ssize_t)512, whole, "%zd");                   /* exactly at the limit: not truncated */
        if (n == 3) ASSERT_EQ_FMT((ssize_t)546, whole, "%zd");                   /* one record more: truncated */

        uint16_t sizes[24];
        size_t count = 0;
        for (size_t i = 0; i < sizeof(base_sizes) / sizeof(base_sizes[0]); i++) sizes[count++] = base_sizes[i];
        sizes[count++] = (uint16_t)(whole - 1);                                  /* just below, at and just above the answer */
        sizes[count++] = (uint16_t)whole;
        sizes[count++] = (uint16_t)(whole + 1);

        for (size_t i = 0; i < count; i++) {
            bool has_opt = sizes[i] != 0;
            ssize_t full = query_with_opt(st.port, true, names[n], sizes[i], q, &qlen, tcp, sizeof(tcp));
            ASSERT(full >= 512);
            ssize_t got = query_with_opt(st.port, false, names[n], sizes[i], q, &qlen, udp, sizeof(udp));
            ASSERT(got >= 12);
            size_t limit = has_opt ? (sizes[i] < 512 ? 512 : sizes[i] > 1232 ? 1232 : sizes[i]) : 512;
            bool truncated = (size_t)full > limit;
            bool tc = (tu_get16(udp + 2) & TC_BIT) != 0;
            size_t expected_len = truncated ? qlen : (size_t)full;       /* the truncated answer is as long as the query */
            if (tc != truncated || (size_t)got != expected_len ||
                (truncated && (tu_get16(udp + 6) != 0 || tu_get16(udp + 8) != 0 ||
                               tu_get16(udp + 10) != (has_opt ? 1 : 0)))) {
                printf("    %s, advertised %u: whole answer %zd, limit %zu, got %zd octets, TC=%d (expected %d)\n",
                       names[n], sizes[i], full, limit, got, tc, truncated);
                FAILm("wrong UDP truncation");
            }
            if (!truncated) {
                ASSERT_EQ(0, memcmp(udp + 2, tcp + 2, (size_t)got - 2));         /* identical to the TCP answer */
            }
            else {
                ASSERT_EQ(0, memcmp(udp + 12, q + 12, qlen - 12 - (has_opt ? OPT_OCTETS : 0)));   /* the question */
            }
        }
    }
    ed_stop(&st);
    PASS();
}

/* ---- response time ------------------------------------------------------------------------------------------- */

/** Time one query/response on a fresh client; @p mutate may damage the query. @return ms, or -1 on timeout. */
static long timed_query(int port, bool tcp, const char *name, int kind) {
    Client c;
    uint8_t q[600], r[1024];
    uint8_t wire[300];
    size_t len;

    if (!ed_client_open(&c, tcp, port)) return -1;
    if (kind == 1) {                                                         /* invalid: class CH (step 7) */
        size_t wl = tu_name(wire, name);
        len = tu_query_wire(q, 1, TU_FLAG_RD, wire, wl, T_A, 3);
    }
    else if (kind == 2) {                                                    /* invalid: QDCOUNT 0 (step 4) */
        len = tu_query(q, name, T_A);
        tu_put16(q + 4, 0);
    }
    else if (kind == 3) {                                                    /* invalid: AXFR (step 8) */
        len = tu_query(q, name, 252);
    }
    else {
        len = tu_query(q, name, T_A);
    }
    long start = ed_now_ms();
    ssize_t n = ed_client_send(&c, q, len) ? ed_client_recv(&c, r, sizeof(r), 2000) : -1;
    long took = n >= 12 ? ed_now_ms() - start : -1;
    ed_client_close(&c);
    return took;
}

/* "local, blocked, and invalid responses MUST arrive within 200 ms (after one warm-up query)": every kind is
 * asked five times over UDP and TCP after one warm-up query and each answer must come in under 200 ms. */
TEST local_blocked_and_invalid_answers_arrive_within_200_ms(void) {
    static const struct { const char *what; const char *name; int kind; } kinds[] = {
        {"local", "router.home.lan", 0}, {"local NXDOMAIN", "missing.home.lan", 0},
        {"blocked", "www.ads.example.com", 0}, {"invalid (class CH)", "example.com", 1},
        {"invalid (QDCOUNT 0)", "example.com", 2}, {"invalid (AXFR)", "example.com", 3},
    };
    Stack st;

    CHECK_CALL(start_stack(&st));
    ASSERT(timed_query(st.port, false, "router.home.lan", 0) >= 0);              /* the warm-up query */
    for (size_t k = 0; k < sizeof(kinds) / sizeof(kinds[0]); k++) {
        long worst = 0;
        for (int round = 0; round < 10; round++) {
            long took = timed_query(st.port, round % 2 == 1, kinds[k].name, kinds[k].kind);
            if (took < 0 || took >= 200) {
                printf("    %s over %s: %ld ms\n", kinds[k].what, round % 2 ? "TCP" : "UDP", took);
                FAILm("answer not within 200 ms");
            }
            if (took > worst) worst = took;
        }
        printf("    %-20s worst of 10: %ld ms\n", kinds[k].what, worst);
    }
    ed_stop(&st);
    PASS();
}

SUITE(udp_limits) {
    RUN_TEST(udp_limit_follows_the_advertised_size_for_a_zone_answer);
}

SUITE(response_time) {
    RUN_TEST(local_blocked_and_invalid_answers_arrive_within_200_ms);
}

GREATEST_MAIN_DEFS();

int main(int argc, char **argv) {
    GREATEST_MAIN_BEGIN();
    RUN_SUITE(udp_limits);
    RUN_SUITE(response_time);
    GREATEST_MAIN_END();
}
