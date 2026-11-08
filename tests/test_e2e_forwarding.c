/* AI-ASSISTED: test cases drafted with an AI assistant. */

/**
 * @file test_e2e_forwarding.c
 * @brief Forwarding to the DoH upstream (assignment.md, "Forwarding", "Listeners", "Start-up, shutdown,
 *        and time limits") with the real proxy and build/mock_upstream, which logs every request and can
 *        misbehave on demand (see tests/mock_upstream.c). TLS is in test_e2e_tls.c.
 *
 * Already covered elsewhere and not repeated here: local/blocked names never reach the upstream
 * (test_e2e_never_forwarded.c); a successful forward over UDP/TCP, relayed RCODEs and SERVFAIL for an
 * unreachable upstream in the query log (test_e2e_query_log.c); the validity rules of an upstream
 * response as unit tests (test_dns_parsing.c, test_dns_validation.c).
 */
#include <signal.h>

#include "e2e_dns.h"

#define T_A 1
#define RCODE_OF(buf) ((buf)[3] & 0x0F)

static uint8_t request[2048], response[4096];

/* ---- the request to the upstream ------------------------------------------------------------------ */

/* "Queries MUST be sent to the upstream ... per RFC 8484: POST, Content-Type and Accept
 * application/dns-message" and "The proxy MUST work with an upstream offering HTTP/1.1 only". */
TEST request_is_a_post_with_dns_message_headers_over_http_1_1(void) {
    Stack st;
    size_t len = 0;
    long took;

    CHECK_CALL(ed_start(&st, &(StackOptions){.mock_up = true}));
    ASSERT(ed_ask(st.port, false, "a.chk.test", T_A, 0x1234, request, &len, response, sizeof(response), 5000, &took) >= 12);
    ASSERT(e2e_wait_for_text(&st.mock, "HDR ", 3000));
    ASSERT(strstr(st.mock.out, "HDR POST /dns-query HTTP/1.1 ct=application/dns-message accept=application/dns-message") != NULL);
    ed_stop(&st);
    PASS();
}

/* "The query MUST be relayed unchanged except for the ID, which SHOULD be 0" and "The response MUST carry
 * the client's ID": the upstream sees ID 0 and the rest of the query byte for byte; the client gets its own
 * ID back. Over UDP and TCP. */
TEST upstream_sees_id_zero_and_the_client_gets_its_id_back(void) {
    Stack st;
    size_t len = 0;
    long took;
    uint8_t seen[2048];

    CHECK_CALL(ed_start(&st, &(StackOptions){.mock_up = true}));
    for (int tcp = 0; tcp < 2; tcp++) {
        uint16_t id = tcp ? 0xBEEF : 0xCAFE;
        ASSERT(ed_ask(st.port, tcp, "id.chk.test", T_A, id, request, &len, response, sizeof(response), 5000, &took) >= 12);
        ASSERT_EQ_FMT((int)id, tu_get16(response), "%d");                       /* the client's ID */
        ASSERT(e2e_wait_for_lines(&st.mock, 5 * (tcp + 1), 3000));              /* HTTP, REQ, HDR, BODY, RESP each */
        ssize_t n = ed_last_hex(st.mock.out, "BODY", seen, sizeof(seen));
        ASSERT_EQ_FMT((ssize_t)(len - 2), n, "%zd");
        ASSERT_EQ(0, memcmp(seen, request + 2, len - 2));                      /* everything after the ID unchanged */
    }
    ASSERT(e2e_wait_for_text(&st.mock, "id=0\n", 3000));
    ASSERT_EQ_FMT(2, ed_count_lines(st.mock.out, "REQ "), "%d");
    ASSERT_EQ(NULL, strstr(st.mock.out, "id=48879"));                          /* 0xBEEF and 0xCAFE never went upstream */
    ASSERT_EQ(NULL, strstr(st.mock.out, "id=51966"));
    ed_stop(&st);
    PASS();
}

/* "two clients using the same query ID at once each get their own response": the first client's answer is
 * delayed (NXDOMAIN) and the second client's is immediate, so the answers cross. */
TEST two_clients_with_the_same_id_get_their_own_answers(void) {
    Stack st;
    Client slow, fast;
    uint8_t q1[512], q2[512], r1[1024], r2[1024];

    CHECK_CALL(ed_start(&st, &(StackOptions){.delay_ms = 800, .mock_up = true}));
    ASSERT(ed_client_open(&slow, false, st.port));
    ASSERT(ed_client_open(&fast, true, st.port));
    size_t l1 = tu_query(q1, "rc3-slow.test", T_A);
    size_t l2 = tu_query(q2, "fast-quick.test", T_A);
    tu_put16(q1, 0x1111);
    tu_put16(q2, 0x1111);                                                      /* the same ID */
    ASSERT(ed_client_send(&slow, q1, l1));
    ASSERT(ed_client_send(&fast, q2, l2));

    ASSERT(ed_client_recv(&fast, r2, sizeof(r2), 5000) >= 12);                  /* the fast one answers first */
    ASSERT(ed_client_recv(&slow, r1, sizeof(r1), 5000) >= 12);
    ASSERT_EQ_FMT(0x1111, tu_get16(r1), "%d");
    ASSERT_EQ_FMT(0x1111, tu_get16(r2), "%d");
    ASSERT_EQ_FMT(3, RCODE_OF(r1), "%d");                                      /* NXDOMAIN for "rc3-slow" */
    ASSERT_EQ_FMT(0, RCODE_OF(r2), "%d");
    ASSERT_EQ(0, memcmp(r1 + 12, q1 + 12, l1 - 12));                           /* each has its own question */
    ASSERT_EQ(0, memcmp(r2 + 12, q2 + 12, l2 - 12));
    ASSERT_EQ_FMT(1, tu_get16(r2 + 6), "%d");                                  /* and its own answer record */
    ASSERT_EQ_FMT(0, tu_get16(r1 + 6), "%d");
    ed_client_close(&slow);
    ed_client_close(&fast);
    ed_stop(&st);
    PASS();
}

/* ---- relaying the answer ----------------------------------------------------------------------------- */

/* "The DNS message in a 2xx response MUST be relayed unchanged except for the ID and truncation, whatever
 * its RCODE": an answer with an OPT (with an option), the AD flag and an extra record, an NXDOMAIN and a
 * SERVFAIL of the upstream come back byte for byte, over UDP and over TCP. */
TEST upstream_answer_is_relayed_unchanged_except_the_id(void) {
    static const char *const names[] = {"opt-1.chk.test", "rc3-1.chk.test", "rc2-1.chk.test", "rc5-1.chk.test"};
    Stack st;
    size_t len = 0;
    long took;
    uint8_t sent[4096];

    CHECK_CALL(ed_start(&st, &(StackOptions){.mock_up = true}));
    for (size_t i = 0; i < sizeof(names) / sizeof(names[0]); i++) {
        for (int tcp = 0; tcp < 2; tcp++) {
            ssize_t got = ed_ask(st.port, tcp, names[i], T_A, 0x4242, request, &len, response, sizeof(response), 5000, &took);
            ASSERT(got >= 12);
            ASSERT_EQ_FMT(0x4242, tu_get16(response), "%d");
            int expected_lines = (int)(i * 2 + (size_t)tcp + 1);
            ASSERT(e2e_wait_for_lines(&st.mock, 5 * expected_lines, 3000));       /* HTTP, REQ, HDR, BODY, RESP each */
            ssize_t n = ed_last_hex(st.mock.out, "RESP", sent, sizeof(sent));
            if (n < 0 || (size_t)n != (size_t)got - 2 || memcmp(sent, response + 2, (size_t)n) != 0) {
                printf("    %s over %s: the answer differs from the upstream's\n", names[i], tcp ? "TCP" : "UDP");
                FAILm("answer was altered");
            }
        }
    }
    ed_stop(&st);
    PASS();
}

/* "...and truncation": a forwarded answer over 512 octets is replaced over UDP by its header with TC = 1,
 * ANCOUNT = NSCOUNT = 0 and the question (and its own OPT if the query had one); over TCP it is never
 * truncated; a client that advertises a large enough size gets it whole. */
TEST large_forwarded_answer_is_truncated_on_udp_only(void) {
    Stack st;
    size_t len = 0;
    long took;
    uint8_t upstream[4096];
    Client c;

    CHECK_CALL(ed_start(&st, &(StackOptions){.mock_up = true}));

    /* UDP without OPT: limit 512 */
    ssize_t got = ed_ask(st.port, false, "big-1.chk.test", T_A, 7, request, &len, response, sizeof(response), 5000, &took);
    ASSERT_EQ_FMT((ssize_t)len, got, "%zd");                                   /* header + question only */
    ASSERT(tu_get16(response + 2) & 0x0200);                                   /* TC */
    ASSERT_EQ_FMT(0, tu_get16(response + 6), "%d");
    ASSERT_EQ_FMT(0, tu_get16(response + 8), "%d");
    ASSERT_EQ_FMT(0, tu_get16(response + 10), "%d");
    ASSERT_EQ(0, memcmp(response + 12, request + 12, len - 12));

    /* TCP: the whole answer */
    got = ed_ask(st.port, true, "big-2.chk.test", T_A, 7, request, &len, response, sizeof(response), 5000, &took);
    ASSERT(got > 600);
    ASSERT_FALSE(tu_get16(response + 2) & 0x0200);
    ASSERT_EQ_FMT(40, tu_get16(response + 6), "%d");
    ASSERT(e2e_wait_for_lines(&st.mock, 10, 3000));                             /* two requests, 5 lines each */
    ssize_t n = ed_last_hex(st.mock.out, "RESP", upstream, sizeof(upstream));
    ASSERT_EQ_FMT(got - 2, n, "%zd");
    ASSERT_EQ(0, memcmp(upstream, response + 2, (size_t)n));

    /* UDP with an OPT advertising 1232: the answer fits */
    ASSERT(ed_client_open(&c, false, st.port));
    len = tu_add_opt(request, tu_query(request, "big-3.chk.test", T_A), 1232);
    ASSERT(ed_client_send(&c, request, len));
    got = ed_client_recv(&c, response, sizeof(response), 5000);
    ASSERT(got > 600);
    ASSERT_FALSE(tu_get16(response + 2) & 0x0200);
    ed_client_close(&c);

    /* UDP with an OPT advertising 600: too small, truncated, and the truncated response has its own OPT */
    ASSERT(ed_client_open(&c, false, st.port));
    len = tu_add_opt(request, tu_query(request, "big-4.chk.test", T_A), 600);
    ASSERT(ed_client_send(&c, request, len));
    got = ed_client_recv(&c, response, sizeof(response), 5000);
    ASSERT(tu_get16(response + 2) & 0x0200);
    ASSERT_EQ_FMT(0, tu_get16(response + 6), "%d");
    ASSERT_EQ_FMT(1, tu_get16(response + 10), "%d");                           /* its own OPT */
    ASSERT_EQ_FMT((ssize_t)len, got, "%zd");                                   /* same size: the OPT replaces the query's */
    ed_client_close(&c);
    ed_stop(&st);
    PASS();
}

/* ---- failures of the upstream: SERVFAIL ------------------------------------------------------------------ */

/* "a final non-2xx HTTP response arrives (redirects MUST NOT be followed)": 301, 302, 404, 500 and 503 and
 * an empty 204 body give SERVFAIL at once, and the upstream saw exactly one request per query. */
TEST http_errors_and_redirects_give_servfail_without_following(void) {
    static const char *const names[] = {"http301-x.test", "http302-x.test", "http404-x.test", "http500-x.test",
                                        "http503-x.test", "http204-x.test"};
    Stack st;
    size_t len = 0;
    long took;

    CHECK_CALL(ed_start(&st, &(StackOptions){.mock_up = true}));
    for (size_t i = 0; i < sizeof(names) / sizeof(names[0]); i++) {
        ASSERT(ed_ask(st.port, false, names[i], T_A, 5, request, &len, response, sizeof(response), 5000, &took) >= 12);
        if (RCODE_OF(response) != 2 || took > 2000) {
            printf("    %s: RCODE %d after %ld ms\n", names[i], RCODE_OF(response), took);
            FAILm("expected SERVFAIL at once");
        }
        ASSERT_EQ_FMT(5, tu_get16(response), "%d");
        ASSERT_EQ(0, memcmp(response + 12, request + 12, len - 12));
    }
    ed_stop(&st);
    ASSERT_EQ_FMT((int)(sizeof(names) / sizeof(names[0])), ed_count_lines(st.mock.out, "REQ "), "%d");
    ASSERT_EQ_FMT((int)(sizeof(names) / sizeof(names[0])), ed_count_lines(st.mock.out, "HTTP "), "%d");  /* no redirect followed */
    ASSERT_EQ(NULL, strstr(st.mock.out, "/other"));
    PASS();
}

/* "the body is invalid": not DNS, too short, another QNAME, QTYPE or QCLASS, QR = 0, QDCOUNT = 0 all give
 * SERVFAIL instead of relaying the upstream's answer. */
TEST invalid_upstream_bodies_give_servfail(void) {
    static const char *const names[] = {"garbage-x.test", "short-x.test", "wrongname-x.test", "wrongtype-x.test",
                                        "wrongclass-x.test", "noqr-x.test", "qd0-x.test"};
    Stack st;
    size_t len = 0;
    long took;

    CHECK_CALL(ed_start(&st, &(StackOptions){.mock_up = true}));
    for (size_t i = 0; i < sizeof(names) / sizeof(names[0]); i++) {
        ASSERT(ed_ask(st.port, i % 2 == 1, names[i], T_A, 6, request, &len, response, sizeof(response), 5000, &took) >= 12);
        if (RCODE_OF(response) != 2 || tu_get16(response + 6) != 0) {
            printf("    %s: RCODE %d, ANCOUNT %d\n", names[i], RCODE_OF(response), tu_get16(response + 6));
            FAILm("expected SERVFAIL");
        }
        ASSERT_EQ_FMT(6, tu_get16(response), "%d");
    }
    ed_stop(&st);
    PASS();
}

/* ---- timing -------------------------------------------------------------------------------------------------- */

/* "the timeout -w ... elapses": an upstream slower than -w gets SERVFAIL after about -w seconds, not before
 * and within "TIMEOUT + 1 s"; an upstream that answers before -w is answered normally. */
TEST slow_upstream_gets_servfail_at_the_timeout(void) {
    Stack st;
    size_t len = 0;
    long took;

    CHECK_CALL(ed_start(&st, &(StackOptions){.delay_ms = 3500, .timeout_s = 1, .mock_up = true}));
    ASSERT(ed_ask(st.port, false, "slow.test", T_A, 9, request, &len, response, sizeof(response), 6000, &took) >= 12);
    ASSERT_EQ_FMT(2, RCODE_OF(response), "%d");
    printf("    SERVFAIL after %ld ms (-w 1)\n", took);
    ASSERT(took >= 900);                                                       /* not before the timeout */
    ASSERT(took <= 2000);                                                      /* TIMEOUT + 1 s */
    ed_stop(&st);

    CHECK_CALL(ed_start(&st, &(StackOptions){.delay_ms = 1000, .timeout_s = 3, .mock_up = true}));
    ASSERT(ed_ask(st.port, true, "ok.test", T_A, 9, request, &len, response, sizeof(response), 6000, &took) >= 12);
    ASSERT_EQ_FMT(0, RCODE_OF(response), "%d");                                /* answered, not cut off */
    ASSERT(took >= 900 && took < 3000);
    ed_stop(&st);
    PASS();
}

/* "SERVFAIL as soon as one of these is known, and not before": a refused connection is known at once, so
 * the answer must not wait for -w 10. */
TEST refused_connection_is_servfail_without_waiting_for_the_timeout(void) {
    Stack st;
    size_t len = 0;
    long took;

    CHECK_CALL(ed_start(&st, &(StackOptions){.timeout_s = 10, .mock_up = false}));
    ASSERT(ed_ask(st.port, false, "refused.test", T_A, 3, request, &len, response, sizeof(response), 12000, &took) >= 12);
    ASSERT_EQ_FMT(2, RCODE_OF(response), "%d");
    printf("    SERVFAIL after %ld ms (-w 10)\n", took);
    ASSERT(took < 2000);
    ed_stop(&st);
    PASS();
}

/* "the upstream hostname does not resolve": SERVFAIL, and in any case within -w + 1 s. */
TEST unresolvable_hostname_is_servfail_within_the_timeout(void) {
    Stack st;
    size_t len = 0;
    long took;

    CHECK_CALL(ed_start(&st, &(StackOptions){.timeout_s = 2, .mock_up = false, .url = "http://no-such-host.invalid/dns-query"}));
    ASSERT(ed_ask(st.port, false, "x.test", T_A, 3, request, &len, response, sizeof(response), 6000, &took) >= 12);
    ASSERT_EQ_FMT(2, RCODE_OF(response), "%d");
    printf("    SERVFAIL after %ld ms (-w 2)\n", took);
    ASSERT(took <= 3000);
    ed_stop(&st);
    PASS();
}

/* ---- concurrency ------------------------------------------------------------------------------------------------ */

/* "The concurrency test delays the upstream by 3 s and fires ten forwarded queries plus one local query:
 * the local one within 200 ms, the forwarded ones within 5 s." */
TEST ten_slow_forwards_do_not_delay_a_local_query(void) {
    enum { FORWARDED = 10 };
    Stack st;
    Client c[FORWARDED];
    uint8_t buf[512], resp[1024];
    char name[32];
    size_t len = 0;
    long took;

    CHECK_CALL(ed_start(&st, &(StackOptions){.delay_ms = 3000, .timeout_s = 8, .mock_up = true, .zone = true}));
    ASSERT(ed_ask(st.port, false, "router.home.lan", T_A, 1, request, &len, response, sizeof(response), 3000, &took) >= 12);   /* warm-up */

    long start = ed_now_ms();
    for (int i = 0; i < FORWARDED; i++) {
        snprintf(name, sizeof(name), "slow%d.test", i);
        ASSERT(ed_client_open(&c[i], i % 2 == 1, st.port));
        ASSERT(ed_client_send(&c[i], buf, tu_query(buf, name, T_A)));
    }
    ASSERT(ed_ask(st.port, false, "router.home.lan", T_A, 2, request, &len, response, sizeof(response), 3000, &took) >= 12);
    printf("    local answer after %ld ms with 10 forwards in flight\n", took);
    ASSERT_EQ_FMT(0, RCODE_OF(response), "%d");
    ASSERT_EQ_FMT(1, tu_get16(response + 6), "%d");
    ASSERT(took < 200);                                                        /* the local one: 200 ms */

    for (int i = 0; i < FORWARDED; i++) {
        ASSERT(ed_client_recv(&c[i], resp, sizeof(resp), 5000) >= 12);
        ASSERT_EQ_FMT(0, RCODE_OF(resp), "%d");
    }
    long all = ed_now_ms() - start;
    printf("    all forwarded answers after %ld ms\n", all);
    ASSERT(all < 5000);                                                        /* the forwarded ones: 5 s */
    ASSERT(all >= 2900);                                                       /* they really waited for the upstream */
    for (int i = 0; i < FORWARDED; i++) ed_client_close(&c[i]);
    ed_stop(&st);
    PASS();
}

/* "The proxy MAY cap outstanding upstream requests at a value of at least 64, printed on stderr at start-up;
 * queries above the cap are answered SERVFAIL and logged forwarded": 128 slow queries fill the cap, the 129th
 * is answered SERVFAIL at once without an upstream request, and every message has exactly one log line. */
TEST requests_above_the_cap_get_servfail_without_an_upstream_request(void) {
    enum { CAP = 128 };
    Stack st;
    static Client clients[CAP + 1];
    uint8_t buf[512], resp[1024];
    char name[48], expected[96];

    CHECK_CALL(ed_start(&st, &(StackOptions){.delay_ms = 2500, .timeout_s = 10, .mock_up = true}));
    ASSERT(strstr(st.proxy.err, "max outstanding upstream requests: 128") != NULL);   /* the cap is printed */

    for (int i = 0; i < CAP; i++) {
        snprintf(name, sizeof(name), "c%d.cap.test", i);
        ASSERT(ed_client_open(&clients[i], false, st.port));
        ASSERT(ed_client_send(&clients[i], buf, tu_query(buf, name, T_A)));
    }
    ASSERT(e2e_wait_for_lines(&st.mock, 2 * CAP, 8000));                         /* all 128 reached the upstream */

    ASSERT(ed_client_open(&clients[CAP], false, st.port));
    ASSERT(ed_client_send(&clients[CAP], buf, tu_query(buf, "over.cap.test", T_A)));
    long start = ed_now_ms();
    ASSERT(ed_client_recv(&clients[CAP], resp, sizeof(resp), 2000) >= 12);
    long took = ed_now_ms() - start;
    ASSERT_EQ_FMT(2, RCODE_OF(resp), "%d");                                    /* SERVFAIL ... */
    ASSERT(took < 1000);                                                       /* ... at once, not after the 2.5 s */

    for (int i = 0; i < CAP; i++) {
        ASSERT(ed_client_recv(&clients[i], resp, sizeof(resp), 8000) >= 12);
        ASSERT_EQ_FMT(0, RCODE_OF(resp), "%d");
    }
    ASSERT(e2e_wait_for_lines(&st.proxy, CAP + 1, 5000));
    for (int i = 0; i <= CAP; i++) ed_client_close(&clients[i]);
    ed_stop(&st);

    ASSERT_EQ_FMT(CAP, ed_count_lines(st.mock.out, "REQ "), "%d");               /* the 129th never went upstream */
    ASSERT_EQ_FMT(CAP + 1, ed_count_lines(st.proxy.out, "20"), "%d");            /* exactly one log line per message */
    snprintf(expected, sizeof(expected), " 127.0.0.1:%d over.cap.test. A forwarded SERVFAIL\n", clients[CAP].port);
    ASSERT(strstr(st.proxy.out, expected) != NULL);                            /* logged as forwarded SERVFAIL */
    PASS();
}

/* ---- shutdown --------------------------------------------------------------------------------------------------- */

/* "SIGINT or SIGTERM MUST stop accepting messages, answer in-flight queries SERVFAIL, log them, and exit 0
 * within 2 s": six forwarded queries (UDP and TCP) wait at a slow upstream; after the signal each client
 * gets SERVFAIL, each message has exactly one line and the exit status is 0. */
TEST sigterm_with_queries_in_flight_answers_servfail_and_exits_zero(void) {
    enum { N = 6 };
    Stack st;
    Client c[N];
    uint8_t buf[512], resp[1024];
    char name[32], expected[128];
    int code = -1;

    CHECK_CALL(ed_start(&st, &(StackOptions){.delay_ms = 4000, .timeout_s = 10, .mock_up = true}));
    for (int i = 0; i < N; i++) {
        snprintf(name, sizeof(name), "inflight%d.test", i);
        ASSERT(ed_client_open(&c[i], i % 2 == 1, st.port));
        ASSERT(ed_client_send(&c[i], buf, tu_query(buf, name, T_A)));
    }
    ASSERT(e2e_wait_for_lines(&st.mock, 2 * N, 5000));                           /* all six are at the upstream */

    long start = ed_now_ms();
    kill(st.proxy.pid, SIGTERM);
    for (int i = 0; i < N; i++) {
        ASSERT(ed_client_recv(&c[i], resp, sizeof(resp), 3000) >= 12);
        ASSERT_EQ_FMT(2, RCODE_OF(resp), "%d");
    }
    ASSERT(e2e_wait_exit(&st.proxy, 3000, &code));
    long took = ed_now_ms() - start;
    printf("    exited with %d after %ld ms\n", code, took);
    ASSERT_EQ_FMT(0, code, "%d");
    ASSERT(took < 2000);

    ed_stop(&st);
    ASSERT_EQ_FMT(N, ed_count_lines(st.proxy.out, "20"), "%d");                  /* one line per message */
    for (int i = 0; i < N; i++) {
        snprintf(expected, sizeof(expected), " 127.0.0.1:%d inflight%d.test. A forwarded SERVFAIL\n", c[i].port, i);
        ASSERT(strstr(st.proxy.out, expected) != NULL);
        ed_client_close(&c[i]);
    }
    PASS();
}

SUITE(upstream_request) {
    RUN_TEST(request_is_a_post_with_dns_message_headers_over_http_1_1);
    RUN_TEST(upstream_sees_id_zero_and_the_client_gets_its_id_back);
    RUN_TEST(two_clients_with_the_same_id_get_their_own_answers);
}

SUITE(relaying) {
    RUN_TEST(upstream_answer_is_relayed_unchanged_except_the_id);
    RUN_TEST(large_forwarded_answer_is_truncated_on_udp_only);
}

SUITE(upstream_failures) {
    RUN_TEST(http_errors_and_redirects_give_servfail_without_following);
    RUN_TEST(invalid_upstream_bodies_give_servfail);
    RUN_TEST(slow_upstream_gets_servfail_at_the_timeout);
    RUN_TEST(refused_connection_is_servfail_without_waiting_for_the_timeout);
    RUN_TEST(unresolvable_hostname_is_servfail_within_the_timeout);
}

SUITE(concurrency_and_shutdown) {
    RUN_TEST(ten_slow_forwards_do_not_delay_a_local_query);
    RUN_TEST(requests_above_the_cap_get_servfail_without_an_upstream_request);
    RUN_TEST(sigterm_with_queries_in_flight_answers_servfail_and_exits_zero);
}

GREATEST_MAIN_DEFS();

int main(int argc, char **argv) {
    GREATEST_MAIN_BEGIN();
    RUN_SUITE(upstream_request);
    RUN_SUITE(relaying);
    RUN_SUITE(upstream_failures);
    RUN_SUITE(concurrency_and_shutdown);
    GREATEST_MAIN_END();
}
