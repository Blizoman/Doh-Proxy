/* AI-ASSISTED: test cases drafted with an AI assistant. */

/**
 * @file test_e2e_tcp.c
 * @brief The TCP listener of the real proxy (assignment.md, "Listeners" and "Start-up, shutdown, and time
 *        limits"): several queries per connection, pipelining, frames split into segments, the 10 s idle
 *        timeout, slow and vanishing clients, SIGPIPE, and shutdown with open connections.
 *
 * MUST and SHOULD are kept apart: pipelining "in any order" is a SHOULD (RFC 7766), everything else here is
 * a MUST. The proxy runs with a zone (a name with 1 500 A records gives a ~42 kB answer), a blocklist and
 * build/mock_upstream. Segments are kept apart with TCP_NODELAY and short pauses (ed_pause).
 */
#include <signal.h>
#include <sys/socket.h>

#include "e2e_dns.h"

#define T_A 1
#define RCODE_OF(buf) ((buf)[3] & 0x0F)
#define BIG_RECORDS 1500

static char zone_text[80000];

/** The zone of these tests: router.home.lan and big.home.lan (BIG_RECORDS A records, ~42 kB answer). */
static const char *make_zone(void) {
    size_t n = (size_t)snprintf(zone_text, sizeof(zone_text),
        "$ORIGIN home.lan.\n$TTL 3600\n@ IN SOA ns1 admin 1 7200 3600 1209600 900\nrouter IN A 192.168.1.1\n");
    for (int i = 0; i < BIG_RECORDS; i++) {
        n += (size_t)snprintf(zone_text + n, sizeof(zone_text) - n, "big IN A 10.1.%d.%d\n", i / 250, i % 250 + 1);
    }
    return zone_text;
}

/** Start the stack of these tests with an upstream that answers after @p delay_ms. */
static enum greatest_test_res start_stack(Stack *st, int delay_ms) {
    StackOptions opt = {.delay_ms = delay_ms, .timeout_s = 10, .mock_up = true, .zone_text = make_zone(),
                        .blocklist = true};
    return ed_start(st, &opt);
}

/** Send one query as a TCP frame on @p c. */
static bool send_query(Client *c, const char *name, uint16_t id) {
    uint8_t q[512];
    size_t len = tu_query(q, name, T_A);
    tu_put16(q, id);
    return ed_client_send(c, q, len);
}

/** Receive one response and check its ID and RCODE. */
static enum greatest_test_res expect_answer(Client *c, uint16_t id, int rcode) {
    uint8_t resp[70000];
    ssize_t n = ed_client_recv(c, resp, sizeof(resp), 5000);
    ASSERT(n >= 12);
    ASSERT_EQ_FMT((int)id, tu_get16(resp), "%d");
    ASSERT_EQ_FMT(rcode, RCODE_OF(resp), "%d");
    return GREATEST_TEST_RES_PASS;
}

/** Number of log lines of the proxy that mention @p needle. */
static int lines_with(const char *out, const char *needle) {
    int count = 0;
    for (const char *p = out; *p != '\0'; ) {
        const char *end = strchr(p, '\n');
        size_t len = end ? (size_t)(end - p) : strlen(p);
        char line[400];
        snprintf(line, sizeof(line), "%.*s", (int)(len < sizeof(line) - 1 ? len : sizeof(line) - 1), p);
        if (strstr(line, needle) != NULL) count++;
        if (end == NULL) break;
        p = end + 1;
    }
    return count;
}

/* ---- several queries per connection ------------------------------------------------------------------- */

/* "The proxy MUST handle several consecutive queries per connection": a local name, a missing name, a
 * blocked name and a forwarded one one after the other on ONE connection; each answered before the next is
 * sent, and every message has its own log line with the same client port. */
TEST several_queries_on_one_connection_are_answered_in_turn(void) {
    static const struct { const char *name; int rcode; } steps[] = {
        {"router.home.lan", 0}, {"missing.home.lan", 3}, {"www.ads.example.com", 3}, {"fast-1.test", 0},
        {"router.home.lan", 0},
    };
    Stack st;
    Client c;
    char needle[64];

    CHECK_CALL(ed_start(&st, &(StackOptions){.mock_up = true, .zone_text = make_zone(), .blocklist = true}));
    ASSERT(ed_client_open(&c, true, st.port));
    for (size_t i = 0; i < sizeof(steps) / sizeof(steps[0]); i++) {
        ASSERT(send_query(&c, steps[i].name, (uint16_t)(100 + i)));
        CHECK_CALL(expect_answer(&c, (uint16_t)(100 + i), steps[i].rcode));
    }
    ASSERT(e2e_wait_for_lines(&st.proxy, 5, 3000));
    snprintf(needle, sizeof(needle), "127.0.0.1:%d ", c.port);
    ed_client_close(&c);
    ed_stop(&st);
    ASSERT_EQ_FMT(5, lines_with(st.proxy.out, needle), "%d");                  /* one line per message */
    PASS();
}

/* SHOULD (RFC 7766, not a MUST): queries written back to back, the first one forwarded to a slow upstream.
 * Every query must be answered; the ORDER of the answers is not checked. */
TEST pipelined_queries_are_all_answered(void) {
    Stack st;
    Client c;
    uint8_t q[512], frames[5 * 600], resp[1024];
    size_t pos = 0;
    bool seen[5] = {false};
    static const char *const names[5] = {"slow-1.test", "router.home.lan", "missing.home.lan", "www.ads.example.com", "fast-2.test"};

    CHECK_CALL(ed_start(&st, &(StackOptions){.delay_ms = 800, .timeout_s = 10, .mock_up = true,
                                             .zone_text = make_zone(), .blocklist = true}));
    ASSERT(ed_client_open(&c, true, st.port));
    for (int i = 0; i < 5; i++) {
        size_t len = tu_query(q, names[i], T_A);
        tu_put16(q, (uint16_t)(200 + i));
        pos += ed_frame(frames + pos, q, len);
    }
    long start = ed_now_ms();
    ASSERT(ed_write_all(c.fd, frames, pos));                                   /* all five in one write */
    int order[5];
    for (int i = 0; i < 5; i++) {
        ASSERT(ed_client_recv(&c, resp, sizeof(resp), 5000) >= 12);
        int id = tu_get16(resp) - 200;
        ASSERT(id >= 0 && id < 5);
        ASSERT_FALSE(seen[id]);
        seen[id] = true;
        order[i] = id;
    }
    printf("    answered in order %d %d %d %d %d after %ld ms\n", order[0], order[1], order[2], order[3], order[4],
           ed_now_ms() - start);
    ASSERT(ed_now_ms() - start < 4000);
    ed_client_close(&c);
    ed_stop(&st);
    PASS();
}

/* ---- frames split into segments ----------------------------------------------------------------------- */

/* "TCP messages carry the two-byte length prefix": the prefix arrives one byte at a time, the body in pieces,
 * and a frame is cut right after the first prefix byte of the NEXT one. Every message is answered. */
TEST frames_split_into_segments_are_reassembled(void) {
    Stack st;
    Client c;
    uint8_t q[512], f[600], q2[512], f2[600];

    CHECK_CALL(ed_start(&st, &(StackOptions){.mock_up = true, .zone_text = make_zone(), .blocklist = true}));
    ASSERT(ed_client_open(&c, true, st.port));

    /* (a) prefix byte by byte, then the whole body */
    size_t len = tu_query(q, "router.home.lan", T_A);
    tu_put16(q, 301);
    size_t flen = ed_frame(f, q, len);
    ASSERT(ed_write_all(c.fd, f, 1));
    ed_pause(100);
    ASSERT(ed_write_all(c.fd, f + 1, 1));
    ed_pause(100);
    ASSERT(ed_write_all(c.fd, f + 2, flen - 2));
    CHECK_CALL(expect_answer(&c, 301, 0));

    /* (b) prefix and a few octets of the header, then one octet, then the rest */
    tu_put16(q, 302);
    flen = ed_frame(f, q, len);
    ASSERT(ed_write_all(c.fd, f, 2 + 5));
    ed_pause(100);
    ASSERT(ed_write_all(c.fd, f + 7, 1));
    ed_pause(100);
    ASSERT(ed_write_all(c.fd, f + 8, flen - 8));
    CHECK_CALL(expect_answer(&c, 302, 0));

    /* (c) a frame cut in the middle of the question name */
    tu_put16(q, 303);
    flen = ed_frame(f, q, len);
    ASSERT(ed_write_all(c.fd, f, 2 + 12 + 3));
    ed_pause(100);
    ASSERT(ed_write_all(c.fd, f + 2 + 12 + 3, flen - 2 - 12 - 3));
    CHECK_CALL(expect_answer(&c, 303, 0));

    /* (d) frame 1 complete followed by the first prefix byte of frame 2, then the rest of frame 2 */
    size_t len2 = tu_query(q2, "missing.home.lan", T_A);
    tu_put16(q, 304);
    tu_put16(q2, 305);
    flen = ed_frame(f, q, len);
    size_t flen2 = ed_frame(f2, q2, len2);
    memcpy(f + flen, f2, 1);
    ASSERT(ed_write_all(c.fd, f, flen + 1));
    CHECK_CALL(expect_answer(&c, 304, 0));                                     /* answered without waiting */
    ed_pause(100);
    ASSERT(ed_write_all(c.fd, f2 + 1, flen2 - 1));
    CHECK_CALL(expect_answer(&c, 305, 3));

    ed_client_close(&c);
    ed_stop(&st);
    PASS();
}

/* "a client closing mid-message produces no log line": here only ONE octet of the length prefix was sent. */
TEST client_closing_after_one_prefix_byte_produces_no_log_line(void) {
    Stack st;
    Client dead, live;
    uint8_t one = 0x00;

    CHECK_CALL(ed_start(&st, &(StackOptions){.mock_up = true, .zone_text = make_zone()}));
    ASSERT(ed_client_open(&dead, true, st.port));
    ASSERT(ed_write_all(dead.fd, &one, 1));
    ed_client_close(&dead);

    ASSERT(ed_client_open(&live, true, st.port));
    ASSERT(send_query(&live, "router.home.lan", 7));
    CHECK_CALL(expect_answer(&live, 7, 0));
    ed_client_close(&live);
    ASSERT(e2e_wait_for_lines(&st.proxy, 1, 3000));
    ed_stop(&st);
    ASSERT_EQ_FMT(1, ed_count_lines(st.proxy.out, "20"), "%d");               /* only the real query */
    PASS();
}

/* ---- idle connections ---------------------------------------------------------------------------------- */

/* "It MUST close a connection after 10 s of idleness (tolerance +5 s)", and "an idle TCP connection must not
 * stall UDP": connection A never sends anything and is closed after about 10 s; connection B answers a query
 * at 0 s and another at 3 s, so its idle time starts again and it is closed about 10 s after the LAST query.
 * While they wait, UDP and new TCP queries are answered at once. (This test takes about 14 s.) */
TEST idle_connection_is_closed_after_about_ten_seconds(void) {
    Stack st;
    Client a, b, probe;
    uint8_t buf[512];
    size_t len;
    long took;

    CHECK_CALL(start_stack(&st, 0));
    long t0 = ed_now_ms();
    ASSERT(ed_client_open(&a, true, st.port));
    ASSERT(ed_client_open(&b, true, st.port));
    ASSERT(send_query(&b, "router.home.lan", 1));
    CHECK_CALL(expect_answer(&b, 1, 0));

    for (int second = 1; second <= 3; second++) {                                /* UDP and TCP stay fast while idle */
        ed_pause(1000);
        ASSERT(ed_ask(st.port, false, "router.home.lan", T_A, 9, buf, &len, buf, sizeof(buf), 1000, &took) >= 12);
        ASSERT(took < 200);
        ASSERT(ed_client_open(&probe, true, st.port));
        ASSERT(send_query(&probe, "router.home.lan", 10));
        CHECK_CALL(expect_answer(&probe, 10, 0));
        ed_client_close(&probe);
    }
    ASSERT(send_query(&b, "router.home.lan", 2));                                /* activity at ~3 s */
    CHECK_CALL(expect_answer(&b, 2, 0));
    long b_active = ed_now_ms() - t0;

    long a_closed = ed_wait_eof(a.fd, 16000);
    long a_total = ed_now_ms() - t0;
    printf("    idle connection A closed after %ld ms\n", a_total);
    ASSERT(a_closed >= 0);                                                       /* closed at all */
    ASSERT(a_total >= 9000 && a_total <= 15500);                                 /* 10 s, tolerance +5 s */

    long b_closed = ed_wait_eof(b.fd, 12000);
    long b_total = ed_now_ms() - t0;
    printf("    connection B (last query at %ld ms) closed after %ld ms\n", b_active, b_total);
    ASSERT(b_closed >= 0);
    ASSERT(b_total >= b_active + 9000 && b_total <= b_active + 15500);

    ed_client_close(&a);
    ed_client_close(&b);
    ed_stop(&st);
    PASS();
}

/* ---- slow clients ------------------------------------------------------------------------------------------ */

/* "A slow upstream or client MUST NOT delay other messages": one client sends half a frame and then stays
 * silent; other TCP and UDP clients are answered quickly meanwhile, and the slow one is answered when it
 * finally sends the rest. */
TEST client_sending_a_frame_slowly_does_not_delay_others(void) {
    Stack st;
    Client slow, other;
    uint8_t q[512], f[600], buf[512];
    size_t len, qlen;
    long took;

    CHECK_CALL(start_stack(&st, 0));
    ASSERT(ed_client_open(&slow, true, st.port));
    qlen = tu_query(q, "router.home.lan", T_A);
    tu_put16(q, 77);
    size_t flen = ed_frame(f, q, qlen);
    ASSERT(ed_write_all(slow.fd, f, 2 + 6));                                     /* prefix and half a header */

    for (int round = 0; round < 3; round++) {
        ed_pause(300);
        ASSERT(ed_ask(st.port, false, "router.home.lan", T_A, 5, buf, &len, buf, sizeof(buf), 2000, &took) >= 12);
        ASSERT(took < 500);
        ASSERT(ed_client_open(&other, true, st.port));
        long start = ed_now_ms();
        ASSERT(send_query(&other, "router.home.lan", 6));
        CHECK_CALL(expect_answer(&other, 6, 0));
        ASSERT(ed_now_ms() - start < 500);
        ed_client_close(&other);
    }
    ASSERT(ed_write_all(slow.fd, f + 8, flen - 8));
    CHECK_CALL(expect_answer(&slow, 77, 0));
    ed_client_close(&slow);
    ed_stop(&st);
    PASS();
}

/** Open a TCP connection with a tiny receive buffer, so that the proxy's answers cannot be delivered. */
static int open_tiny_reader(int port) {
    int fd = socket(AF_INET, SOCK_STREAM, 0);
    int size = 2048;
    struct sockaddr_in a = {.sin_family = AF_INET, .sin_port = htons((uint16_t)port),
                            .sin_addr.s_addr = htonl(INADDR_LOOPBACK)};
    setsockopt(fd, SOL_SOCKET, SO_RCVBUF, &size, sizeof(size));
    if (fd < 0 || connect(fd, (struct sockaddr *)&a, sizeof(a)) != 0) {
        return -1;
    }
    return fd;
}

/** Pipeline @p count queries for big.home.lan (a ~42 kB answer each) on @p fd. */
static bool pipeline_big_queries(int fd, int count) {
    uint8_t q[512], f[600];
    for (int i = 0; i < count; i++) {
        size_t len = tu_query(q, "big.home.lan", T_A);
        tu_put16(q, (uint16_t)(1000 + i));
        if (!ed_write_all(fd, f, ed_frame(f, q, len))) return false;
    }
    return true;
}

/* "A slow upstream or client MUST NOT delay other messages": a client sends 100 queries for a ~42 kB answer
 * and does not read (a 2 kB receive buffer), so about 4 MB of answers pile up. Other clients are answered
 * within a second meanwhile, and when the slow client reads at last it gets every answer. */
TEST client_that_does_not_read_large_answers_does_not_delay_others(void) {
    enum { QUERIES = 100 };
    Stack st;
    Client other;
    uint8_t buf[512], resp[70000];
    size_t len;
    long took;

    CHECK_CALL(start_stack(&st, 0));
    int slow = open_tiny_reader(st.port);
    ASSERT(slow >= 0);
    ASSERT(pipeline_big_queries(slow, QUERIES));
    ed_pause(500);                                                               /* the proxy is now stuck on its output */

    for (int round = 0; round < 3; round++) {
        ASSERT(ed_ask(st.port, false, "router.home.lan", T_A, 5, buf, &len, buf, sizeof(buf), 3000, &took) >= 12);
        ASSERT(took < 1000);
        ASSERT(ed_client_open(&other, true, st.port));
        long start = ed_now_ms();
        ASSERT(send_query(&other, "router.home.lan", 6));
        CHECK_CALL(expect_answer(&other, 6, 0));
        ASSERT(ed_now_ms() - start < 1000);
        ed_client_close(&other);
    }

    Client reader = {.fd = slow, .tcp = true, .port = 0};                         /* now read everything */
    int delivered = 0;
    for (; delivered < QUERIES; delivered++) {
        ssize_t n = ed_client_recv(&reader, resp, sizeof(resp), 10000);
        if (n < 12 || tu_get16(resp + 6) != BIG_RECORDS) break;
    }
    printf("    the slow reader received %d of %d answers\n", delivered, QUERIES);
    ASSERT_EQ_FMT(QUERIES, delivered, "%d");
    close(slow);
    ed_stop(&st);
    PASS();
}

/* ---- clients that vanish --------------------------------------------------------------------------------------- */

/** Close @p fd with a TCP reset (SO_LINGER 0), the way a crashing client does. */
static void reset_close(int fd) {
    struct linger l = {.l_onoff = 1, .l_linger = 0};
    setsockopt(fd, SOL_SOCKET, SO_LINGER, &l, sizeof(l));
    close(fd);
}

/* "The proxy MUST survive SIGPIPE and clients disconnecting at any moment": TCP and UDP clients leave while
 * their forwarded query is at the slow upstream; the answer then has nowhere to go. The proxy keeps running,
 * the message still has exactly one log line, and the next query is answered. */
TEST client_leaving_during_forwarding_does_not_hurt_the_proxy(void) {
    Stack st;
    Client tcp, udp, next;
    uint8_t q[512];

    CHECK_CALL(start_stack(&st, 1000));
    ASSERT(ed_client_open(&tcp, true, st.port));
    ASSERT(send_query(&tcp, "gone-tcp.test", 1));
    ASSERT(ed_client_open(&udp, false, st.port));
    ASSERT(ed_client_send(&udp, q, tu_query(q, "gone-udp.test", T_A)));
    ASSERT(e2e_wait_for_lines(&st.mock, 4, 5000));                               /* both queries are at the upstream */
    int tcp_port = tcp.port, udp_port = udp.port;
    reset_close(tcp.fd);                                                         /* RST: a write would raise SIGPIPE/EPIPE */
    ed_client_close(&udp);

    ASSERT(e2e_wait_for_lines(&st.proxy, 2, 6000));                              /* the upstream answered, nobody listens */
    ASSERT_FALSE(st.proxy.exited);

    ASSERT(ed_client_open(&next, true, st.port));
    ASSERT(send_query(&next, "router.home.lan", 2));
    CHECK_CALL(expect_answer(&next, 2, 0));                                      /* still working */
    ed_client_close(&next);
    ASSERT(e2e_wait_for_lines(&st.proxy, 3, 3000));
    ed_stop(&st);

    char needle[96];
    snprintf(needle, sizeof(needle), "127.0.0.1:%d gone-tcp.test. A forwarded", tcp_port);
    ASSERT_EQ_FMT(1, lines_with(st.proxy.out, needle), "%d");
    snprintf(needle, sizeof(needle), "127.0.0.1:%d gone-udp.test. A forwarded", udp_port);
    ASSERT_EQ_FMT(1, lines_with(st.proxy.out, needle), "%d");
    ASSERT_EQ_FMT(3, ed_count_lines(st.proxy.out, "20"), "%d");
    PASS();
}

/* "...clients disconnecting at any moment": connections that close or reset right after connecting, after
 * half a frame, and straight after a whole query (so the answer is written into a dead connection). The
 * proxy is still alive and answers a normal query. */
TEST abrupt_disconnects_do_not_kill_the_proxy(void) {
    Stack st;
    Client c;
    uint8_t q[512], f[600];

    CHECK_CALL(start_stack(&st, 0));
    size_t len = tu_query(q, "router.home.lan", T_A);
    size_t flen = ed_frame(f, q, len);
    for (int i = 0; i < 36; i++) {
        ASSERT(ed_client_open(&c, true, st.port));
        switch (i % 6) {
        case 0: ed_client_close(&c); break;                                      /* connect and leave */
        case 1: reset_close(c.fd); break;                                        /* connect and reset */
        case 2: ed_write_all(c.fd, f, 2 + 5); reset_close(c.fd); break;          /* half a frame, reset */
        case 3: ed_write_all(c.fd, f, flen); reset_close(c.fd); break;           /* whole query, reset at once */
        case 4: ed_write_all(c.fd, f, flen); ed_client_close(&c); break;        /* whole query, close at once */
        default: pipeline_big_queries(c.fd, 4); ed_client_close(&c); break;     /* several large answers, then close: the
                                                                                    second write into the dead socket is
                                                                                    the one that raises SIGPIPE */
        }
    }
    ed_pause(300);
    ASSERT_FALSE(st.proxy.exited);

    ASSERT(ed_client_open(&c, true, st.port));
    ASSERT(send_query(&c, "router.home.lan", 99));
    CHECK_CALL(expect_answer(&c, 99, 0));
    ed_client_close(&c);
    ed_stop(&st);
    PASS();
}

/* ---- shutdown -------------------------------------------------------------------------------------------------------- */

/* "SIGINT or SIGTERM MUST stop accepting messages, answer in-flight queries SERVFAIL, log them, and exit 0
 * within 2 s", with the connections of every kind open: two idle, one with half a frame, two forwarded queries
 * waiting for the upstream, and one client that does not read a pile of large answers. The in-flight clients
 * get SERVFAIL, every connection ends, and the exit status is 0 within 2 s. */
TEST shutdown_with_open_tcp_connections_and_pending_answers(void) {
    Stack st;
    Client idle1, idle2, half, wait1, wait2;
    uint8_t q[512], f[600], resp[1024];
    int code = -1;

    CHECK_CALL(start_stack(&st, 4000));
    ASSERT(ed_client_open(&idle1, true, st.port));
    ASSERT(ed_client_open(&idle2, true, st.port));
    ASSERT(ed_client_open(&half, true, st.port));
    size_t len = tu_query(q, "router.home.lan", T_A);
    size_t flen = ed_frame(f, q, len);
    ASSERT(ed_write_all(half.fd, f, 2 + 4));
    ASSERT(ed_client_open(&wait1, true, st.port));
    ASSERT(send_query(&wait1, "inflight-1.test", 11));
    ASSERT(ed_client_open(&wait2, true, st.port));
    ASSERT(send_query(&wait2, "inflight-2.test", 12));
    int slow = open_tiny_reader(st.port);
    ASSERT(slow >= 0);
    ASSERT(pipeline_big_queries(slow, 100));
    ASSERT(e2e_wait_for_lines(&st.mock, 4, 5000));                               /* both forwarded queries reached the upstream */
    (void)flen;

    long start = ed_now_ms();
    kill(st.proxy.pid, SIGTERM);
    ASSERT(ed_client_recv(&wait1, resp, sizeof(resp), 3000) >= 12);
    ASSERT_EQ_FMT(2, RCODE_OF(resp), "%d");
    ASSERT(ed_client_recv(&wait2, resp, sizeof(resp), 3000) >= 12);
    ASSERT_EQ_FMT(2, RCODE_OF(resp), "%d");
    ASSERT(e2e_wait_exit(&st.proxy, 3000, &code));
    long took = ed_now_ms() - start;
    printf("    exit %d after %ld ms\n", code, took);
    ASSERT_EQ_FMT(0, code, "%d");
    ASSERT(took < 2000);

    ASSERT(ed_wait_eof(idle1.fd, 1000) >= 0);                                    /* nothing is left hanging */
    ASSERT(ed_wait_eof(idle2.fd, 1000) >= 0);
    ASSERT(ed_wait_eof(half.fd, 1000) >= 0);

    ed_stop(&st);
    ASSERT_EQ_FMT(1, lines_with(st.proxy.out, "inflight-1.test. A forwarded SERVFAIL"), "%d");
    ASSERT_EQ_FMT(1, lines_with(st.proxy.out, "inflight-2.test. A forwarded SERVFAIL"), "%d");
    close(slow);
    ed_client_close(&idle1);
    ed_client_close(&idle2);
    ed_client_close(&half);
    ed_client_close(&wait1);
    ed_client_close(&wait2);
    PASS();
}

SUITE(per_connection) {
    RUN_TEST(several_queries_on_one_connection_are_answered_in_turn);
    RUN_TEST(pipelined_queries_are_all_answered);
    RUN_TEST(frames_split_into_segments_are_reassembled);
    RUN_TEST(client_closing_after_one_prefix_byte_produces_no_log_line);
}

SUITE(slow_and_vanishing_clients) {
    RUN_TEST(client_sending_a_frame_slowly_does_not_delay_others);
    RUN_TEST(client_that_does_not_read_large_answers_does_not_delay_others);
    RUN_TEST(client_leaving_during_forwarding_does_not_hurt_the_proxy);
    RUN_TEST(abrupt_disconnects_do_not_kill_the_proxy);
}

SUITE(idle_and_shutdown) {
    RUN_TEST(idle_connection_is_closed_after_about_ten_seconds);
    RUN_TEST(shutdown_with_open_tcp_connections_and_pending_answers);
}

GREATEST_MAIN_DEFS();

int main(int argc, char **argv) {
    GREATEST_MAIN_BEGIN();
    RUN_SUITE(per_connection);
    RUN_SUITE(slow_and_vanishing_clients);
    RUN_SUITE(idle_and_shutdown);
    GREATEST_MAIN_END();
}
