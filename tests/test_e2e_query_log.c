/* AI-ASSISTED: test cases drafted with an AI assistant. */

/**
 * @file test_e2e_query_log.c
 * @brief The query log of the REAL proxy on stdout (assignment.md, "Query log"): one line per message,
 *        exact format, only log lines on stdout, parsed/unparsed question for invalid and dropped
 *        messages, concurrent clients, and the real QTYPE/RCODE of forwarded answers.
 *
 * The formatting functions have unit tests (test_logger.c); here the whole path is exercised: client ->
 * proxy -> log. The proxy runs with a zone, a blocklist and build/mock_upstream. The expected log is a
 * multiset of `<client> <qname> <qtype> <verdict> <rcode>` (the timestamp is cut off), compared without
 * regard to order, as the assignment says: "match lines as a multiset ... never by position".
 */
#include <arpa/inet.h>
#include <netinet/in.h>
#include <poll.h>
#include <regex.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/socket.h>
#include <unistd.h>

#include "greatest.h"
#include "e2e_common.h"
#include "test_util.h"

#define T_A 1
#define T_AAAA 28
#define T_CAA 257
#define T_AXFR 252

#define MAX_LINES 128
#define LINE_MAX_LEN 200

static const char *ZONE =
    "$ORIGIN home.lan.\n$TTL 3600\n"
    "@ IN SOA ns1 admin 1 7200 3600 1209600 900\n"
    "router IN A 192.168.1.1\n"
    "note IN TXT \"unsupported type: a warning on stderr\"\n";

static const char *BLOCKLIST = "ads.example.com\n";

/* The validation expression of assignment.md, converted to POSIX ERE (the same as in test_logger.c). */
static const char *LOG_REGEX =
    "^[0-9]{4}-[0-9]{2}-[0-9]{2}T[0-9]{2}:[0-9]{2}:[0-9]{2}(Z|[+-][0-9]{2}:[0-9]{2}) "
    "(([0-9]{1,3}\\.){3}[0-9]{1,3}|\\[[0-9a-f:]+\\]):[0-9]{1,5} "
    "(-|\\.|(([^[:space:]A-Z\\\\.;()@$\"]|\\\\[0-9]{3}|\\\\[.;()@$\"\\\\])+\\.)+) "
    "(-|[A-Z][A-Z0-9-]*|TYPE[0-9]+) (local|blocked|forwarded|invalid|dropped) (-|[A-Z]+|RCODE[0-9]+)$";

/* ---- the running stack ------------------------------------------------------------------------ */

typedef struct {
    E2EProxy mock;
    E2EProxy proxy;
    int port;
    char zone_path[64];
    char block_path[64];
} Stack;

/** Start mock upstream (answering after @p delay_ms) and the proxy; @p upstream_up false = nothing listens. */
static enum greatest_test_res stack_start(Stack *st, int delay_ms, bool upstream_up) {
    char mock_port[16], delay[16], proxy_port[16], url[96];

    memset(st, 0, sizeof(*st));
    int up = e2e_free_port();
    snprintf(mock_port, sizeof(mock_port), "%d", up);
    snprintf(delay, sizeof(delay), "%d", delay_ms);
    if (upstream_up) {
        const char *mock_args[] = {mock_port, delay, NULL};
        ASSERT(e2e_spawn(&st->mock, "build/mock_upstream", mock_args));
        ASSERT(e2e_wait_for_text(&st->mock, "mock ready", 5000));
    }
    snprintf(url, sizeof(url), "http://127.0.0.1:%d/dns-query", upstream_up ? up : 1);

    ASSERT(e2e_write_temp(ZONE, st->zone_path));
    ASSERT(e2e_write_temp(BLOCKLIST, st->block_path));
    st->port = e2e_free_port();
    snprintf(proxy_port, sizeof(proxy_port), "%d", st->port);
    const char *args[] = {"-u", url, "-p", proxy_port, "-z", st->zone_path, "-b", st->block_path,
                          "-w", "5", NULL};
    ASSERT(e2e_proxy_start(&st->proxy, args));
    ASSERT(e2e_wait_for_text(&st->proxy, "listening on", 5000));
    return GREATEST_TEST_RES_PASS;
}

static void stack_stop(Stack *st) {
    e2e_proxy_stop(&st->proxy);
    if (st->mock.pid > 0) {
        e2e_proxy_stop(&st->mock);
    }
    unlink(st->zone_path);
    unlink(st->block_path);
}

/* ---- clients ------------------------------------------------------------------------------------- */

typedef struct {
    int fd;
    bool tcp;
    int port;                   /**< the client's own port, as the proxy sees (and logs) it */
} Client;

static bool client_open(Client *c, bool tcp, int proxy_port) {
    struct sockaddr_in addr = {.sin_family = AF_INET, .sin_port = htons((uint16_t)proxy_port),
                               .sin_addr.s_addr = htonl(INADDR_LOOPBACK)};
    struct sockaddr_in local;
    socklen_t len = sizeof(local);

    c->tcp = tcp;
    c->fd = socket(AF_INET, tcp ? SOCK_STREAM : SOCK_DGRAM, 0);
    if (c->fd < 0 || connect(c->fd, (struct sockaddr *)&addr, sizeof(addr)) != 0 ||
        getsockname(c->fd, (struct sockaddr *)&local, &len) != 0) {
        return false;
    }
    c->port = ntohs(local.sin_port);
    return true;
}

static bool client_send(Client *c, const uint8_t *msg, size_t len) {
    uint8_t frame[2 + 1024];

    if (!c->tcp) {
        return send(c->fd, msg, len, 0) == (ssize_t)len;
    }
    frame[0] = (uint8_t)(len >> 8);
    frame[1] = (uint8_t)(len & 0xFF);
    memcpy(frame + 2, msg, len);
    return write(c->fd, frame, len + 2) == (ssize_t)(len + 2);
}

/** Receive one response. @return its length, 0 if the peer closed (TCP), -1 on timeout. */
static ssize_t client_recv(Client *c, uint8_t *out, size_t capacity, int timeout_ms) {
    struct pollfd pfd = {.fd = c->fd, .events = POLLIN};
    if (poll(&pfd, 1, timeout_ms) <= 0) {
        return -1;
    }
    if (!c->tcp) {
        return recv(c->fd, out, capacity, 0);
    }
    uint8_t header[2];
    ssize_t n = read(c->fd, header, 2);
    if (n <= 0) {
        return 0;
    }
    if (n == 1 && read(c->fd, header + 1, 1) != 1) {
        return -1;
    }
    size_t want = (size_t)((header[0] << 8) | header[1]), got = 0;
    while (got < want && got < capacity) {
        pfd.events = POLLIN;
        if (poll(&pfd, 1, timeout_ms) <= 0) {
            return -1;
        }
        ssize_t r = read(c->fd, out + got, want - got);
        if (r <= 0) {
            return -1;
        }
        got += (size_t)r;
    }
    return (ssize_t)got;
}

static void client_close(Client *c) {
    if (c->fd >= 0) {
        close(c->fd);
    }
}

/* ---- expected log (multiset) --------------------------------------------------------------------- */

typedef struct {
    char line[MAX_LINES][LINE_MAX_LEN];
    int count;
} LogSet;

static void expect(LogSet *set, const Client *c, const char *qname, const char *qtype,
                   const char *verdict, const char *rcode) {
    snprintf(set->line[set->count++], LINE_MAX_LEN, "127.0.0.1:%d %s %s %s %s", c->port, qname, qtype,
             verdict, rcode);
}

static int compare_text(const void *a, const void *b) {
    return strcmp((const char *)a, (const char *)b);
}

/**
 * The stdout of the (stopped) proxy must consist of exactly the expected lines: every line matches the
 * assignment's regex, has six fields and ends with \n, none is lost, duplicated or glued to another.
 */
static enum greatest_test_res check_log(const char *out, LogSet *expected) {
    LogSet actual = {.count = 0};
    regex_t re;
    const char *p = out;

    ASSERT_EQ(0, regcomp(&re, LOG_REGEX, REG_EXTENDED | REG_NOSUB));
    while (*p != '\0') {
        const char *end = strchr(p, '\n');
        if (end == NULL) {
            regfree(&re);
            FAILm("stdout does not end with a newline");
        }
        size_t len = (size_t)(end - p);
        char one[LINE_MAX_LEN * 2];
        if (len >= sizeof(one)) {
            regfree(&re);
            FAILm("a log line is too long");
        }
        memcpy(one, p, len);
        one[len] = '\0';
        if (regexec(&re, one, 0, NULL, 0) != 0) {
            printf("    bad line: [%s]\n", one);
            regfree(&re);
            FAILm("a stdout line does not match the assignment regex");
        }
        int spaces = 0;
        for (size_t i = 0; i < len; i++) {
            spaces += one[i] == ' ';
        }
        if (spaces != 5) {
            regfree(&re);
            FAILm("a log line does not have exactly six fields");
        }
        if (actual.count >= MAX_LINES) {
            regfree(&re);
            FAILm("too many log lines");
        }
        const char *after_time = strchr(one, ' ') + 1;                /* cut the timestamp off */
        snprintf(actual.line[actual.count++], LINE_MAX_LEN, "%s", after_time);
        p = end + 1;
    }
    regfree(&re);

    qsort(actual.line, (size_t)actual.count, LINE_MAX_LEN, compare_text);
    qsort(expected->line, (size_t)expected->count, LINE_MAX_LEN, compare_text);
    if (actual.count != expected->count || memcmp(actual.line, expected->line, (size_t)actual.count * LINE_MAX_LEN) != 0) {
        printf("    expected %d lines, proxy logged %d\n", expected->count, actual.count);
        for (int i = 0; i < expected->count; i++) printf("    expected: %s\n", expected->line[i]);
        for (int i = 0; i < actual.count; i++) printf("    actual:   %s\n", actual.line[i]);
        FAILm("the log is not the expected multiset of lines");
    }
    return GREATEST_TEST_RES_PASS;
}

/* ---- message builders ------------------------------------------------------------------------------ */

static size_t query(uint8_t *buf, const char *name, uint16_t qtype) {
    return tu_query(buf, name, qtype);
}

/* ---- 1. one line per message: every verdict, UDP and TCP --------------------------------------------- */

/* Send every kind of message over one transport; remember what the log must say about it. */
static enum greatest_test_res send_all_kinds(Stack *st, bool tcp, LogSet *log) {
    uint8_t buf[1024], resp[2048];
    Client c;
    size_t len;
    ssize_t got;

#define OPEN() ASSERT(client_open(&c, tcp, st->port))
#define SEND(n) ASSERT(client_send(&c, buf, (n)))
#define ANSWERED() do { got = client_recv(&c, resp, sizeof(resp), 5000); ASSERT(got >= 12); } while (0)

    OPEN(); len = query(buf, "router.home.lan", T_A); SEND(len); ANSWERED();
    expect(log, &c, "router.home.lan.", "A", "local", "NOERROR"); client_close(&c);

    OPEN(); len = query(buf, "printer.home.lan", T_A); SEND(len); ANSWERED();
    expect(log, &c, "printer.home.lan.", "A", "local", "NXDOMAIN"); client_close(&c);

    OPEN(); len = query(buf, "WWW.Ads.Example.COM", T_AAAA); SEND(len); ANSWERED();
    expect(log, &c, "www.ads.example.com.", "AAAA", "blocked", "NXDOMAIN"); client_close(&c);

    OPEN(); len = query(buf, "www.fit.vut.cz", T_A); SEND(len); ANSWERED();
    expect(log, &c, "www.fit.vut.cz.", "A", "forwarded", "NOERROR"); client_close(&c);

    /* invalid, question PARSED (steps 3-4 passed): name and type are logged */
    OPEN(); len = query(buf, "example.com", T_A); tu_put16(buf + len - 2, 3); SEND(len); ANSWERED();   /* CH */
    expect(log, &c, "example.com.", "A", "invalid", "NOTIMP"); client_close(&c);

    OPEN(); len = query(buf, "example.com", T_AXFR); SEND(len); ANSWERED();
    expect(log, &c, "example.com.", "AXFR", "invalid", "REFUSED"); client_close(&c);

    OPEN(); len = tu_add_opt(buf, tu_add_opt(buf, query(buf, "example.com", T_A), 1232), 1232); SEND(len); ANSWERED();
    expect(log, &c, "example.com.", "A", "invalid", "FORMERR"); client_close(&c);                     /* two OPT: step 6 */

    /* invalid, question NOT parsed (step 3 or 4 failed, or step 5): "- -" */
    OPEN(); len = query(buf, "example.com", T_A); tu_put16(buf + 2, 5 << 11); SEND(len); ANSWERED();     /* OPCODE 5: step 3 */
    expect(log, &c, "-", "-", "invalid", "NOTIMP"); client_close(&c);

    OPEN(); len = query(buf, "example.com", T_A); tu_put16(buf + 4, 0); SEND(len); ANSWERED();          /* QDCOUNT 0: step 4 */
    expect(log, &c, "-", "-", "invalid", "FORMERR"); client_close(&c);

    OPEN();
    {   /* a label length of 64: the question does not parse (step 5) */
        uint8_t wire[80];
        memset(wire, 'a', sizeof(wire));
        wire[0] = 64;
        wire[65] = 0;
        len = tu_query_wire(buf, 0x1234, TU_FLAG_RD, wire, 66, T_A, 1);
    }
    SEND(len); ANSWERED();
    expect(log, &c, "-", "-", "invalid", "FORMERR"); client_close(&c);

    /* dropped (steps 1-2): never a question, never an RCODE */
    OPEN(); memset(buf, 0, 5); SEND(5);                                                                  /* shorter than 12 */
    if (tcp) { ASSERT_EQ_FMT((ssize_t)0, client_recv(&c, resp, sizeof(resp), 5000), "%zd"); }          /* connection closed */
    expect(log, &c, "-", "-", "dropped", "-"); client_close(&c);

    OPEN(); len = query(buf, "example.com", T_A); tu_put16(buf + 2, 0x8000 | TU_FLAG_RD); SEND(len);    /* QR = 1 */
    if (tcp) { ASSERT_EQ_FMT((ssize_t)0, client_recv(&c, resp, sizeof(resp), 5000), "%zd"); }
    expect(log, &c, "-", "-", "dropped", "-"); client_close(&c);
    if (!tcp) {                                                           /* UDP: nothing comes back */
        OPEN(); memset(buf, 0, 5); SEND(5);
        ASSERT_EQ_FMT((ssize_t)-1, client_recv(&c, resp, sizeof(resp), 300), "%zd");
        expect(log, &c, "-", "-", "dropped", "-"); client_close(&c);
    }
#undef OPEN
#undef SEND
#undef ANSWERED
    return GREATEST_TEST_RES_PASS;
}

/* "Each received message MUST produce exactly one line on stdout": 5 verdicts x UDP and TCP, nothing lost
 * and nothing doubled; qname/qtype are "-" only if the question was not parsed; dropped has RCODE "-". */
TEST one_line_per_message_for_every_verdict_over_udp_and_tcp(void) {
    Stack st;
    static LogSet log;
    log.count = 0;

    CHECK_CALL(stack_start(&st, 0, true));
    CHECK_CALL(send_all_kinds(&st, false, &log));
    CHECK_CALL(send_all_kinds(&st, true, &log));
    ASSERT(e2e_wait_for_lines(&st.proxy, log.count, 5000));
    stack_stop(&st);                                 /* nothing may arrive later: count after the stop */
    CHECK_CALL(check_log(st.proxy.out, &log));
    PASS();
}

/* ---- 2. stdout carries only the log ------------------------------------------------------------------- */

/* "Nothing else goes to stdout": after start-up and a warning from the zone, stdout is still empty and
 * the diagnostics are on stderr; one message later stdout holds exactly its log line. */
TEST diagnostics_stay_on_stderr_and_stdout_holds_only_log_lines(void) {
    Stack st;
    LogSet log = {.count = 0};
    uint8_t buf[512], resp[512];
    Client c;

    CHECK_CALL(stack_start(&st, 0, true));
    ASSERT(e2e_wait_for_text(&st.proxy, "Warning: Unsupported RR type", 2000));
    ASSERT_EQ_FMT((size_t)0, st.proxy.out_len, "%zu");                         /* empty until the first message */
    ASSERT(strstr(st.proxy.err, "listening on") != NULL);

    ASSERT(client_open(&c, false, st.port));
    ASSERT(client_send(&c, buf, query(buf, "router.home.lan", T_A)));
    ASSERT(client_recv(&c, resp, sizeof(resp), 5000) >= 12);
    expect(&log, &c, "router.home.lan.", "A", "local", "NOERROR");
    client_close(&c);
    ASSERT(e2e_wait_for_lines(&st.proxy, 1, 5000));
    stack_stop(&st);

    CHECK_CALL(check_log(st.proxy.out, &log));                                   /* regex + only that line */
    ASSERT_EQ(NULL, strstr(st.proxy.out, "listening"));
    ASSERT_EQ(NULL, strstr(st.proxy.out, "Warning"));
    ASSERT_EQ(NULL, strstr(st.proxy.err, "router.home.lan."));                  /* the log is not on stderr */
    PASS();
}

/* "a client closing mid-message produces no log line": a half frame and a close, then a real query. */
TEST client_closing_mid_message_produces_no_log_line(void) {
    Stack st;
    LogSet log = {.count = 0};
    uint8_t buf[512], resp[512], half[2 + 5] = {0, 40, 1, 2, 3, 4, 5};
    Client dead, live;

    CHECK_CALL(stack_start(&st, 0, true));
    ASSERT(client_open(&dead, true, st.port));
    ASSERT_EQ_FMT((ssize_t)sizeof(half), write(dead.fd, half, sizeof(half)), "%zd");   /* says 40 bytes, sends 5 */
    client_close(&dead);

    ASSERT(client_open(&live, true, st.port));
    ASSERT(client_send(&live, buf, query(buf, "router.home.lan", T_A)));
    ASSERT(client_recv(&live, resp, sizeof(resp), 5000) >= 12);
    expect(&log, &live, "router.home.lan.", "A", "local", "NOERROR");
    client_close(&live);
    ASSERT(e2e_wait_for_lines(&st.proxy, 1, 5000));
    stack_stop(&st);
    CHECK_CALL(check_log(st.proxy.out, &log));                                   /* exactly one line */
    PASS();
}

/* ---- 3. concurrent clients ----------------------------------------------------------------------------- */

/* Slow forwarded queries (UDP and TCP) in flight together with fast local and blocked ones: every message
 * has exactly one whole line, none is lost or mixed with another, and the order is not looked at. */
TEST concurrent_slow_and_fast_messages_are_all_logged_once(void) {
    enum { SLOW = 4, FAST = 6, TOTAL = 2 * SLOW + 2 * FAST };
    Stack st;
    static LogSet log;
    static Client clients[TOTAL];
    uint8_t buf[512], resp[1024];
    char name[64], expected_name[64];
    int n = 0;
    log.count = 0;

    CHECK_CALL(stack_start(&st, 800, true));                                      /* upstream answers after 0.8 s */

    for (int i = 0; i < SLOW; i++) {                                              /* slow: UDP and TCP */
        snprintf(name, sizeof(name), "slow%d.example.net", i);
        snprintf(expected_name, sizeof(expected_name), "slow%d.example.net.", i);
        ASSERT(client_open(&clients[n], false, st.port));
        ASSERT(client_send(&clients[n], buf, query(buf, name, T_A)));
        expect(&log, &clients[n++], expected_name, "A", "forwarded", "NOERROR");
        ASSERT(client_open(&clients[n], true, st.port));
        ASSERT(client_send(&clients[n], buf, query(buf, name, T_AAAA)));
        expect(&log, &clients[n++], expected_name, "AAAA", "forwarded", "NOERROR");
    }
    for (int i = 0; i < FAST; i++) {                                              /* fast: local UDP, blocked TCP */
        ASSERT(client_open(&clients[n], false, st.port));
        ASSERT(client_send(&clients[n], buf, query(buf, i % 2 ? "router.home.lan" : "missing.home.lan", T_A)));
        expect(&log, &clients[n++], i % 2 ? "router.home.lan." : "missing.home.lan.", "A", "local",
               i % 2 ? "NOERROR" : "NXDOMAIN");
        ASSERT(client_open(&clients[n], true, st.port));
        snprintf(name, sizeof(name), "h%d.ads.example.com", i);
        snprintf(expected_name, sizeof(expected_name), "h%d.ads.example.com.", i);
        ASSERT(client_send(&clients[n], buf, query(buf, name, T_A)));
        expect(&log, &clients[n++], expected_name, "A", "blocked", "NXDOMAIN");
    }
    for (int i = 0; i < TOTAL; i++) {
        ASSERT(client_recv(&clients[i], resp, sizeof(resp), 8000) >= 12);
    }
    ASSERT(e2e_wait_for_lines(&st.proxy, TOTAL, 8000));
    for (int i = 0; i < TOTAL; i++) client_close(&clients[i]);
    stack_stop(&st);
    CHECK_CALL(check_log(st.proxy.out, &log));
    PASS();
}

/* ---- 4. the real QTYPE and RCODE of forwarded answers ------------------------------------------------------ */

typedef struct {
    const char *name;
    uint16_t qtype;
    const char *type_text;
    int rcode;
    const char *rcode_text;
} Forwarded;

/* The log shows the RCODE of the response the client really got (relayed unchanged from the upstream),
 * a registered QTYPE by its mnemonic and an unregistered one as TYPE<n>. */
TEST forwarded_answers_are_logged_with_real_qtype_and_rcode(void) {
    static const Forwarded cases[] = {
        {"example.net", T_CAA, "CAA", 0, "NOERROR"},               /* registered type, not in the short tables */
        {"example.net", 65000, "TYPE65000", 0, "NOERROR"},         /* unassigned type */
        {"rc3-x.example.net", T_A, "A", 3, "NXDOMAIN"},
        {"rc5-x.example.net", T_A, "A", 5, "REFUSED"},
        {"rc7-x.example.net", T_A, "A", 7, "YXRRSET"},
        {"rc12-x.example.net", T_A, "A", 12, "RCODE12"},
        {"rc2-x.example.net", T_A, "A", 2, "SERVFAIL"},            /* the upstream's own SERVFAIL is relayed */
    };
    Stack st;
    LogSet log = {.count = 0};
    Client c;
    uint8_t buf[512], resp[1024];
    char dotted[64];

    CHECK_CALL(stack_start(&st, 0, true));
    for (size_t i = 0; i < sizeof(cases) / sizeof(cases[0]); i++) {
        ASSERT(client_open(&c, i % 2 == 1, st.port));
        ASSERT(client_send(&c, buf, query(buf, cases[i].name, cases[i].qtype)));
        ASSERT(client_recv(&c, resp, sizeof(resp), 5000) >= 12);
        ASSERT_EQ_FMT(cases[i].rcode, resp[3] & 0x0F, "%d");       /* what the client received */
        snprintf(dotted, sizeof(dotted), "%s.", cases[i].name);
        expect(&log, &c, dotted, cases[i].type_text, "forwarded", cases[i].rcode_text);
        client_close(&c);
    }
    ASSERT(e2e_wait_for_lines(&st.proxy, log.count, 5000));
    stack_stop(&st);
    CHECK_CALL(check_log(st.proxy.out, &log));
    PASS();
}

/* A forwarded query that fails (the upstream is not reachable) is answered and logged as SERVFAIL, not
 * as a successful forward. */
TEST failed_forward_is_logged_as_forwarded_servfail(void) {
    Stack st;
    LogSet log = {.count = 0};
    Client c;
    uint8_t buf[512], resp[1024];

    CHECK_CALL(stack_start(&st, 0, false));
    for (int tcp = 0; tcp < 2; tcp++) {
        ASSERT(client_open(&c, tcp, st.port));
        ASSERT(client_send(&c, buf, query(buf, "www.fit.vut.cz", T_A)));
        ASSERT(client_recv(&c, resp, sizeof(resp), 8000) >= 12);
        ASSERT_EQ_FMT(2, resp[3] & 0x0F, "%d");
        expect(&log, &c, "www.fit.vut.cz.", "A", "forwarded", "SERVFAIL");
        client_close(&c);
    }
    ASSERT(e2e_wait_for_lines(&st.proxy, log.count, 5000));
    stack_stop(&st);
    CHECK_CALL(check_log(st.proxy.out, &log));
    PASS();
}

SUITE(query_log) {
    RUN_TEST(one_line_per_message_for_every_verdict_over_udp_and_tcp);
    RUN_TEST(diagnostics_stay_on_stderr_and_stdout_holds_only_log_lines);
    RUN_TEST(client_closing_mid_message_produces_no_log_line);
    RUN_TEST(concurrent_slow_and_fast_messages_are_all_logged_once);
    RUN_TEST(forwarded_answers_are_logged_with_real_qtype_and_rcode);
    RUN_TEST(failed_forward_is_logged_as_forwarded_servfail);
}

GREATEST_MAIN_DEFS();

int main(int argc, char **argv) {
    GREATEST_MAIN_BEGIN();
    RUN_SUITE(query_log);
    GREATEST_MAIN_END();
}
