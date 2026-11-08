/* AI-ASSISTED: test helper drafted with an AI assistant. */

/**
 * @file e2e_dns.h
 * @brief Shared helpers of the forwarding end-to-end tests: a running stack (build/mock_upstream +
 *        ./isa-dnsproxy), DNS clients over UDP and TCP that know their own port, and small utilities.
 *
 * Header-only (static functions), included by exactly one test program each.
 */
#ifndef E2E_DNS_H
#define E2E_DNS_H

#include <arpa/inet.h>
#include <ctype.h>
#include <netinet/in.h>
#include <poll.h>
#include <stdbool.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/socket.h>
#include <time.h>
#include <unistd.h>

#include "e2e_common.h"
#include "greatest.h"
#include "test_util.h"

/* ---- time --------------------------------------------------------------------------------------- */

static inline long ed_now_ms(void) {
    struct timespec ts;
    clock_gettime(CLOCK_MONOTONIC, &ts);
    return ts.tv_sec * 1000L + ts.tv_nsec / 1000000L;
}

/* ---- the stack ---------------------------------------------------------------------------------- */

typedef struct {
    int delay_ms;               /**< the upstream's pause before answering */
    int timeout_s;              /**< -w */
    bool mock_up;               /**< false: nothing listens on the upstream port */
    const char *url;            /**< complete -u value; NULL = http://127.0.0.1:<mock port>/dns-query */
    const char *cert;           /**< TLS certificate of the mock (NULL = plain HTTP) */
    const char *key;
    bool insecure;              /**< --insecure */
    bool zone;                  /**< load a zone with router.home.lan */
} StackOptions;

typedef struct {
    E2EProxy mock;
    E2EProxy proxy;
    int port;                   /**< the proxy's port */
    int mock_port;
    char zone_path[64];
} Stack;

static inline enum greatest_test_res ed_start(Stack *st, const StackOptions *opt) {
    char mock_port[16], delay[16], proxy_port[16], timeout[16], url[128];
    const char *args[24];
    size_t n = 0;

    memset(st, 0, sizeof(*st));
    st->mock_port = e2e_free_port();
    snprintf(mock_port, sizeof(mock_port), "%d", st->mock_port);
    snprintf(delay, sizeof(delay), "%d", opt->delay_ms);
    if (opt->mock_up) {
        const char *mock_args[] = {mock_port, delay, opt->cert, opt->key, NULL};
        ASSERT(e2e_spawn(&st->mock, "build/mock_upstream", mock_args));
        ASSERT(e2e_wait_for_text(&st->mock, "mock ready", 5000));
    }
    snprintf(url, sizeof(url), "http://127.0.0.1:%d/dns-query", st->mock_port);

    st->port = e2e_free_port();
    snprintf(proxy_port, sizeof(proxy_port), "%d", st->port);
    snprintf(timeout, sizeof(timeout), "%d", opt->timeout_s > 0 ? opt->timeout_s : 5);
    args[n++] = "-u"; args[n++] = opt->url != NULL ? opt->url : url;
    args[n++] = "-p"; args[n++] = proxy_port;
    args[n++] = "-w"; args[n++] = timeout;
    if (opt->insecure) args[n++] = "--insecure";
    if (opt->zone) {
        ASSERT(e2e_write_temp("$ORIGIN home.lan.\n$TTL 3600\n@ IN SOA ns1 admin 1 7200 3600 1209600 900\n"
                              "router IN A 192.168.1.1\n", st->zone_path));
        args[n++] = "-z"; args[n++] = st->zone_path;
    }
    args[n] = NULL;
    ASSERT(e2e_proxy_start(&st->proxy, args));
    ASSERT(e2e_wait_for_text(&st->proxy, "listening on", 5000));
    return GREATEST_TEST_RES_PASS;
}

static inline void ed_stop(Stack *st) {
    e2e_proxy_stop(&st->proxy);
    if (st->mock.pid > 0) {
        e2e_proxy_stop(&st->mock);
    }
    if (st->zone_path[0] != '\0') {
        unlink(st->zone_path);
    }
}

/** Number of lines of @p text that start with @p prefix. */
static inline int ed_count_lines(const char *text, const char *prefix) {
    int count = 0;
    size_t len = strlen(prefix);
    for (const char *p = text; p != NULL && *p != '\0'; ) {
        if (strncmp(p, prefix, len) == 0) count++;
        p = strchr(p, '\n');
        if (p != NULL) p++;
    }
    return count;
}

/** The hex payload of the LAST line starting with @p tag, decoded into @p out; returns its length or -1. */
static inline ssize_t ed_last_hex(const char *text, const char *tag, uint8_t *out, size_t cap) {
    const char *found = NULL;
    size_t tag_len = strlen(tag);
    for (const char *p = text; p != NULL && *p != '\0'; ) {
        if (strncmp(p, tag, tag_len) == 0 && p[tag_len] == ' ') found = p + tag_len + 1;
        p = strchr(p, '\n');
        if (p != NULL) p++;
    }
    if (found == NULL) return -1;
    size_t n = 0;
    while (isxdigit((unsigned char)found[0]) && isxdigit((unsigned char)found[1]) && n < cap) {
        unsigned value;
        sscanf(found, "%2x", &value);
        out[n++] = (uint8_t)value;
        found += 2;
    }
    return (ssize_t)n;
}

/* ---- clients ------------------------------------------------------------------------------------ */

typedef struct {
    int fd;
    bool tcp;
    int port;                   /**< the client's own port, as the proxy sees (and logs) it */
} Client;

static inline bool ed_client_open(Client *c, bool tcp, int proxy_port) {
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

static inline bool ed_client_send(Client *c, const uint8_t *msg, size_t len) {
    uint8_t frame[2 + 2048];

    if (!c->tcp) {
        return send(c->fd, msg, len, 0) == (ssize_t)len;
    }
    frame[0] = (uint8_t)(len >> 8);
    frame[1] = (uint8_t)(len & 0xFF);
    memcpy(frame + 2, msg, len);
    return write(c->fd, frame, len + 2) == (ssize_t)(len + 2);
}

/** Receive one response. @return its length, 0 if the peer closed (TCP), -1 on timeout. */
static inline ssize_t ed_client_recv(Client *c, uint8_t *out, size_t capacity, int timeout_ms) {
    struct pollfd pfd = {.fd = c->fd, .events = POLLIN};
    if (poll(&pfd, 1, timeout_ms) <= 0) {
        return -1;
    }
    if (!c->tcp) {
        return recv(c->fd, out, capacity, 0);
    }
    uint8_t header[2];
    if (read(c->fd, header, 2) != 2) {
        return 0;
    }
    size_t want = (size_t)((header[0] << 8) | header[1]), got = 0;
    while (got < want && got < capacity) {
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

static inline void ed_client_close(Client *c) {
    if (c->fd >= 0) {
        close(c->fd);
        c->fd = -1;
    }
}

/**
 * One query on a fresh client. @return the response length (or -1), the elapsed time in @p took_ms; the
 * query bytes are left in @p request (length in *request_len) for a comparison.
 */
static inline ssize_t ed_ask(int proxy_port, bool tcp, const char *name, uint16_t qtype, uint16_t id,
                             uint8_t *request, size_t *request_len, uint8_t *response, size_t cap,
                             int timeout_ms, long *took_ms) {
    Client c;
    long start = ed_now_ms();

    if (!ed_client_open(&c, tcp, proxy_port)) {
        return -1;
    }
    *request_len = tu_query(request, name, qtype);
    tu_put16(request, id);
    ssize_t n = ed_client_send(&c, request, *request_len) ? ed_client_recv(&c, response, cap, timeout_ms) : -1;
    if (took_ms != NULL) {
        *took_ms = ed_now_ms() - start;
    }
    ed_client_close(&c);
    return n;
}

#endif
