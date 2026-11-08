/* AI-ASSISTED: test helper drafted with an AI assistant. */

/**
 * @file mock_upstream.c
 * @brief A tiny DoH upstream for the end-to-end tests (NOT part of the proxy).
 *
 * Usage: mock_upstream PORT [DELAY_MS [CERT.pem KEY.pem]]
 * With CERT/KEY it speaks TLS (HTTP/1.1 only, no ALPN), otherwise plain HTTP/1.1.
 * It accepts POST requests carrying a DNS query and writes to stdout, for every HTTP request,
 *   HTTP <method> <path>
 * and for every query
 *   REQ <qname> <qtype> id=<id>
 * BEFORE it answers (a test that has the answer can count the requests the upstream saw), and
 * answers every query with one A record (192.0.2.1) after DELAY_MS milliseconds.
 *
 * The FIRST LABEL of the queried name selects a behaviour:
 *   rc<N>...        RCODE N, no record            fast...      no delay
 *   http<CODE>...   an HTTP error status (301 adds a Location header), empty body
 *   garbage...      200 with a body that is not DNS    short...    200 with a 5-octet body
 *   wrongname...    the question in the answer has another name
 *   wrongtype...    ... another QTYPE              wrongclass...   ... another QCLASS
 *   noqr...         the answer has QR = 0          qd0...       the answer has QDCOUNT = 0
 *   opt...          an answer with an OPT (version 0, 4096, one option), the AD flag and an A record
 *   big...          an answer of ~660 octets (40 A records)
 * If the SECOND label is "chk", more is logged for that request (all hex starts after the 2-octet ID):
 *   HDR <method> <path> <http-version> ct=<Content-Type> accept=<Accept>
 *   BODY <hex of the query>          RESP <hex of the answer>
 */
#define _GNU_SOURCE
#include <arpa/inet.h>
#include <openssl/err.h>
#include <openssl/ssl.h>
#include <signal.h>
#include <stdbool.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <strings.h>
#include <sys/socket.h>
#include <time.h>
#include <unistd.h>

#define MAX_REQUEST 70000

typedef struct {
    int fd;
    SSL *ssl;
} Conn;

static ssize_t conn_read(Conn *c, void *buf, size_t n) {
    return c->ssl != NULL ? SSL_read(c->ssl, buf, (int)n) : read(c->fd, buf, n);
}

static bool conn_write(Conn *c, const void *buf, size_t n) {
    return (c->ssl != NULL ? SSL_write(c->ssl, buf, (int)n) : write(c->fd, buf, n)) == (ssize_t)n;
}

static void put_line(const char *text) {
    if (write(STDOUT_FILENO, text, strlen(text)) < 0) {
        /* nothing to do */
    }
}

/** Copy the first two labels of the query name (lowercased) into @p first and @p second. */
static void labels_of(const unsigned char *dns, size_t len, char *first, char *second, size_t cap) {
    size_t pos = 12;
    first[0] = second[0] = '\0';
    for (int which = 0; which < 2 && pos < len && dns[pos] != 0; which++) {
        size_t l = dns[pos++];
        char *dst = which == 0 ? first : second;
        size_t n = l < cap - 1 ? l : cap - 1;
        for (size_t i = 0; i < n && pos + i < len; i++) {
            char c = (char)dns[pos + i];
            dst[i] = (c >= 'A' && c <= 'Z') ? (char)(c + 32) : c;
        }
        dst[n] = '\0';
        pos += l;
    }
}

static void log_request(const unsigned char *dns, size_t len) {
    char name[256] = "";
    size_t pos = 12, out = 0;

    while (pos < len && dns[pos] != 0 && out + 64 < sizeof(name)) {
        size_t l = dns[pos++];
        for (size_t i = 0; i < l && pos < len; i++) {
            char c = (char)dns[pos++];
            name[out++] = (c >= 'A' && c <= 'Z') ? (char)(c + 32) : c;
        }
        name[out++] = '.';
    }
    unsigned qtype = (pos + 2 < len) ? (unsigned)((dns[pos + 1] << 8) | dns[pos + 2]) : 0;
    char line[400];
    snprintf(line, sizeof(line), "REQ %s %u id=%u\n", name[0] ? name : ".", qtype,
             (unsigned)((dns[0] << 8) | dns[1]));
    put_line(line);
}

static void log_hex(const char *tag, const unsigned char *data, size_t len) {
    static char text[2 * MAX_REQUEST + 32];
    size_t pos = (size_t)snprintf(text, sizeof(text), "%s ", tag);
    for (size_t i = 2; i < len; i++) {                  /* skip the ID */
        pos += (size_t)snprintf(text + pos, sizeof(text) - pos, "%02x", data[i]);
    }
    text[pos++] = '\n';
    text[pos] = '\0';
    put_line(text);
}

static void send_http(Conn *c, int status, const char *extra, const unsigned char *body, size_t len) {
    char head[400];
    int n = snprintf(head, sizeof(head),
                     "HTTP/1.1 %d X\r\nContent-Type: application/dns-message\r\n%sContent-Length: %zu\r\n"
                     "Connection: close\r\n\r\n", status, extra, len);
    if (conn_write(c, head, (size_t)n) && len > 0) {
        conn_write(c, body, len);
    }
}

static void serve(Conn *c, long delay_ms) {
    static unsigned char buf[MAX_REQUEST];
    size_t got = 0, header_end = 0;

    while (got < sizeof(buf) - 1) {
        ssize_t n = conn_read(c, buf + got, sizeof(buf) - 1 - got);
        if (n <= 0) return;
        got += (size_t)n;
        buf[got] = '\0';
        char *end = strstr((char *)buf, "\r\n\r\n");
        if (end != NULL) {
            header_end = (size_t)(end - (char *)buf) + 4;
            break;
        }
    }
    if (header_end == 0) return;
    {   /* every HTTP request is noted, also one that is not a POST (a followed redirect becomes a GET) */
        char method[8] = "", path[64] = "", line[100];
        sscanf((char *)buf, "%7s %63s", method, path);
        snprintf(line, sizeof(line), "HTTP %s %s\n", method, path);
        put_line(line);
    }
    if (strncmp((char *)buf, "POST ", 5) != 0) return;

    const char *cl = strcasestr((char *)buf, "content-length:");
    size_t body_len = cl ? (size_t)strtoul(cl + 15, NULL, 10) : 0;
    while (got < header_end + body_len) {
        ssize_t n = conn_read(c, buf + got, sizeof(buf) - got);
        if (n <= 0) return;
        got += (size_t)n;
    }
    unsigned char *dns = buf + header_end;
    if (body_len < 12) return;
    log_request(dns, body_len);

    char first[32], second[32];
    labels_of(dns, body_len, first, second, sizeof(first));
    bool chk = strcmp(second, "chk") == 0;

    if (chk) {                                          /* what the request looked like */
        char method[8] = "", path[64] = "", version[16] = "", ct[64] = "-", accept[64] = "-";
        sscanf((char *)buf, "%7s %63s %15s", method, path, version);
        const char *h = strcasestr((char *)buf, "\r\ncontent-type:");
        if (h) sscanf(h + 15, " %63[^\r]", ct);
        h = strcasestr((char *)buf, "\r\naccept:");
        if (h) sscanf(h + 9, " %63[^\r]", accept);
        char line[400];
        snprintf(line, sizeof(line), "HDR %s %s %s ct=%s accept=%s\n", method, path, version, ct, accept);
        put_line(line);
        log_hex("BODY", dns, body_len);
    }

    int rcode = (strncmp(first, "rc", 2) == 0) ? atoi(first + 2) : 0;
    if (delay_ms > 0 && strncmp(first, "fast", 4) != 0) {
        struct timespec ts = {delay_ms / 1000, (delay_ms % 1000) * 1000000L};
        nanosleep(&ts, NULL);
    }

    if (strncmp(first, "http", 4) == 0) {
        int status = atoi(first + 4);
        send_http(c, status, status == 301 ? "Location: /other\r\n" : "", NULL, 0);
        return;
    }
    if (strncmp(first, "garbage", 7) == 0) {
        send_http(c, 200, "", (const unsigned char *)"this is not a dns message at all", 32);
        return;
    }
    if (strncmp(first, "short", 5) == 0) {
        send_http(c, 200, "", dns, 5);
        return;
    }

    /* answer = the query + QR/RA, built according to the behaviour */
    static unsigned char reply[MAX_REQUEST];
    memcpy(reply, dns, body_len);
    size_t reply_len = body_len;
    size_t qname_end = 12;
    while (qname_end < body_len && reply[qname_end] != 0) qname_end += (size_t)reply[qname_end] + 1;
    qname_end++;                                        /* the root label; QTYPE/QCLASS follow */

    reply[2] |= 0x80;                                   /* QR */
    reply[3] = (unsigned char)((reply[3] | 0x80) & 0xF0) | (unsigned char)(rcode & 0x0F);   /* RA, RCODE */
    static const unsigned char a_record[] = {0xC0, 0x0C, 0, 1, 0, 1, 0, 0, 0, 60, 0, 4, 192, 0, 2, 1};

    if (rcode == 0) {
        memcpy(reply + reply_len, a_record, sizeof(a_record));
        reply_len += sizeof(a_record);
        reply[6] = 0; reply[7] = 1;
    }
    if (strncmp(first, "big", 3) == 0) {
        for (int i = 1; i < 40; i++) {
            memcpy(reply + reply_len, a_record, sizeof(a_record));
            reply[reply_len + 15] = (unsigned char)(i + 1);
            reply_len += sizeof(a_record);
        }
        reply[7] = 40;
    }
    if (strncmp(first, "opt", 3) == 0) {
        reply[3] |= 0x20;                               /* AD (bit 5 of the second flag octet) */
        static const unsigned char opt[] = {0, 0, 41, 0x10, 0x00, 0, 0, 0x80, 0, 0, 12,
                                            0, 10, 0, 8, 1, 2, 3, 4, 5, 6, 7, 8};   /* 4096, DO, a cookie */
        memcpy(reply + reply_len, opt, sizeof(opt));
        reply_len += sizeof(opt);
        reply[10] = 0; reply[11] = 1;
    }
    if (strncmp(first, "wrongname", 9) == 0) reply[13] ^= 0x01;                   /* first letter of the name */
    if (strncmp(first, "wrongtype", 9) == 0) reply[qname_end + 1] ^= 0x01;
    if (strncmp(first, "wrongclass", 10) == 0) reply[qname_end + 3] = 3;
    if (strncmp(first, "noqr", 4) == 0) reply[2] &= 0x7F;
    if (strncmp(first, "qd0", 3) == 0) { reply[4] = 0; reply[5] = 0; }

    if (chk) log_hex("RESP", reply, reply_len);
    send_http(c, 200, "", reply, reply_len);
}

int main(int argc, char **argv) {
    if (argc < 2) {
        fprintf(stderr, "usage: %s PORT [DELAY_MS [CERT KEY]]\n", argv[0]);
        return 2;
    }
    long delay_ms = argc > 2 ? atol(argv[2]) : 0;
    SSL_CTX *tls = NULL;

    if (argc > 4) {
        tls = SSL_CTX_new(TLS_server_method());
        if (tls == NULL || SSL_CTX_use_certificate_chain_file(tls, argv[3]) != 1 ||
            SSL_CTX_use_PrivateKey_file(tls, argv[4], SSL_FILETYPE_PEM) != 1) {
            fprintf(stderr, "mock_upstream: cannot load the certificate\n");
            return 1;
        }
    }
    int listener = socket(AF_INET, SOCK_STREAM, 0);
    int one = 1;
    struct sockaddr_in addr = {.sin_family = AF_INET, .sin_port = htons((uint16_t)atoi(argv[1])),
                               .sin_addr.s_addr = htonl(INADDR_LOOPBACK)};

    setsockopt(listener, SOL_SOCKET, SO_REUSEADDR, &one, sizeof(one));
    if (bind(listener, (struct sockaddr *)&addr, sizeof(addr)) != 0 || listen(listener, 256) != 0) {
        perror("mock_upstream");
        return 1;
    }
    signal(SIGCHLD, SIG_IGN);
    signal(SIGPIPE, SIG_IGN);
    fprintf(stderr, "mock ready\n");

    for (;;) {
        int fd = accept(listener, NULL, NULL);
        if (fd < 0) continue;
        if (fork() == 0) {
            close(listener);
            Conn conn = {.fd = fd, .ssl = NULL};
            if (tls != NULL) {
                conn.ssl = SSL_new(tls);
                SSL_set_fd(conn.ssl, fd);
                if (SSL_accept(conn.ssl) != 1) {
                    fprintf(stderr, "mock_upstream: TLS handshake failed\n");
                    _exit(0);
                }
            }
            serve(&conn, delay_ms);
            if (conn.ssl != NULL) SSL_shutdown(conn.ssl);
            close(fd);
            _exit(0);
        }
        close(fd);
    }
}
