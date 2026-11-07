/* AI-ASSISTED: test helper drafted with an AI assistant. */

/**
 * @file mock_upstream.c
 * @brief A tiny DoH upstream for the end-to-end tests (NOT part of the proxy).
 *
 * Usage: mock_upstream PORT [DELAY_MS]
 * It accepts HTTP/1.1 POST requests carrying a DNS query, writes one line per request to stdout
 *   REQ <qname> <qtype> id=<id>
 * and answers every query with one A record (192.0.2.1) after DELAY_MS milliseconds.
 * The FIRST LABEL of the queried name selects a special behaviour:
 *   rc<N>...   answer with RCODE N and no record (e.g. rc3-x.test -> NXDOMAIN)
 *   fast...    answer without the DELAY_MS pause
 * The log line is written BEFORE the answer is sent, so a test that has received the answer can
 * count the requests the upstream has seen.
 */
#define _GNU_SOURCE
#include <arpa/inet.h>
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
    int n = snprintf(line, sizeof(line), "REQ %s %u id=%u\n", name[0] ? name : ".", qtype,
                     (unsigned)((dns[0] << 8) | dns[1]));
    if (write(STDOUT_FILENO, line, (size_t)n) < 0) {
        /* nothing to do */
    }
}

static void serve(int fd, long delay_ms) {
    static unsigned char buf[MAX_REQUEST];
    size_t got = 0, header_end = 0;

    while (got < sizeof(buf) - 1) {
        ssize_t n = read(fd, buf + got, sizeof(buf) - 1 - got);
        if (n <= 0) return;
        got += (size_t)n;
        buf[got] = '\0';
        char *end = strstr((char *)buf, "\r\n\r\n");
        if (end != NULL) {
            header_end = (size_t)(end - (char *)buf) + 4;
            break;
        }
    }
    if (header_end == 0 || strncmp((char *)buf, "POST ", 5) != 0) return;

    const char *cl = strcasestr((char *)buf, "content-length:");
    size_t body_len = cl ? (size_t)strtoul(cl + 15, NULL, 10) : 0;
    while (got < header_end + body_len) {
        ssize_t n = read(fd, buf + got, sizeof(buf) - got);
        if (n <= 0) return;
        got += (size_t)n;
    }
    unsigned char *dns = buf + header_end;
    if (body_len < 12) return;
    log_request(dns, body_len);

    /* first label: "rc<N>..." selects the RCODE, "fast..." skips the delay */
    char first[16] = "";
    size_t first_len = dns[12] < sizeof(first) - 1 ? dns[12] : sizeof(first) - 1;
    memcpy(first, dns + 13, first_len);
    int rcode = (strncmp(first, "rc", 2) == 0) ? atoi(first + 2) : 0;
    bool fast = strncmp(first, "fast", 4) == 0;

    if (delay_ms > 0 && !fast) {
        struct timespec ts = {delay_ms / 1000, (delay_ms % 1000) * 1000000L};
        nanosleep(&ts, NULL);
    }

    /* answer = the query + QR/RA + one A record using a pointer to the question name */
    unsigned char reply[MAX_REQUEST];
    memcpy(reply, dns, body_len);
    reply[2] |= 0x80;                       /* QR */
    reply[3] |= 0x80;                       /* RA */
    reply[3] = (unsigned char)((reply[3] & 0xF0) | (rcode & 0x0F));
    size_t reply_len = body_len;
    if (rcode == 0) {
        const unsigned char rr[] = {0xC0, 0x0C, 0, 1, 0, 1, 0, 0, 0, 60, 0, 4, 192, 0, 2, 1};
        reply[6] = 0; reply[7] = 1;         /* ANCOUNT = 1 */
        memcpy(reply + body_len, rr, sizeof(rr));
        reply_len += sizeof(rr);
    }

    char head[200];
    int hn = snprintf(head, sizeof(head),
                      "HTTP/1.1 200 OK\r\nContent-Type: application/dns-message\r\n"
                      "Content-Length: %zu\r\nConnection: close\r\n\r\n", reply_len);
    if (write(fd, head, (size_t)hn) < 0 || write(fd, reply, reply_len) < 0) {
        /* client went away */
    }
}

int main(int argc, char **argv) {
    if (argc < 2) {
        fprintf(stderr, "usage: %s PORT [DELAY_MS]\n", argv[0]);
        return 2;
    }
    long delay_ms = argc > 2 ? atol(argv[2]) : 0;
    int listener = socket(AF_INET, SOCK_STREAM, 0);
    int one = 1;
    struct sockaddr_in addr = {.sin_family = AF_INET, .sin_port = htons((uint16_t)atoi(argv[1])),
                               .sin_addr.s_addr = htonl(INADDR_LOOPBACK)};

    setsockopt(listener, SOL_SOCKET, SO_REUSEADDR, &one, sizeof(one));
    if (bind(listener, (struct sockaddr *)&addr, sizeof(addr)) != 0 || listen(listener, 64) != 0) {
        perror("mock_upstream");
        return 1;
    }
    signal(SIGCHLD, SIG_IGN);
    fprintf(stderr, "mock ready\n");

    for (;;) {
        int fd = accept(listener, NULL, NULL);
        if (fd < 0) continue;
        if (fork() == 0) {
            close(listener);
            serve(fd, delay_ms);
            close(fd);
            _exit(0);
        }
        close(fd);
    }
}
