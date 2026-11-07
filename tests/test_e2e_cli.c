/* AI-ASSISTED: test cases drafted with an AI assistant. */

/**
 * @file test_e2e_cli.c
 * @brief Command line, exit codes and the `listening on` lines (assignment.md, "Command-line interface",
 *        "Listeners", "Start-up, shutdown, and time limits").
 *
 *  - EX_USAGE 64: repeated single-valued option, value out of range, bad URL/address, unknown option;
 *    the message goes to stderr and stdout stays empty.
 *  - `-h` / `--help` wins over all validation: usage on stdout, exit 0, nothing on stderr.
 *  - EX_UNAVAILABLE 69: any of the sockets cannot be bound.
 *  - `-a` selects the address family; without it IPv4 and IPv6 are served.
 *  - SIGINT/SIGTERM after start-up: exit 0 within 2 s; a signal before `listening on`: non-zero.
 *
 * Every test starts the real ./isa-dnsproxy and waits for an event (exit, or a line on stderr).
 */
#include <arpa/inet.h>
#include <netinet/in.h>
#include <signal.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/socket.h>
#include <time.h>
#include <unistd.h>

#include "greatest.h"
#include "e2e_common.h"

#define EX_USAGE 64
#define EX_UNAVAILABLE 69
#define URL "http://127.0.0.1:1/dns-query"

/* ---- helpers ---------------------------------------------------------------------------- */

static int count_text(const char *haystack, const char *needle) {
    int count = 0;
    for (const char *p = haystack; (p = strstr(p, needle)) != NULL; p += strlen(needle)) {
        count++;
    }
    return count;
}

/* The proxy must refuse these arguments with EX_USAGE, a message on stderr and an empty stdout. */
static enum greatest_test_res usage_error(const char *const args[]) {
    E2EProxy proxy;
    int code = -1;

    ASSERT(e2e_proxy_start(&proxy, args));
    bool exited = e2e_wait_exit(&proxy, 3000, &code);
    e2e_proxy_stop(&proxy);

    ASSERTm("proxy kept running although the arguments are invalid", exited);
    ASSERT_EQ_FMT(EX_USAGE, code, "%d");
    ASSERT(proxy.err_len > 0);                                   /* a message on stderr */
    ASSERT_EQ_FMT((size_t)0, proxy.out_len, "%zu");              /* nothing but usage text on stdout */
    ASSERT_EQ(NULL, strstr(proxy.err, "listening on"));
    return GREATEST_TEST_RES_PASS;
}

/* The proxy must start (the `listening on` lines appear) with these arguments. */
static enum greatest_test_res starts(const char *const args[], E2EProxy *proxy) {
    ASSERT(e2e_proxy_start(proxy, args));
    ASSERT(e2e_wait_for_text(proxy, "listening on", 5000));
    return GREATEST_TEST_RES_PASS;
}

static const char *port_string(void) {
    static char text[8][16];
    static int next = 0;
    char *out = text[next++ % 8];
    snprintf(out, 16, "%d", e2e_free_port());
    return out;
}

#define USAGE_ERROR(NAME, ...) \
    TEST NAME(void) { const char *const args[] = {__VA_ARGS__, NULL}; CHECK_CALL(usage_error(args)); PASS(); }

/* ---- -h / --help -------------------------------------------------------------------------- */

static enum greatest_test_res help_with(const char *const args[]) {
    E2EProxy proxy;
    int code = -1;

    ASSERT(e2e_proxy_start(&proxy, args));
    bool exited = e2e_wait_exit(&proxy, 3000, &code);
    e2e_proxy_stop(&proxy);

    ASSERT(exited);
    ASSERT_EQ_FMT(0, code, "%d");
    ASSERT_NEQ(NULL, strstr(proxy.out, "USAGE"));
    ASSERT_NEQ(NULL, strstr(proxy.out, "-u DOH_URL"));
    ASSERT_EQ_FMT((size_t)0, proxy.err_len, "%zu");
    return GREATEST_TEST_RES_PASS;
}

TEST help_short_option(void) {
    const char *const args[] = {"-h", NULL};
    CHECK_CALL(help_with(args));
    PASS();
}

TEST help_long_option(void) {
    const char *const args[] = {"--help", NULL};
    CHECK_CALL(help_with(args));
    PASS();
}

/* -h wins over everything else: missing -u, bad values, unknown options, in any position. */
TEST help_wins_over_validation(void) {
    const char *const a1[] = {"-h", "-p", "0", NULL};
    const char *const a2[] = {"-p", "99999", "-h", NULL};
    const char *const a3[] = {"-u", "ftp://x", "--bogus", "-w", "0", "--help", NULL};
    const char *const a4[] = {"-u", URL, "-u", URL, "-h", NULL};
    const char *const a5[] = {"-a", "not-an-address", "-h", "-z", "/nonexistent", NULL};

    CHECK_CALL(help_with(a1));
    CHECK_CALL(help_with(a2));
    CHECK_CALL(help_with(a3));
    CHECK_CALL(help_with(a4));
    CHECK_CALL(help_with(a5));
    PASS();
}

/* ---- missing / repeated options -------------------------------------------------------------- */

USAGE_ERROR(no_arguments_at_all,       NULL)
USAGE_ERROR(missing_upstream_url,      "-p", "5300")
USAGE_ERROR(repeated_u,                "-u", URL, "-u", URL)
USAGE_ERROR(repeated_p,                "-u", URL, "-p", "5301", "-p", "5302")
USAGE_ERROR(repeated_a,                "-u", URL, "-a", "127.0.0.1", "-a", "::1")
USAGE_ERROR(repeated_w,                "-u", URL, "-w", "3", "-w", "4")
USAGE_ERROR(repeated_insecure,         "-u", URL, "--insecure", "--insecure")
USAGE_ERROR(unknown_option,            "-u", URL, "--bogus")
USAGE_ERROR(unknown_short_option,      "-u", URL, "-x")
USAGE_ERROR(positional_argument,       "-u", URL, "extra")
USAGE_ERROR(option_without_value_z,    "-u", URL, "-z")
USAGE_ERROR(option_without_value_w,    "-u", URL, "-w")

/* ---- value ranges ----------------------------------------------------------------------------- */

USAGE_ERROR(port_zero,                 "-u", URL, "-p", "0")
USAGE_ERROR(port_65536,                "-u", URL, "-p", "65536")
USAGE_ERROR(port_negative,             "-u", URL, "-p", "-5")
USAGE_ERROR(port_not_a_number,         "-u", URL, "-p", "abc")
USAGE_ERROR(port_with_trailing_text,   "-u", URL, "-p", "5306x")
USAGE_ERROR(port_empty,                "-u", URL, "-p", "")
USAGE_ERROR(timeout_zero,              "-u", URL, "-w", "0")
USAGE_ERROR(timeout_3601,              "-u", URL, "-w", "3601")
USAGE_ERROR(timeout_not_a_number,      "-u", URL, "-w", "abc")
USAGE_ERROR(timeout_negative,          "-u", URL, "-w", "-1")

/* ---- URL and address ------------------------------------------------------------------------- */

USAGE_ERROR(url_with_ftp_scheme,       "-u", "ftp://example.com/dns-query")
USAGE_ERROR(url_without_scheme,        "-u", "example.com/dns-query")
USAGE_ERROR(url_empty,                 "-u", "")
USAGE_ERROR(address_is_a_hostname,     "-u", URL, "-a", "localhost")
USAGE_ERROR(address_in_brackets,       "-u", URL, "-a", "[::1]")
USAGE_ERROR(address_with_zone_index,   "-u", URL, "-a", "fe80::1%lo")
USAGE_ERROR(address_out_of_range,      "-u", URL, "-a", "999.1.1.1")
USAGE_ERROR(address_empty,             "-u", URL, "-a", "")

/* Edge values that ARE valid: both ends of the ranges and both URL schemes. */
TEST valid_boundaries_are_accepted(void) {
    E2EProxy proxy;
    const char *p1 = port_string();
    const char *const a1[] = {"-u", "https://127.0.0.1:1/dns-query", "-p", p1, "-w", "1", "--insecure", NULL};
    CHECK_CALL(starts(a1, &proxy));
    e2e_proxy_stop(&proxy);

    const char *p2 = port_string();
    const char *const a2[] = {"-u", URL, "-p", p2, "-w", "3600", "-a", "127.0.0.1", NULL};
    CHECK_CALL(starts(a2, &proxy));
    e2e_proxy_stop(&proxy);
    PASS();
}

/* ---- listeners and -a --------------------------------------------------------------------------- */

/* Without -a: IPv4 and IPv6, UDP and TCP, every socket on its own `listening on` line. */
TEST default_address_serves_ipv4_and_ipv6(void) {
    E2EProxy proxy;
    char v4[64], v6[64];
    const char *port = port_string();
    const char *const args[] = {"-u", URL, "-p", port, NULL};

    CHECK_CALL(starts(args, &proxy));
    snprintf(v4, sizeof(v4), "listening on 0.0.0.0:%s", port);
    snprintf(v6, sizeof(v6), "listening on [::]:%s", port);
    e2e_proxy_stop(&proxy);                                     /* collects the rest of stderr first */
    ASSERT_EQ_FMT(2, count_text(proxy.err, v4), "%d");          /* UDP + TCP */
    ASSERT_EQ_FMT(2, count_text(proxy.err, v6), "%d");
    PASS();
}

static enum greatest_test_res only_address(const char *address, const char *shown, const char *other) {
    E2EProxy proxy;
    char mine[96], theirs[96];
    const char *port = port_string();
    const char *const args[] = {"-u", URL, "-p", port, "-a", address, NULL};

    CHECK_CALL(starts(args, &proxy));
    snprintf(mine, sizeof(mine), "listening on %s:%s", shown, port);
    snprintf(theirs, sizeof(theirs), "listening on %s", other);
    e2e_proxy_stop(&proxy);                                     /* collects the rest of stderr first */
    ASSERT_EQ_FMT(2, count_text(proxy.err, mine), "%d");        /* one UDP and one TCP socket */
    ASSERT_EQ_FMT(2, count_text(proxy.err, "listening on"), "%d");
    ASSERT_EQ(NULL, strstr(proxy.err, theirs));
    return GREATEST_TEST_RES_PASS;
}

TEST address_0_0_0_0_is_ipv4_only(void) {
    CHECK_CALL(only_address("0.0.0.0", "0.0.0.0", "["));
    PASS();
}

TEST address_double_colon_is_ipv6_only(void) {
    CHECK_CALL(only_address("::", "[::]", "0.0.0.0"));
    PASS();
}

TEST specific_ipv4_address(void) {
    CHECK_CALL(only_address("127.0.0.1", "127.0.0.1", "["));
    PASS();
}

TEST specific_ipv6_address(void) {
    CHECK_CALL(only_address("::1", "[::1]", "127.0.0.1"));
    PASS();
}

/* ---- ports in use: EX_UNAVAILABLE ------------------------------------------------------------------ */

/* Occupy @p port for UDP or TCP on @p family/@p address; returns the socket (or -1). */
static int occupy(int type, int family, const char *address, int port) {
    int fd = socket(family, type, 0);
    if (fd < 0) {
        return -1;
    }
    union { struct sockaddr_in a4; struct sockaddr_in6 a6; } sa;
    socklen_t len;
    memset(&sa, 0, sizeof(sa));
    if (family == AF_INET) {
        sa.a4.sin_family = AF_INET;
        sa.a4.sin_port = htons((uint16_t)port);
        inet_pton(AF_INET, address, &sa.a4.sin_addr);
        len = sizeof(sa.a4);
    } else {
        sa.a6.sin6_family = AF_INET6;
        sa.a6.sin6_port = htons((uint16_t)port);
        inet_pton(AF_INET6, address, &sa.a6.sin6_addr);
        len = sizeof(sa.a6);
    }
    if (bind(fd, (struct sockaddr *)&sa, len) != 0 || (type == SOCK_STREAM && listen(fd, 1) != 0)) {
        close(fd);
        return -1;
    }
    return fd;
}

static enum greatest_test_res bind_fails(int type, int family, const char *address, const char *proxy_address) {
    E2EProxy proxy;
    int code = -1;
    int port = e2e_free_port();
    char port_text[16];

    int fd = occupy(type, family, address, port);
    ASSERT(fd >= 0);
    snprintf(port_text, sizeof(port_text), "%d", port);
    const char *with_a[] = {"-u", URL, "-p", port_text, "-a", proxy_address, NULL};
    const char *without_a[] = {"-u", URL, "-p", port_text, NULL};
    ASSERT(e2e_proxy_start(&proxy, proxy_address != NULL ? with_a : without_a));

    bool exited = e2e_wait_exit(&proxy, 3000, &code);
    e2e_proxy_stop(&proxy);
    close(fd);

    ASSERTm("proxy kept running although a socket could not be bound", exited);
    ASSERT_EQ_FMT(EX_UNAVAILABLE, code, "%d");
    ASSERT(proxy.err_len > 0);
    ASSERT_EQ(NULL, strstr(proxy.err, "listening on"));
    return GREATEST_TEST_RES_PASS;
}

TEST udp_port_in_use_ipv4(void) { CHECK_CALL(bind_fails(SOCK_DGRAM, AF_INET, "127.0.0.1", NULL)); PASS(); }
TEST tcp_port_in_use_ipv4(void) { CHECK_CALL(bind_fails(SOCK_STREAM, AF_INET, "127.0.0.1", NULL)); PASS(); }
TEST udp_port_in_use_ipv6(void) { CHECK_CALL(bind_fails(SOCK_DGRAM, AF_INET6, "::1", NULL)); PASS(); }
TEST tcp_port_in_use_ipv6(void) { CHECK_CALL(bind_fails(SOCK_STREAM, AF_INET6, "::1", NULL)); PASS(); }
TEST udp_port_in_use_with_a(void) { CHECK_CALL(bind_fails(SOCK_DGRAM, AF_INET, "127.0.0.1", "127.0.0.1")); PASS(); }
TEST tcp_port_in_use_with_a(void) { CHECK_CALL(bind_fails(SOCK_STREAM, AF_INET6, "::1", "::1")); PASS(); }

/* ---- signals ------------------------------------------------------------------------------------------ */

static long elapsed_ms(const struct timespec *from) {
    struct timespec now;
    clock_gettime(CLOCK_MONOTONIC, &now);
    return (now.tv_sec - from->tv_sec) * 1000L + (now.tv_nsec - from->tv_nsec) / 1000000L;
}

static enum greatest_test_res stops_cleanly_on(int signo) {
    E2EProxy proxy;
    int code = -1;
    struct timespec sent;
    const char *const args[] = {"-u", URL, "-p", port_string(), NULL};

    CHECK_CALL(starts(args, &proxy));
    clock_gettime(CLOCK_MONOTONIC, &sent);
    kill(proxy.pid, signo);
    bool exited = e2e_wait_exit(&proxy, 5000, &code);
    long took = elapsed_ms(&sent);
    e2e_proxy_stop(&proxy);

    ASSERT(exited);
    ASSERT_EQ_FMT(0, code, "%d");
    ASSERTm("did not exit within 2 s", took < 2000);
    return GREATEST_TEST_RES_PASS;
}

TEST sigterm_after_startup_exits_zero_within_2_seconds(void) { CHECK_CALL(stops_cleanly_on(SIGTERM)); PASS(); }
TEST sigint_after_startup_exits_zero_within_2_seconds(void) { CHECK_CALL(stops_cleanly_on(SIGINT)); PASS(); }

/* A signal before the `listening on` lines must give a non-zero exit. A big blocklist keeps the
 * proxy in the loader long enough; the signal is sent right after the process was created. */
TEST signal_before_listening_exits_non_zero(void) {
    static char text[4 * 1024 * 1024];
    char path[64];
    E2EProxy proxy;
    int code = 0;
    size_t pos = 0;

    for (int i = 0; i < 200000 && pos + 32 < sizeof(text); i++) {
        pos += (size_t)snprintf(text + pos, sizeof(text) - pos, "h%d.example.com\n", i);
    }
    ASSERT(e2e_write_temp(text, path));
    const char *const args[] = {"-u", URL, "-p", port_string(), "-b", path, NULL};
    ASSERT(e2e_proxy_start(&proxy, args));
    kill(proxy.pid, SIGTERM);
    bool exited = e2e_wait_exit(&proxy, 5000, &code);
    e2e_proxy_stop(&proxy);
    unlink(path);

    ASSERT(exited);
    ASSERT(code != 0);
    ASSERT_EQ(NULL, strstr(proxy.err, "listening on"));
    PASS();
}

SUITE(help) {
    RUN_TEST(help_short_option);
    RUN_TEST(help_long_option);
    RUN_TEST(help_wins_over_validation);
}

SUITE(usage_errors) {
    RUN_TEST(no_arguments_at_all);
    RUN_TEST(missing_upstream_url);
    RUN_TEST(repeated_u);
    RUN_TEST(repeated_p);
    RUN_TEST(repeated_a);
    RUN_TEST(repeated_w);
    RUN_TEST(repeated_insecure);
    RUN_TEST(unknown_option);
    RUN_TEST(unknown_short_option);
    RUN_TEST(positional_argument);
    RUN_TEST(option_without_value_z);
    RUN_TEST(option_without_value_w);
}

SUITE(value_ranges) {
    RUN_TEST(port_zero);
    RUN_TEST(port_65536);
    RUN_TEST(port_negative);
    RUN_TEST(port_not_a_number);
    RUN_TEST(port_with_trailing_text);
    RUN_TEST(port_empty);
    RUN_TEST(timeout_zero);
    RUN_TEST(timeout_3601);
    RUN_TEST(timeout_not_a_number);
    RUN_TEST(timeout_negative);
    RUN_TEST(url_with_ftp_scheme);
    RUN_TEST(url_without_scheme);
    RUN_TEST(url_empty);
    RUN_TEST(address_is_a_hostname);
    RUN_TEST(address_in_brackets);
    RUN_TEST(address_with_zone_index);
    RUN_TEST(address_out_of_range);
    RUN_TEST(address_empty);
    RUN_TEST(valid_boundaries_are_accepted);
}

SUITE(listeners) {
    RUN_TEST(default_address_serves_ipv4_and_ipv6);
    RUN_TEST(address_0_0_0_0_is_ipv4_only);
    RUN_TEST(address_double_colon_is_ipv6_only);
    RUN_TEST(specific_ipv4_address);
    RUN_TEST(specific_ipv6_address);
}

SUITE(ports_in_use) {
    RUN_TEST(udp_port_in_use_ipv4);
    RUN_TEST(tcp_port_in_use_ipv4);
    RUN_TEST(udp_port_in_use_ipv6);
    RUN_TEST(tcp_port_in_use_ipv6);
    RUN_TEST(udp_port_in_use_with_a);
    RUN_TEST(tcp_port_in_use_with_a);
}

SUITE(signals) {
    RUN_TEST(sigterm_after_startup_exits_zero_within_2_seconds);
    RUN_TEST(sigint_after_startup_exits_zero_within_2_seconds);
    RUN_TEST(signal_before_listening_exits_non_zero);
}

GREATEST_MAIN_DEFS();

int main(int argc, char **argv) {
    GREATEST_MAIN_BEGIN();
    RUN_SUITE(help);
    RUN_SUITE(usage_errors);
    RUN_SUITE(value_ranges);
    RUN_SUITE(listeners);
    RUN_SUITE(ports_in_use);
    RUN_SUITE(signals);
    GREATEST_MAIN_END();
}
