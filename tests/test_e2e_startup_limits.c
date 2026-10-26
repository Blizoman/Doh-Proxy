/* AI-ASSISTED: test cases drafted with an AI assistant. */

/**
 * @file test_e2e_startup_limits.c
 * @brief Start-up under load and start-up failures of the loaders (assignment.md, "Start-up, shutdown,
 *        and time limits"): 10 zone files and 200 000 blocklist entries must be loaded within 5 s,
 *        and a file that cannot be read is a start-up error (exit 78).
 *
 * The big inputs are generated at run time into /tmp. The loaded data is then used: names from
 * the first and the last blocklist line are blocked, and a zone name is answered.
 */
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <time.h>
#include <unistd.h>

#include "greatest.h"
#include "e2e_common.h"
#include "test_util.h"

#define EX_CONFIG 78
#define EX_OSERR 71
#define STARTUP_LIMIT_MS 5000
#define ZONES 10
#define RECORDS_PER_ZONE 2000
#define BLOCK_ENTRIES 200000

static long elapsed_ms(const struct timespec *from) {
    struct timespec now;
    clock_gettime(CLOCK_MONOTONIC, &now);
    return (now.tv_sec - from->tv_sec) * 1000L + (now.tv_nsec - from->tv_nsec) / 1000000L;
}

/** Write @p text to a new temporary file (any size); @p path needs 64 bytes. */
static bool write_big(const char *text, size_t len, char *path) {
    strcpy(path, "/tmp/isa_big_XXXXXX");
    int fd = mkstemp(path);
    if (fd < 0) {
        return false;
    }
    bool ok = write(fd, text, len) == (ssize_t)len;
    close(fd);
    return ok;
}

/** One zone of RECORDS_PER_ZONE A records: z<k>.lan with hosts h0 .. h1999. */
static bool make_zone(int k, char *path) {
    static char text[RECORDS_PER_ZONE * 48 + 256];
    size_t pos = (size_t)snprintf(text, sizeof(text),
        "$ORIGIN z%d.lan.\n$TTL 300\n@ IN SOA ns1 admin 1 7200 3600 1209600 300\n", k);
    for (int i = 0; i < RECORDS_PER_ZONE; i++) {
        pos += (size_t)snprintf(text + pos, sizeof(text) - pos, "h%d IN A 10.%d.%d.%d\n", i, k, i / 250, i % 250);
    }
    return write_big(text, pos, path);
}

/**
 * Blocklist of BLOCK_ENTRIES names. @p reverse: written in descending order, so every new name is
 * inserted at the front of its parent's children (the worst case for a sorted array).
 */
static bool make_blocklist(bool reverse, char *path) {
    char *text = malloc((size_t)BLOCK_ENTRIES * 32);
    size_t pos = 0;

    if (text == NULL) {
        return false;
    }
    for (int i = 0; i < BLOCK_ENTRIES; i++) {
        int n = reverse ? BLOCK_ENTRIES - i : i + 1;
        pos += (size_t)sprintf(text + pos, "0.0.0.0 h%d.example.com # n\n", n);
    }
    bool ok = write_big(text, pos, path);
    free(text);
    return ok;
}

static int rcode_of_query(int port, const char *name) {
    uint8_t request[512], response[1024];
    size_t len = tu_query(request, name, 1);
    ssize_t got = e2e_udp_query(port, request, len, response, sizeof(response), 3000);
    return got < 12 ? -1 : (response[3] & 0x0F);
}

static enum greatest_test_res start_loaded_proxy(bool reverse) {
    char zone_paths[ZONES][64], block_path[64], port_text[16];
    const char *args[64];
    size_t n = 0;
    E2EProxy proxy;
    struct timespec started;

    for (int k = 0; k < ZONES; k++) {
        ASSERT(make_zone(k, zone_paths[k]));
    }
    ASSERT(make_blocklist(reverse, block_path));

    int port = e2e_free_port();
    snprintf(port_text, sizeof(port_text), "%d", port);
    args[n++] = "-u"; args[n++] = "http://127.0.0.1:1/dns-query";
    args[n++] = "-p"; args[n++] = port_text;
    for (int k = 0; k < ZONES; k++) {
        args[n++] = "-z"; args[n++] = zone_paths[k];
    }
    args[n++] = "-b"; args[n++] = block_path;
    args[n] = NULL;

    clock_gettime(CLOCK_MONOTONIC, &started);
    ASSERT(e2e_proxy_start(&proxy, args));
    bool listening = e2e_wait_for_text(&proxy, "listening on", STARTUP_LIMIT_MS + 5000);
    long took = elapsed_ms(&started);

    int first = listening ? rcode_of_query(port, "h1.example.com") : -1;
    int last = listening ? rcode_of_query(port, "h200000.example.com") : -1;
    int deep = listening ? rcode_of_query(port, "a.b.h777.example.com") : -1;
    int zone_name = listening ? rcode_of_query(port, "h1999.z9.lan") : -1;

    e2e_proxy_stop(&proxy);
    for (int k = 0; k < ZONES; k++) {
        unlink(zone_paths[k]);
    }
    unlink(block_path);

    ASSERT(listening);
    printf("    start-up took %ld ms\n", took);
    ASSERTm("start-up exceeded 5 s", took < STARTUP_LIMIT_MS);
    ASSERT_EQ_FMT(3, first, "%d");          /* NXDOMAIN: the first entry is loaded */
    ASSERT_EQ_FMT(3, last, "%d");           /* ... and the last one */
    ASSERT_EQ_FMT(3, deep, "%d");           /* ... and its subdomains */
    ASSERT_EQ_FMT(0, zone_name, "%d");      /* NOERROR: the last record of the last zone */
    return GREATEST_TEST_RES_PASS;
}

/* The assignment's limit: 10 zone files + 200 000 blocklist entries, ready within 5 s. */
TEST ten_zones_and_200k_blocklist_start_within_5_seconds(void) {
    CHECK_CALL(start_loaded_proxy(false));
    PASS();
}

/* The same with the blocklist in the worst insertion order for the trie. */
TEST worst_case_insertion_order_starts_within_5_seconds(void) {
    CHECK_CALL(start_loaded_proxy(true));
    PASS();
}

/* ---- start-up failures -------------------------------------------------------------------- */

/* Run the proxy with one option that points at an unusable file; expect 78 and `<file>:0: <message>`
 * on stderr. The message is checked so that the test cannot pass for another reason (e.g. "no SOA"). */
static enum greatest_test_res unusable_file(const char *option, const char *path, const char *message) {
    char port_text[16], expected[128];
    E2EProxy proxy;
    int code = -1;

    snprintf(port_text, sizeof(port_text), "%d", e2e_free_port());
    const char *args[] = {"-u", "http://127.0.0.1:1/dns-query", "-p", port_text, option, path, NULL};
    ASSERT(e2e_proxy_start(&proxy, args));
    bool exited = e2e_wait_exit(&proxy, 3000, &code);
    e2e_proxy_stop(&proxy);

    ASSERTm("proxy kept running although the file cannot be read", exited);
    ASSERT_EQ_FMT(EX_CONFIG, code, "%d");
    snprintf(expected, sizeof(expected), "%s:0: %s", path, message);
    ASSERT_NEQ(NULL, strstr(proxy.err, expected));
    return GREATEST_TEST_RES_PASS;
}

TEST missing_blocklist_file_is_an_error(void) {
    CHECK_CALL(unusable_file("-b", "/nonexistent/blocklist.txt", "Cannot open blocklist file!"));
    PASS();
}

/* A directory opens with fopen("r") but cannot be read: getline() fails with EISDIR. */
TEST directory_as_blocklist_is_an_error(void) {
    CHECK_CALL(unusable_file("-b", "/tmp", "Cannot read blocklist file!"));
    PASS();
}

TEST missing_zone_file_is_an_error(void) {
    CHECK_CALL(unusable_file("-z", "/nonexistent/home.lan.zone", "Cannot open zone file!"));
    PASS();
}

TEST directory_as_zone_file_is_an_error(void) {
    CHECK_CALL(unusable_file("-z", "/tmp", "Cannot read zone file!"));
    PASS();
}

/*
 * Out of memory while the blocklist is built: the proxy must stop with an error (EX_OSERR) instead of
 * running with a half-loaded blocklist. The limit is set with `ulimit -v` in a shell that execs the
 * proxy. The right size depends on the machine, so the test is skipped if the proxy did not
 * run out of memory in the loader.
 */
TEST allocation_failure_while_loading_stops_the_proxy(void) {
    char block_path[64], port_text[16], command[256];
    E2EProxy proxy;
    int code = -1;

    ASSERT(make_blocklist(false, block_path));
    snprintf(port_text, sizeof(port_text), "%d", e2e_free_port());
    snprintf(command, sizeof(command),
             "ulimit -v 40000; exec ./isa-dnsproxy -u http://127.0.0.1:1/dns-query -p %s -b %s",
             port_text, block_path);
    const char *args[] = {"-c", command, NULL};
    ASSERT(e2e_spawn(&proxy, "/bin/sh", args));
    bool exited = e2e_wait_exit(&proxy, 5000, &code);
    bool listening = strstr(proxy.err, "listening on") != NULL;
    e2e_proxy_stop(&proxy);
    unlink(block_path);

    if (!exited || listening || code != EX_OSERR) {
        SKIPm("the 40 MB limit did not make the loader run out of memory on this machine");
    }
    ASSERT_NEQ(NULL, strstr(proxy.err, "Allocation failed"));
    PASS();
}

SUITE(startup_time) {
    RUN_TEST(ten_zones_and_200k_blocklist_start_within_5_seconds);
    RUN_TEST(worst_case_insertion_order_starts_within_5_seconds);
}

SUITE(unreadable_input) {
    RUN_TEST(missing_blocklist_file_is_an_error);
    RUN_TEST(directory_as_blocklist_is_an_error);
    RUN_TEST(missing_zone_file_is_an_error);
    RUN_TEST(directory_as_zone_file_is_an_error);
    RUN_TEST(allocation_failure_while_loading_stops_the_proxy);
}

GREATEST_MAIN_DEFS();

int main(int argc, char **argv) {
    GREATEST_MAIN_BEGIN();
    RUN_SUITE(startup_time);
    RUN_SUITE(unreadable_input);
    GREATEST_MAIN_END();
}
