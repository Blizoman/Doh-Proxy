/* AI-ASSISTED: test cases drafted with an AI assistant. */

/**
 * @file test_e2e_blocklist_errors.c
 * @brief Blocklists that MUST be rejected at start-up ("Anything else on a non-empty line is a
 *        start-up error"): `<file>:<line>: <message>` on stderr, exit status EX_CONFIG (78), and the
 *        proxy never starts listening. Also a few odd but VALID files that must start normally.
 *
 * Each test writes one blocklist and starts the real ./isa-dnsproxy with `-b`.
 */
#include <stdio.h>
#include <unistd.h>

#include "greatest.h"
#include "e2e_common.h"

#define EX_CONFIG 78

/* Start the proxy with @p text as the blocklist. */
static enum greatest_test_res start_with(const char *text, E2EProxy *proxy, char *path) {
    char port_text[16];

    ASSERT(e2e_write_temp(text, path));
    snprintf(port_text, sizeof(port_text), "%d", e2e_free_port());
    const char *args[] = {"-u", "http://127.0.0.1:1/dns-query", "-p", port_text, "-b", path, NULL};
    ASSERT(e2e_proxy_start(proxy, args));
    return GREATEST_TEST_RES_PASS;
}

/* The start-up must fail with 78 and name `<file>:<line>:`. */
static enum greatest_test_res rejected(const char *text, int expected_line) {
    char path[64], expected[128];
    E2EProxy proxy;
    int code = -1;

    CHECK_CALL(start_with(text, &proxy, path));
    bool exited = e2e_wait_exit(&proxy, 5000, &code);
    e2e_proxy_stop(&proxy);
    unlink(path);

    ASSERT(exited);
    ASSERT_EQ_FMT(EX_CONFIG, code, "%d");
    ASSERT_EQ(NULL, strstr(proxy.err, "listening on"));
    snprintf(expected, sizeof(expected), "%s:%d: ", path, expected_line);
    ASSERT_NEQ(NULL, strstr(proxy.err, expected));
    return GREATEST_TEST_RES_PASS;
}

/* The start-up must succeed (the proxy reports that it listens). */
static enum greatest_test_res accepted(const char *text) {
    char path[64];
    E2EProxy proxy;

    CHECK_CALL(start_with(text, &proxy, path));
    bool listening = e2e_wait_for_text(&proxy, "listening on", 5000);
    e2e_proxy_stop(&proxy);
    unlink(path);

    ASSERT(listening);
    return GREATEST_TEST_RES_PASS;
}

#define REJECT(NAME, LINE, TEXT) \
    TEST NAME(void) { CHECK_CALL(rejected(TEXT, LINE)); PASS(); }
#define ACCEPT(NAME, TEXT) \
    TEST NAME(void) { CHECK_CALL(accepted(TEXT)); PASS(); }

/* Dotted name of @p labels labels of @p len letters (built at run time for the limit tests). */
static char *dotted(char *out, size_t labels, size_t len) {
    size_t pos = 0;
    for (size_t i = 0; i < labels; i++) {
        pos += (size_t)sprintf(out + pos, "%s%.*s", i ? "." : "", (int)len,
                               "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa");
    }
    return out;
}

/* ---- malformed names -------------------------------------------------------------------- */

REJECT(empty_label_in_the_middle,   1, "ads..example.com\n")
REJECT(leading_dot,                 1, ".example.com\n")
REJECT(forbidden_character,         1, "ads.example!.com\n")
REJECT(space_inside_is_two_tokens,  1, "ads.example.com invalid!name\n")
REJECT(slash_in_name,               1, "ads.example.com/path\n")
REJECT(wildcard_is_not_supported,   1, "*.example.com\n")
REJECT(two_trailing_dots,           1, "ads.example.com..\n")
REJECT(non_ascii_character,         1, "p\xc5\x99\xc3\xadklad.cz\n")

/* ---- the error is on the right line and nothing is half-accepted ------------------------- */

REJECT(error_reports_its_line,      3, "ok.example.com\n# comment\nbad!.example.com\nlater.com\n")
REJECT(valid_names_before_the_bad_one, 1, "good.com fine.com bad!.com\n")
REJECT(bad_name_after_an_address,   2, "# hosts\n0.0.0.0 ads.example.com bad_!.com\n")

/* ---- IPv6 is skipped only as the FIRST token --------------------------------------------- */

REJECT(ipv6_as_second_token,        1, "ads.example.com ::1\n")
REJECT(ipv6_after_an_ipv4_address,  1, "127.0.0.1 ::1 ads.example.com\n")
ACCEPT(ipv6_as_first_token,            ":: ads.example.com tracker.example.net\n")
ACCEPT(garbage_with_colon_as_first_token, "not:an:ipv6 ads.example.com\n")

/* ---- name length limits ------------------------------------------------------------------ */

static char text[2048];

TEST label_of_64_is_rejected(void) {
    char name[300];
    snprintf(text, sizeof(text), "%s.example.com\n", dotted(name, 1, 64));
    CHECK_CALL(rejected(text, 1));
    PASS();
}

TEST label_of_63_is_accepted(void) {
    char name[300];
    snprintf(text, sizeof(text), "%s.example.com\n", dotted(name, 1, 63));
    CHECK_CALL(accepted(text));
    PASS();
}

/* 63+63+63+62 letters and 3 dots = 254 characters; one less is allowed. */
TEST name_of_254_is_rejected(void) {
    snprintf(text, sizeof(text), "%.63s.%.63s.%.63s.%.62s\n", dotted((char[300]){0}, 1, 63),
             dotted((char[300]){0}, 1, 63), dotted((char[300]){0}, 1, 63), dotted((char[300]){0}, 1, 62));
    CHECK_CALL(rejected(text, 1));
    PASS();
}

TEST name_of_253_is_accepted(void) {
    snprintf(text, sizeof(text), "%.63s.%.63s.%.63s.%.61s\n", dotted((char[300]){0}, 1, 63),
             dotted((char[300]){0}, 1, 63), dotted((char[300]){0}, 1, 63), dotted((char[300]){0}, 1, 61));
    CHECK_CALL(accepted(text));
    PASS();
}

TEST name_of_253_with_trailing_dot_is_accepted(void) {
    snprintf(text, sizeof(text), "%.63s.%.63s.%.63s.%.61s.\n", dotted((char[300]){0}, 1, 63),
             dotted((char[300]){0}, 1, 63), dotted((char[300]){0}, 1, 63), dotted((char[300]){0}, 1, 61));
    CHECK_CALL(accepted(text));
    PASS();
}

/* 127 one-letter labels are 253 characters (valid); 128 labels do not fit the limits. */
TEST name_of_127_labels_is_accepted(void) {
    char name[400];
    snprintf(text, sizeof(text), "%s\n", dotted(name, 127, 1));
    CHECK_CALL(accepted(text));
    PASS();
}

TEST name_of_128_labels_is_rejected(void) {
    char name[400];
    snprintf(text, sizeof(text), "%s\n", dotted(name, 128, 1));
    CHECK_CALL(rejected(text, 1));
    PASS();
}

/* ---- unusual whitespace between tokens (any whitespace separates tokens) ----------------- */

ACCEPT(tabs_and_spaces_between_tokens, "\t0.0.0.0 \t a.com\t\tb.com \t# c\n")
/* A token of only dots is "digits and dots only", so it is skipped like an address. */
ACCEPT(token_of_only_dots_is_skipped,  ". ... ads.example.com\n")
ACCEPT(crlf_line_ends,                 "0.0.0.0 a.com\r\nb.com\r\n")
ACCEPT(vertical_tab_and_form_feed_separate_tokens, "0.0.0.0\va.com\fb.com\n")

SUITE(malformed_names) {
    RUN_TEST(empty_label_in_the_middle);
    RUN_TEST(leading_dot);
    RUN_TEST(forbidden_character);
    RUN_TEST(space_inside_is_two_tokens);
    RUN_TEST(slash_in_name);
    RUN_TEST(wildcard_is_not_supported);
    RUN_TEST(two_trailing_dots);
    RUN_TEST(non_ascii_character);
}

SUITE(error_reporting) {
    RUN_TEST(error_reports_its_line);
    RUN_TEST(valid_names_before_the_bad_one);
    RUN_TEST(bad_name_after_an_address);
}

SUITE(ipv6_first_token_only) {
    RUN_TEST(ipv6_as_second_token);
    RUN_TEST(ipv6_after_an_ipv4_address);
    RUN_TEST(ipv6_as_first_token);
    RUN_TEST(garbage_with_colon_as_first_token);
}

SUITE(length_limits) {
    RUN_TEST(label_of_64_is_rejected);
    RUN_TEST(label_of_63_is_accepted);
    RUN_TEST(name_of_254_is_rejected);
    RUN_TEST(name_of_253_is_accepted);
    RUN_TEST(name_of_253_with_trailing_dot_is_accepted);
    RUN_TEST(name_of_127_labels_is_accepted);
    RUN_TEST(name_of_128_labels_is_rejected);
}

SUITE(whitespace) {
    RUN_TEST(tabs_and_spaces_between_tokens);
    RUN_TEST(token_of_only_dots_is_skipped);
    RUN_TEST(crlf_line_ends);
    RUN_TEST(vertical_tab_and_form_feed_separate_tokens);
}

GREATEST_MAIN_DEFS();

int main(int argc, char **argv) {
    GREATEST_MAIN_BEGIN();
    RUN_SUITE(malformed_names);
    RUN_SUITE(error_reporting);
    RUN_SUITE(ipv6_first_token_only);
    RUN_SUITE(length_limits);
    RUN_SUITE(whitespace);
    GREATEST_MAIN_END();
}
