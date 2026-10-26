/* AI-ASSISTED: test cases drafted with an AI assistant. */

/**
 * @file test_blocklist.c
 * @brief Blocklist semantics (assignment.md, "Blocklist"): which names a valid blocklist blocks, what
 *        the proxy answers for them, and which tokens of a line are skipped.
 *
 * The blocklist is given as a C string and queries go through process_message() (tests/test_env.h).
 * Only VALID blocklists are loaded here: an invalid one calls exit() and is checked in
 * test_e2e_blocklist_errors.c.
 */
#include <stdio.h>

#include "greatest.h"
#include "test_env.h"

#define T_A 1
#define T_MX 15
#define T_AAAA 28
#define T_TXT 16
#define T_ANY 255

static TzEnv env;

/** Load @p blocklist (no zones) into a fresh environment. */
static void load(const char *blocklist) {
    tz_init(&env, NULL, 0, blocklist);
}

static void unload(void) {
    tz_free(&env);
}

static bool is_blocked(const char *name) {
    ProcessResult r = tz_ask(&env, name, T_A);
    return r.verdict == VERDICT_BLOCKED;
}

/** Fill @p out with @p labels labels of @p label_len letters each, joined by dots. */
static void make_name(char *out, size_t labels, size_t label_len) {
    size_t pos = 0;
    for (size_t i = 0; i < labels; i++) {
        if (i > 0) {
            out[pos++] = '.';
        }
        memset(out + pos, 'a', label_len);
        pos += label_len;
    }
    out[pos] = '\0';
}

/* ---- matching: equal or below on a label boundary ---------------------------------- */

/* The eight cases of the assignment for the single entry `ads.example.com`. */
TEST assignment_table_for_one_entry(void) {
    static const struct { const char *name; bool blocked; } rows[] = {
        {"ads.example.com",     true},      /* exact */
        {"x.ads.example.com",   true},      /* subdomain */
        {"a.b.ads.example.com", true},      /* deeper subdomain */
        {"ADS.EXAMPLE.COM",     true},      /* case-insensitive */
        {"ads.example.com.",    true},      /* trailing dot ignored */
        {"bads.example.com",    false},     /* different label */
        {"example.com",         false},     /* parent of the entry */
        {"other.example.com",   false},     /* sibling */
    };

    load("ads.example.com\n");
    for (size_t i = 0; i < sizeof(rows) / sizeof(rows[0]); i++) {
        if (is_blocked(rows[i].name) != rows[i].blocked) {
            unload();
            FAILm(rows[i].name);
        }
    }
    unload();
    PASS();
}

/* The entry itself may carry a trailing dot and capital letters. */
TEST entry_written_with_dot_and_capitals(void) {
    load("Ads.Example.COM.\n");
    ASSERT(is_blocked("ads.example.com"));
    ASSERT(is_blocked("x.ADS.example.com."));
    ASSERT_FALSE(is_blocked("bads.example.com"));
    unload();
    PASS();
}

/* ---- the answer to a blocked query -------------------------------------------------- */

/* Real processing: NXDOMAIN, no answer, no authority (so no SOA), for A, AAAA, MX, TXT and ANY. */
TEST blocked_query_is_nxdomain_without_records(void) {
    static const uint16_t types[] = {T_A, T_AAAA, T_MX, T_TXT, T_ANY};

    load("ads.example.com\n");
    for (size_t i = 0; i < sizeof(types) / sizeof(types[0]); i++) {
        ProcessResult r = tz_ask(&env, "x.ads.example.com", types[i]);
        ASSERT_EQ(PROCESS_READY, r.status);
        ASSERT_EQ(VERDICT_BLOCKED, r.verdict);
        ASSERT_EQ_FMT(RCODE_NXDOMAIN, env.view.rcode, "%d");
        ASSERT_EQ_FMT((size_t)0, env.view.an_count, "%zu");
        ASSERT_EQ_FMT((size_t)0, env.view.ns_count, "%zu");
        ASSERT_EQ_FMT((size_t)0, env.view.ar_count, "%zu");
    }
    unload();
    PASS();
}

/* ---- line syntax: comments, whitespace, empty lines ---------------------------------- */

/* The example of the assignment: address, two names and a comment, with leading/trailing blanks. */
TEST line_with_address_names_and_comment(void) {
    load("  0.0.0.0 ads.example.com tracker.com   # advertising\n");
    ASSERT(is_blocked("ads.example.com"));
    ASSERT(is_blocked("tracker.com"));
    ASSERT_FALSE(is_blocked("advertising"));                /* the comment is cut off */
    unload();
    PASS();
}

/* Everything after the first `#` is ignored, also when `#` touches a name. */
TEST comments_are_cut_at_the_first_hash(void) {
    load("# ads.whole-line.com\n"
         "kept.com#hidden.com\n"
         "also.com # one # two.com\n");
    ASSERT_FALSE(is_blocked("ads.whole-line.com"));
    ASSERT(is_blocked("kept.com"));
    ASSERT_FALSE(is_blocked("hidden.com"));
    ASSERT(is_blocked("also.com"));
    ASSERT_FALSE(is_blocked("two.com"));
    unload();
    PASS();
}

/* Spaces and tabs in any mix separate tokens; CRLF line ends and a missing last newline work. */
TEST spaces_tabs_and_line_ends(void) {
    load("\t\t0.0.0.0\tt1.com \t  t2.com\t\r\n"
         "   \r\n"
         "\n"
         "\t\n"
         "# only a comment\r\n"
         "t3.com\r\n"
         "t4.com");                                         /* no newline at the end */
    ASSERT(is_blocked("t1.com"));
    ASSERT(is_blocked("t2.com"));
    ASSERT(is_blocked("t3.com"));
    ASSERT(is_blocked("t4.com"));
    unload();
    PASS();
}

/* An empty file and a file of only blank/comment lines are valid and block nothing. */
TEST empty_and_blank_blocklists_block_nothing(void) {
    load("");
    ASSERT_FALSE(is_blocked("example.com"));
    unload();

    load("\n   \n\t\n# c\n   # c\n");
    ASSERT_FALSE(is_blocked("example.com"));
    ASSERT_FALSE(is_blocked("c"));
    unload();
    PASS();
}

/* ---- a first token with ':' is an IPv6 address and is skipped without checks ----------- */

TEST first_token_with_colon_is_skipped(void) {
    load(":: v6a.com v6b.example.net\n"
         "not:an:ipv6 v6c.com\n"
         "fe80::1\n"                                         /* nothing else on the line */
         "  ::1   # loopback only\n"
         "2001:db8::1\tv6d.com\n");
    ASSERT(is_blocked("v6a.com"));
    ASSERT(is_blocked("v6b.example.net"));
    ASSERT(is_blocked("v6c.com"));
    ASSERT(is_blocked("v6d.com"));
    ASSERT_FALSE(is_blocked("not"));                         /* the skipped token adds nothing */
    ASSERT_FALSE(is_blocked("fe80"));
    unload();
    PASS();
}

/* ---- ignored tokens ------------------------------------------------------------------- */

/* Tokens of only digits and dots are skipped whether or not they are real IPv4 addresses. */
TEST digits_and_dots_tokens_are_ignored(void) {
    load("0.0.0.0 d1.com\n"
         "127.0.0.1 d2.com\n"
         "999.999.999.999 d3.com\n"
         "12345 d4.com\n"
         "d5.com 1.2.3.4 ... 8.8.8.8 d6.com\n");
    ASSERT(is_blocked("d1.com"));
    ASSERT(is_blocked("d2.com"));
    ASSERT(is_blocked("d3.com"));
    ASSERT(is_blocked("d4.com"));
    ASSERT(is_blocked("d5.com"));
    ASSERT(is_blocked("d6.com"));
    ASSERT_FALSE(is_blocked("12345"));                       /* not turned into an entry */
    ASSERT_FALSE(is_blocked("999.999.999.999"));
    ASSERT_FALSE(is_blocked("127.0.0.1"));
    unload();
    PASS();
}

/* A token with a letter is a name, even if it starts with digits. */
TEST names_that_start_with_digits_are_blocked(void) {
    load("123.com\n1a\n");
    ASSERT(is_blocked("123.com"));
    ASSERT(is_blocked("www.123.com"));
    ASSERT(is_blocked("1a"));
    unload();
    PASS();
}

/* The hosts-file header names are skipped in any letter case; they block nothing, also not
 * as the second token after an address. */
TEST hosts_header_names_are_ignored(void) {
    static const char *const names[] = {
        "localhost", "localhost.localdomain", "local", "broadcasthost", "ip6-localhost",
        "ip6-loopback", "ip6-localnet", "ip6-mcastprefix", "ip6-allnodes", "ip6-allrouters",
        "ip6-allhosts",
    };
    char text[1024] = "";
    size_t pos = 0;

    for (size_t i = 0; i < sizeof(names) / sizeof(names[0]); i++) {
        pos += (size_t)snprintf(text + pos, sizeof(text) - pos, "127.0.0.1 %s\n", names[i]);
        pos += (size_t)snprintf(text + pos, sizeof(text) - pos, "%s\n", names[i]);
    }
    snprintf(text + pos, sizeof(text) - pos, "127.0.0.1 LOCALHOST Ip6-LoopBack\nafter.com\n");

    load(text);
    for (size_t i = 0; i < sizeof(names) / sizeof(names[0]); i++) {
        ASSERT_FALSE(is_blocked(names[i]));
    }
    ASSERT_FALSE(is_blocked("LOCALHOST"));
    ASSERT_FALSE(is_blocked("localdomain"));
    ASSERT(is_blocked("after.com"));                         /* the file was read to the end */
    unload();
    PASS();
}

/* Only the exact header names are ignored; a name below or around them is a normal entry. */
TEST names_next_to_header_names_are_not_ignored(void) {
    load("my.localhost\nlocalhost.example\nlocals\n");
    ASSERT(is_blocked("my.localhost"));
    ASSERT(is_blocked("localhost.example"));
    ASSERT(is_blocked("locals"));
    unload();
    PASS();
}

/* ---- valid domain names (limits are inclusive) ---------------------------------------- */

TEST allowed_characters(void) {
    load("my_domain.example\na-b.example\nA1_b-2.EXAMPLE.\na\n_dmarc.example.org\n");
    ASSERT(is_blocked("my_domain.example"));
    ASSERT(is_blocked("a-b.example"));
    ASSERT(is_blocked("a1_b-2.example"));
    ASSERT(is_blocked("a"));                                 /* one label */
    ASSERT(is_blocked("x._dmarc.example.org"));
    unload();
    PASS();
}

/* Longest accepted names: label of 63, total 253, 127 labels. */
TEST longest_valid_names(void) {
    char label63[64], total253[300], labels127[300], query[300];

    make_name(label63, 1, 63);
    make_name(labels127, 127, 1);                            /* 127 + 126 dots = 253 */
    snprintf(total253, sizeof(total253), "%.63s.%.63s.%.63s.%.61s", label63, label63, label63, label63);
    ASSERT_EQ_FMT((size_t)253, strlen(total253), "%zu");
    ASSERT_EQ_FMT((size_t)253, strlen(labels127), "%zu");

    char list[1024];
    snprintf(list, sizeof(list), "%s\n%s\n%s.\n", label63, total253, labels127);   /* last one with a dot */
    load(list);
    ASSERT(is_blocked(label63));
    ASSERT(is_blocked(total253));
    ASSERT(is_blocked(labels127));
    snprintf(query, sizeof(query), "x.%s", label63);
    ASSERT(is_blocked(query));
    unload();
    PASS();
}

SUITE(matching) {
    RUN_TEST(assignment_table_for_one_entry);
    RUN_TEST(entry_written_with_dot_and_capitals);
    RUN_TEST(blocked_query_is_nxdomain_without_records);
}

SUITE(line_syntax) {
    RUN_TEST(line_with_address_names_and_comment);
    RUN_TEST(comments_are_cut_at_the_first_hash);
    RUN_TEST(spaces_tabs_and_line_ends);
    RUN_TEST(empty_and_blank_blocklists_block_nothing);
}

SUITE(skipped_tokens) {
    RUN_TEST(first_token_with_colon_is_skipped);
    RUN_TEST(digits_and_dots_tokens_are_ignored);
    RUN_TEST(names_that_start_with_digits_are_blocked);
    RUN_TEST(hosts_header_names_are_ignored);
    RUN_TEST(names_next_to_header_names_are_not_ignored);
}

SUITE(valid_names) {
    RUN_TEST(allowed_characters);
    RUN_TEST(longest_valid_names);
}

GREATEST_MAIN_DEFS();

int main(int argc, char **argv) {
    GREATEST_MAIN_BEGIN();
    RUN_SUITE(matching);
    RUN_SUITE(line_syntax);
    RUN_SUITE(skipped_tokens);
    RUN_SUITE(valid_names);
    GREATEST_MAIN_END();
}
