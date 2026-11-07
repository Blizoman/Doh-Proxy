/* AI-ASSISTED: test cases drafted with an AI assistant. */

/**
 * @file test_blocklist_order.c
 * @brief The set of blocked names must not depend on the ORDER of the blocklist lines (assignment.md,
 *        "Blocklists"): the same entries given sorted, reversed, shuffled, or split over several files
 *        block exactly the same names.
 *
 * The expected result comes from a tiny reference matcher in this file ("equal to an entry or below it
 * on a label boundary, case-insensitively"), so the test does not trust the trie to check itself.
 * It guards any loader that reorders the entries before building the trie (sorting for speed).
 */
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <strings.h>

#include "greatest.h"
#include "test_env.h"

#define MAX_ENTRIES 4096

static TzEnv env;

/* Entries with the awkward cases for a label-wise ordering: '-' sorts before '.', prefixes, depth,
 * the same name twice, capitals, a trailing dot, a parent and its child, digits and underscores. */
static const char *const FIXED[] = {
    "ads.example.com", "ADS.Example.COM.", "tracker.net", "x.tracker.net", "a.b.c.d.e.f.org",
    "h1.example.com", "h1-a.example.com", "h1.x.example.com", "h10.example.com", "h2.example.com",
    "example.org", "www.example.org", "_dmarc.example.org", "my_host.lan", "a", "b.a",
    "xn--abc.cz", "zzz.zzz.zzz", "com.example", "example.example",
};

/* Names to ask about: entries, their subdomains and parents, and near misses. */
static const char *const PROBES[] = {
    "ads.example.com", "x.ads.example.com", "bads.example.com", "example.com", "other.example.com",
    "tracker.net", "deep.x.tracker.net", "racker.net", "tracker.net.evil.com", "net",
    "a.b.c.d.e.f.org", "b.c.d.e.f.org", "f.org", "org", "q.a.b.c.d.e.f.org",
    "h1.example.com", "h1-a.example.com", "h1.x.example.com", "z.h1.x.example.com", "h1-b.example.com",
    "h10.example.com", "h2.example.com", "h3.example.com", "h.example.com", "h1.example.org",
    "example.org", "www.example.org", "sub.www.example.org", "mail.example.org", "_dmarc.example.org",
    "x._dmarc.example.org", "my_host.lan", "lan", "a", "b.a", "c.b.a", "b", "xn--abc.cz", "cz",
    "zzz.zzz.zzz", "zzz.zzz", "zzz", "com.example", "example", "example.example", "a.example.example",
    "h100.example.com", "H1.EXAMPLE.COM", "unrelated.test", "r1.generated.test", "r4000.generated.test",
};

/** Reference: is @p name equal to @p entry or below it on a label boundary? (case-insensitive) */
static bool covered_by(const char *name, const char *entry) {
    size_t nlen = strlen(name), elen = strlen(entry);
    if (nlen > 0 && name[nlen - 1] == '.') nlen--;
    if (elen > 0 && entry[elen - 1] == '.') elen--;
    if (nlen < elen) return false;
    if (strncasecmp(name + nlen - elen, entry, elen) != 0) return false;
    return nlen == elen || name[nlen - elen - 1] == '.';
}

static bool expected_blocked(const char *const *entries, size_t count, const char *name) {
    for (size_t i = 0; i < count; i++) {
        if (covered_by(name, entries[i])) return true;
    }
    return false;
}

/** Build the text of a blocklist: one entry per line in the given order, with a changing line style. */
static char *make_text(const char *const *entries, const size_t *order, size_t from, size_t to) {
    char *text = malloc((to - from) * 300 + 16);
    size_t pos = 0;
    for (size_t i = from; i < to; i++) {
        const char *entry = entries[order[i]];
        switch (i % 4) {
        case 0:  pos += (size_t)sprintf(text + pos, "%s\n", entry); break;
        case 1:  pos += (size_t)sprintf(text + pos, "0.0.0.0 %s # c\n", entry); break;
        case 2:  pos += (size_t)sprintf(text + pos, ":: %s\r\n", entry); break;
        default: pos += (size_t)sprintf(text + pos, "\t%s\t\n", entry); break;
        }
    }
    text[pos] = '\0';
    return text;
}

static void shuffle(size_t *order, size_t count, unsigned seed) {
    srand(seed);
    for (size_t i = count; i > 1; i--) {
        size_t j = (size_t)rand() % i;
        size_t tmp = order[i - 1]; order[i - 1] = order[j]; order[j] = tmp;
    }
}

static const char *const *sort_entries;
static int compare_order(const void *a, const void *b) {
    return strcmp(sort_entries[*(const size_t *)a], sort_entries[*(const size_t *)b]);
}

/**
 * Load @p entries in the given @p order, split over @p files files, then check every probe against
 * the reference. Fails with the name of the first probe that disagrees.
 */
static enum greatest_test_res check_order(const char *const *entries, size_t count, const size_t *order,
                                          size_t files, const char *const *probes, size_t probe_count) {
    char path[64];

    memset(&env, 0, sizeof(env));
    env.ctx.zone_root = createNode();
    env.ctx.block_root = createNode();
    for (size_t f = 0; f < files; f++) {
        char *text = make_text(entries, order, count * f / files, count * (f + 1) / files);
        ASSERT(tz_write_temp(text, path));
        load_blocklist(env.ctx.block_root, path);
        unlink(path);
        free(text);
    }
    for (size_t i = 0; i < probe_count; i++) {
        bool blocked = tz_ask(&env, probes[i], 1).verdict == VERDICT_BLOCKED;
        if (blocked != expected_blocked(entries, count, probes[i])) {
            tz_free(&env);
            FAILm(probes[i]);
        }
    }
    tz_free(&env);
    return GREATEST_TEST_RES_PASS;
}

static void identity(size_t *order, size_t count) {
    for (size_t i = 0; i < count; i++) order[i] = i;
}

/* The fixed entries in four orders: as written, sorted, reversed, shuffled (several seeds). */
TEST fixed_entries_give_the_same_result_in_every_order(void) {
    size_t count = sizeof(FIXED) / sizeof(FIXED[0]);
    size_t probes = sizeof(PROBES) / sizeof(PROBES[0]);
    size_t order[64];

    identity(order, count);
    CHECK_CALL(check_order(FIXED, count, order, 1, PROBES, probes));

    sort_entries = FIXED;
    qsort(order, count, sizeof(order[0]), compare_order);
    CHECK_CALL(check_order(FIXED, count, order, 1, PROBES, probes));

    for (size_t i = 0; i < count; i++) order[i] = count - 1 - i;
    sort_entries = FIXED;
    CHECK_CALL(check_order(FIXED, count, order, 1, PROBES, probes));

    for (unsigned seed = 1; seed <= 20; seed++) {
        identity(order, count);
        shuffle(order, count, seed);
        CHECK_CALL(check_order(FIXED, count, order, 1, PROBES, probes));
    }
    PASS();
}

/* The same entries split over 2, 3 and 7 files (each file in its own shuffled order): several -b. */
TEST entries_split_over_several_files_give_the_same_result(void) {
    size_t count = sizeof(FIXED) / sizeof(FIXED[0]);
    size_t probes = sizeof(PROBES) / sizeof(PROBES[0]);
    size_t order[64];
    static const size_t splits[] = {2, 3, 7};

    for (size_t s = 0; s < sizeof(splits) / sizeof(splits[0]); s++) {
        for (unsigned seed = 1; seed <= 5; seed++) {
            identity(order, count);
            shuffle(order, count, seed * 31u + (unsigned)s);
            CHECK_CALL(check_order(FIXED, count, order, splits[s], PROBES, probes));
        }
    }
    PASS();
}

/* 4000 generated names (siblings under a few parents, numbered so that numeric and text order differ)
 * in ascending, descending and shuffled order. */
TEST many_generated_entries_give_the_same_result_in_every_order(void) {
    static char names[MAX_ENTRIES][48];
    static const char *entries[MAX_ENTRIES];
    static size_t order[MAX_ENTRIES];
    const char *probes[] = {
        "r1.generated.test", "r10.generated.test", "r4000.generated.test", "r4001.generated.test",
        "x.r999.generated.test", "r.generated.test", "generated.test", "t7.other.generated.test",
        "t8.other.generated.test", "t3999.other.generated.test", "sub.t12.other.generated.test", "other.generated.test",
        "u1.third.test", "u3999.third.test", "u4000.third.test", "third.test",
    };
    size_t count = 0;

    for (int i = 1; i <= 2000; i++) snprintf(names[count++], sizeof(names[0]), "r%d.generated.test", i);
    for (int i = 1; i <= 1500; i++) snprintf(names[count++], sizeof(names[0]), "t%d.other.generated.test", i);
    for (int i = 1; i <= 500; i++) snprintf(names[count++], sizeof(names[0]), "u%d.third.test", i);
    for (size_t i = 0; i < count; i++) entries[i] = names[i];

    identity(order, count);
    CHECK_CALL(check_order(entries, count, order, 1, probes, sizeof(probes) / sizeof(probes[0])));

    for (size_t i = 0; i < count; i++) order[i] = count - 1 - i;
    CHECK_CALL(check_order(entries, count, order, 1, probes, sizeof(probes) / sizeof(probes[0])));

    for (unsigned seed = 1; seed <= 3; seed++) {
        identity(order, count);
        shuffle(order, count, seed);
        CHECK_CALL(check_order(entries, count, order, 4, probes, sizeof(probes) / sizeof(probes[0])));
    }
    PASS();
}

/* Duplicates and the same name in different spellings (capitals, trailing dot) are one entry. */
TEST duplicate_entries_do_not_change_the_result(void) {
    static const char *const dup[] = {"ads.example.com", "ADS.EXAMPLE.COM", "ads.example.com.", "ads.example.com",
                                      "Ads.Example.Com.", "x.ads.example.com"};
    static const char *const probes[] = {"ads.example.com", "y.ads.example.com", "bads.example.com", "example.com"};
    size_t order[8];

    identity(order, 6);
    CHECK_CALL(check_order(dup, 6, order, 1, probes, 4));
    for (size_t i = 0; i < 6; i++) order[i] = 5 - i;
    CHECK_CALL(check_order(dup, 6, order, 2, probes, 4));
    PASS();
}

SUITE(blocklist_order) {
    RUN_TEST(fixed_entries_give_the_same_result_in_every_order);
    RUN_TEST(entries_split_over_several_files_give_the_same_result);
    RUN_TEST(many_generated_entries_give_the_same_result_in_every_order);
    RUN_TEST(duplicate_entries_do_not_change_the_result);
}

GREATEST_MAIN_DEFS();

int main(int argc, char **argv) {
    GREATEST_MAIN_BEGIN();
    RUN_SUITE(blocklist_order);
    GREATEST_MAIN_END();
}
