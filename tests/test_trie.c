/* AI-ASSISTED: test cases drafted with an AI assistant. */

/**
 * @file test_trie.c
 * @brief Direct tests of the label trie shared by zones and blocklists (src/trie/trie.c): insertion,
 *        lookup, the sorted order of children that binary search relies on, and clean-up.
 *
 * Zone and blocklist behaviour on top of the trie is tested in the other modules; here only the
 * data structure itself. Memory errors and leaks are caught by the sanitizers of `make test`.
 */
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

#include "greatest.h"
#include "trie.h"

/* Labels are given in trie order (TLD first): "com", "example", "www" for www.example.com. */

/* Inserting creates the path; inserting the same name again returns the same node; lookup finds it
 * and returns NULL for names that were never inserted. */
TEST insert_and_search(void) {
    TrieNode *root = createNode();
    char com[] = "com", example[] = "example", www[] = "www", other[] = "other", org[] = "org";
    char *name[] = {com, example, www};
    char *parent[] = {com, example};
    char *missing_leaf[] = {com, example, other};
    char *missing_tld[] = {org};

    TrieNode *node = insertNode(root, name, 3);
    ASSERT(node != NULL);
    ASSERT_EQ(node, insertNode(root, name, 3));              /* no duplicate node */
    ASSERT_EQ(node, searchNode(root, name, 3));

    TrieNode *mid = searchNode(root, parent, 2);             /* intermediate nodes exist ... */
    ASSERT(mid != NULL);
    ASSERT_FALSE(mid->is_blocked);                           /* ... but carry no data */
    ASSERT_EQ((size_t)1, mid->count);

    ASSERT_EQ(NULL, searchNode(root, missing_leaf, 3));
    ASSERT_EQ(NULL, searchNode(root, missing_tld, 1));
    ASSERT_EQ(root, searchNode(root, name, 0));              /* zero labels = the root */
    freeNode(root);
    PASS();
}

/* Children are kept sorted whatever the insertion order; this is what binary search needs. */
TEST children_are_sorted_in_any_insertion_order(void) {
    enum { N = 300 };
    static char labels[N][12];
    TrieNode *root = createNode();
    char top[] = "test";

    for (unsigned seed = 1; seed <= 3; seed++) {
        size_t order[N];
        for (size_t i = 0; i < N; i++) order[i] = i;
        if (seed > 1) {                                       /* seed 1 = ascending, others shuffled */
            srand(seed);
            for (size_t i = N; i > 1; i--) {
                size_t j = (size_t)rand() % i, t = order[i - 1];
                order[i - 1] = order[j];
                order[j] = t;
            }
        }
        freeNode(root);
        root = createNode();
        for (size_t i = 0; i < N; i++) {
            snprintf(labels[order[i]], sizeof(labels[0]), "h%zu", order[i] * 7);
        }
        for (size_t i = 0; i < N; i++) {
            char *name[] = {top, labels[order[i]]};
            insertNode(root, name, 2);
        }

        char *parent[] = {top};
        TrieNode *test = searchNode(root, parent, 1);
        ASSERT_EQ((size_t)N, test->count);
        for (size_t i = 1; i < test->count; i++) {
            ASSERT(strcmp(test->children[i - 1]->label, test->children[i]->label) < 0);
        }
        for (size_t i = 0; i < N; i++) {                      /* every label is found again */
            char *name[] = {top, labels[i]};
            ASSERT(searchNode(root, name, 2) != NULL);
        }
    }
    freeNode(root);
    PASS();
}

/* find_child_index: the index of a match, or the position where the label would be inserted. */
TEST find_child_index_reports_match_and_insertion_point(void) {
    TrieNode *root = createNode();
    char b[] = "b", d[] = "d", f[] = "f";
    char *nb[] = {b}, *nd[] = {d}, *nf[] = {f};
    bool found;

    insertNode(root, nf, 1);
    insertNode(root, nb, 1);
    insertNode(root, nd, 1);                                 /* children: b, d, f */

    char a[] = "a", c[] = "c", e[] = "e", g[] = "g";
    ASSERT_EQ((size_t)1, find_child_index(root, d, &found));
    ASSERT(found);
    ASSERT_EQ((size_t)0, find_child_index(root, a, &found));
    ASSERT_FALSE(found);
    ASSERT_EQ((size_t)1, find_child_index(root, c, &found));
    ASSERT_FALSE(found);
    ASSERT_EQ((size_t)2, find_child_index(root, e, &found));
    ASSERT_FALSE(found);
    ASSERT_EQ((size_t)3, find_child_index(root, g, &found));
    ASSERT_FALSE(found);
    freeNode(root);
    PASS();
}

/* Limits of the structure: 127 labels deep, and more siblings than the initial capacity (growth). */
TEST deep_names_and_many_siblings(void) {
    TrieNode *root = createNode();
    char one[] = "a";
    char *deep[127];

    for (size_t i = 0; i < 127; i++) deep[i] = one;
    TrieNode *leaf = insertNode(root, deep, 127);
    ASSERT_EQ(leaf, searchNode(root, deep, 127));
    char *too_deep[128];
    for (size_t i = 0; i < 128; i++) too_deep[i] = one;
    ASSERT_EQ(NULL, searchNode(root, too_deep, 128));         /* one label deeper does not exist */

    static char sibling[1000][8];
    for (int i = 0; i < 1000; i++) {
        snprintf(sibling[i], sizeof(sibling[0]), "s%d", i);
        char *name[] = {sibling[i]};
        insertNode(root, name, 1);
    }
    ASSERT_EQ((size_t)1001, root->count);                    /* "a" plus 1000 siblings */
    ASSERT(root->capacity >= root->count);
    freeNode(root);
    PASS();
}

/* freeNode accepts NULL, and frees a node that carries blocklist/zone data without a crash or leak. */
TEST free_handles_null_and_nodes_with_data(void) {
    freeNode(NULL);

    TrieNode *root = createNode();
    char com[] = "com", name_label[] = "example";
    char *name[] = {com, name_label};
    TrieNode *node = insertNode(root, name, 2);
    node->is_blocked = true;
    node->zone_data = calloc(1, sizeof(ZoneData));
    ASSERT(node->zone_data != NULL);
    node->zone_data->a.names = malloc(sizeof(char *));
    node->zone_data->a.names[0] = strdup("192.0.2.1");
    node->zone_data->a.count = 1;
    node->zone_data->cname = calloc(1, sizeof(CNAMERecord));
    node->zone_data->cname->name = strdup("target.example.com.");
    freeNode(root);                                           /* LeakSanitizer reports anything missed */
    PASS();
}

SUITE(trie) {
    RUN_TEST(insert_and_search);
    RUN_TEST(children_are_sorted_in_any_insertion_order);
    RUN_TEST(find_child_index_reports_match_and_insertion_point);
    RUN_TEST(deep_names_and_many_siblings);
    RUN_TEST(free_handles_null_and_nodes_with_data);
}

GREATEST_MAIN_DEFS();

int main(int argc, char **argv) {
    GREATEST_MAIN_BEGIN();
    RUN_SUITE(trie);
    GREATEST_MAIN_END();
}
