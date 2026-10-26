/**
 * @file        block_lookup.c
 * @brief       DNS blocklist lookup implementation
 * @author      Andrej Bližnák (xblizna00)
 * @date        26.10.2026
 * @details     Checks DNS queries against blocked domain names
 *              stored in the shared trie, including all
 *              subdomains of blocked entries.
 */
#include "block_lookup.h"

bool block_lookup(TrieNode *root, const DNSQuestion *question) {
    char storage[DNS_STORAGE_CAPACITY];
    char *labels[DNS_LABEL_CAPACITY];
    size_t count = 0;   // number of consumed labels

    // Convert Ex.: [3][w][w][w] -> "www\0"
    if (!question_to_labels(question, storage, sizeof(storage), labels, DNS_LABEL_CAPACITY, &count)) {
        return false;
    }

    //- Search in trie
    TrieNode *current = root;
    for (size_t idx = 0; idx < count; idx++) {
        bool found = false;
        //- Find child index and set boolean if it succeed
        size_t child_idx = find_child_index(current, labels[idx], &found);
        if (!found) {
            return false;
        }
        //- move to next child and chcekc for if child is blocked
        current = current->children[child_idx];
        if (current->is_blocked) {
            return true;
        }
    }
    //- Otherwise, name is not blocked
    return false;
}