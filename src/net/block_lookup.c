#include "block_lookup.h"

bool block_lookup(TrieNode *root, const DNSQuestion *question) {
    char storage[256];
    char *labels[128];
    size_t count = 0;   // number of consumed labels

    // Convert Ex.: [3][w][w][w] -> "www\0"
    if (!question_to_labels(question, storage, sizeof(storage), labels, 128, &count)) {
        return false;
    }

    TrieNode *current = root;
    for (size_t idx = 0; idx < count; idx++) {
        bool found = false;
        // Find child index and set boolean if it succeed
        size_t child_idx = find_child_index(current, labels[idx], &found);
        if (!found) {
            return false;
        }
        // move to next child and chcekc if he is blocked otherwise continue searching
        current = current->children[child_idx];
        if (current->is_blocked) {
            return true;
        }
    }

    return false;
}