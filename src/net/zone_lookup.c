#include "zone_lookup.h"

ZoneLookupResult zone_lookup(TrieNode *root, const DNSQuestion *question) {
    ZoneLookupResult result = {0};

    char storage[256];
    char *labels[128];
    size_t count = 0; // number of consumed labels
    bool full_match = true; // Set owner if all labels were found

    // Convert Ex.: [3][w][w][w] -> "www\0"
    if (!question_to_labels(question, storage, sizeof(storage), labels, 128, &count)) {
        return result;
    }

    TrieNode *current = root;
    for (size_t idx = 0; idx < count; idx++) {
        bool found = false;
        // Find child index and set boolean if it succeed
        size_t child_idx = find_child_index(current, labels[idx], &found);
        if (!found) {
            full_match = false;
            break;
        }
        // move to next child and chcekc for apex of zone
        current = current->children[child_idx];
        if (current->zone_data != NULL && current->zone_data->is_apex) {
            result.apex = current;
        }
    }

    if(result.apex != NULL) {
        result.is_local = true;
    }
    // set owner
    if (full_match && result.is_local) {
        result.owner = current;
    }

    return result;
}