#include "zone_lookup.h"

static ZoneLookupResult zone_lookup_labels(TrieNode *root, char **labels, size_t count) {
    ZoneLookupResult result = {0};
    bool full_match = true; // Set owner if all labels were found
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



ZoneLookupResult zone_lookup(TrieNode *root, const DNSQuestion *question) {
    ZoneLookupResult result = {0};
    char storage[256];
    char *labels[128];
    size_t count = 0; // number of consumed labels

    // Convert Ex.: [3][w][w][w] -> "www\0"
    if (!question_to_labels(question, storage, sizeof(storage), labels, 128, &count)) {
        return result;
    }

    return zone_lookup_labels(root, labels, count);
}

ZoneLookupResult zone_lookup_name(TrieNode *root, const char *name) {
    ZoneLookupResult result = {0};
    char storage[256];
    char *labels[128];
    size_t count = 0; // number of consumed labels

    if (name == NULL || name[0] == '\0' || strcmp(name, ".") == 0) {
        return result;
    }

    if (strlen(name) >= sizeof(storage)) {
        return result;
    }
    // Validate lenght of label, number of labels, accepted signature
    if (!is_token_valid(name)) {
        return result;
    }
    // Copy name and lowercase it
    strcpy(storage, name);
    to_lowercase(storage);
    // Split token by dot
    count = split_domain(storage, labels, 128);
    // reverse
    change_order(count, labels);

    return zone_lookup_labels(root, labels, count);
}