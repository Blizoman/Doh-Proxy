/**
 * @file        zone_lookup.c
 * @brief       DNS zone lookup implementation
 * @author      Andrej Bližnák (xblizna00)
 * @date        26.10.2026
 * @details     Implements DNS name lookup in the shared trie,
 *              selecting the longest matching zone apex and
 *              locating the queried owner.
 */
#include "zone_lookup.h"

/**
 * @brief Find the longest matching zone apex and exact owner.
 *
 * Traverses the trie using reversed DNS labels. The deepest
 * encountered zone apex is retained, even if the full owner
 * name does not exist.
 *
 * @param root Root of the shared DNS trie.
 * @param labels Reversed DNS name labels.
 * @param count Number of labels.
 * @return Zone membership, matching apex, and exact owner node.
 */
static ZoneLookupResult zone_lookup_labels(TrieNode *root, char **labels, size_t count) {
    ZoneLookupResult result = {0};
    //- Track whether the entire DNS name exists as a path in the trie
    bool full_match = true; 
    //- Search in trie
    TrieNode *current = root;
    for (size_t idx = 0; idx < count; idx++) {
        bool found = false;
        //- Find child index and set boolean if it succeed
        size_t child_idx = find_child_index(current, labels[idx], &found);
        if (!found) {
            full_match = false;
            break;
        }
        //- move to next child and chcekc for apex of zone
        current = current->children[child_idx];
        if (current->zone_data != NULL && current->zone_data->is_apex) {
            result.apex = current;
        }
    }

    //- If atleast one apex was found, name belongs into a zone
    if(result.apex != NULL) {
        result.is_local = true;
    }
    //- Update owner
    if (full_match && result.is_local) {
        result.owner = current;
    }

    return result;
}
//============================================================

ZoneLookupResult zone_lookup(TrieNode *root, const DNSQuestion *question) {
    ZoneLookupResult result = {0};
    char storage[DNS_STORAGE_CAPACITY];
    char *labels[DNS_LABEL_CAPACITY];
    size_t count = 0; // number of consumed labels

    // Convert Ex.: [3][w][w][w] -> "www\0"
    if (!question_to_labels(question, storage, sizeof(storage), labels, DNS_LABEL_CAPACITY, &count)) {
        return result;
    }

    return zone_lookup_labels(root, labels, count);
}
//============================================================

ZoneLookupResult zone_lookup_name(TrieNode *root, const char *name) {
    ZoneLookupResult result = {0};
    char storage[DNS_STORAGE_CAPACITY];
    char *labels[DNS_LABEL_CAPACITY];
    size_t count = 0; // number of consumed labels

    if (name == NULL || name[0] == '\0' || strcmp(name, ".") == 0) {
        return result;
    }
    //- |name + '\0'| has to fit into storage
    if (strlen(name) >= sizeof(storage)) {
        return result;
    }
    //- Validate lenght of label, number of labels, accepted signature
    if (!is_token_valid(name)) {
        return result;
    }
    //- Copy name and lowercase it
    strcpy(storage, name);
    to_lowercase(storage);
    //- Split token by dot
    count = split_domain(storage, labels, DNS_LABEL_CAPACITY);
    //- reverse
    change_order(count, labels);

    return zone_lookup_labels(root, labels, count);
}