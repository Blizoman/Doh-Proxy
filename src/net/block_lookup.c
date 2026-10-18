#include "block_lookup.h"

bool block_lookup(TrieNode *root, DNSQuestion *question) {
    char storage[256];
    char *labels[128];

    size_t offset = 0;   // offset for QNAME readout
    size_t position = 0; // offset for storage writeout
    size_t count = 0;   // number of consumed labels
    bool name_ended = false;

    // Ex.: [3][w][w][w][7][e][x][a][m][p][l][e][3][c][o][m][0]
    while (offset < question->name_length) {
        uint8_t label_length = question->name[offset];
        // QNAME must end with exactly one zero-length label
        if (label_length == 0) {
            name_ended = true;
            if (offset + 1 != question->name_length) {
                return false;
            }
            break;
        }
        // Whole label must be inside DNS name
        if (offset + 1 + label_length > question->name_length) {
            return false;
        }
        // overflow control `labels[128]`
        if (count >= 128) {
            return false;
        }
        // storage space control (label+'\0')
        if (position + label_length + 1 > sizeof(storage)) {
            return false;
        }

        // Copy into storage
        labels[count] = &storage[position];
        if (memchr(question->name + offset + 1, '\0', label_length) != NULL) {
            return false;
        }
        memcpy(storage + position, question->name + offset + 1, label_length);

        // update possition
        position += label_length; 
        storage[position++] = '\0'; // for trie 'strcmp()'

        // -> lowercase
        to_lowercase(labels[count]);
        offset += (label_length + 1);
        count++;
    }
    if (!name_ended) {
        return false;
    }

    // Reverse labels for trie lookup
    change_order(count, labels);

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