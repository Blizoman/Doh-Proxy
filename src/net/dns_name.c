#include "dns_name.h"

bool question_to_labels(const DNSQuestion *question, char *storage, size_t capacity,
                        char **labels, size_t max_labels, size_t *count) {
    size_t offset = 0;   // offset for QNAME readout
    size_t position = 0; // offset for storage writeout
    *count = 0;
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
        if (*count >= max_labels) {
            return false;
        }
        // storage space control (label+'\0')
        if (position + label_length + 1 > capacity) {
            return false;
        }

        // Copy into storage
        labels[*count] = &storage[position];
        if (memchr(question->name + offset + 1, '\0', label_length) != NULL) {
            return false;
        }
        memcpy(storage + position, question->name + offset + 1, label_length);

        // update possition
        position += label_length; 
        storage[position++] = '\0'; // for trie 'strcmp()'

        // -> lowercase
        to_lowercase(labels[*count]);
        offset += (label_length + 1);
        (*count)++;
    }
    if (!name_ended) {
        return false;
    }

    // Reverse labels for trie lookup
    change_order(*count, labels);

    return true;
}