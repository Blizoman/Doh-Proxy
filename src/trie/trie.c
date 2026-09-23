#include "trie.h"

TrieNode* createNode() {
    TrieNode* node = calloc(1 ,sizeof(TrieNode));
    if (node == NULL) {
        fprintf(stderr, "Error: Allocation failed!\n");
        exit(EX_OSERR);
    }
    return node;
}

int find_child_index(TrieNode *node, char *label_to_find) {
    for (size_t idx = 0; idx < node->count; idx++) {
        if (strcmp(node->children[idx]->label, label_to_find) == 0){
            return idx;
        }
    }
    return -1;
}

TrieNode* insertNode(TrieNode *root, char **labels, size_t label_count) {
    TrieNode* current = root;

    for (size_t i = 0; i < label_count; i++) {
        int index = find_child_index(current, labels[i]);

        if (index != -1) {
            current = current->children[index];
        }
        else {
            if (current->count == current->capacity) {
                if (current->capacity == 0) {
                    current->capacity = 4; // starting capacity value
                }
                else {
                    current->capacity *= 2;
                }

                TrieNode** tmp = realloc(current->children, current->capacity * sizeof(TrieNode *));
                if (tmp == NULL) {
                    fprintf(stderr, "Error: Allocation failed!\n");
                    exit(EX_OSERR);
                }

                current->children = tmp;
            }
            TrieNode* new_node = createNode();
            new_node->label = strdup(labels[i]);
            current->children[current->count] = new_node; //TODO: zoradit 
            current->count++;

            current = new_node;
        }
        
    }

    return current;
}