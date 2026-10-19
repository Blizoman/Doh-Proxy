#include "trie.h"

TrieNode* createNode() {
    TrieNode* node = calloc(1 ,sizeof(TrieNode));
    if (node == NULL) {
        fprintf(stderr, "Error: Allocation failed!\n");
        exit(EX_OSERR);
    }
    return node;
}

size_t find_child_index(TrieNode *node, char *label_to_find, bool *found) {

    size_t start = 0;
    size_t end = node->count;

    while (start < end) {
        size_t middle = start + (end - start) / 2;
        if (strcmp(label_to_find, node->children[middle]->label) == 0) {
            *found = true;
            return middle;
        }

        if (strcmp(label_to_find, node->children[middle]->label) < 0) {
            end = middle;
        }
        else {
            start = middle + 1;
        }
    }
    *found = false;
    return start;
}

TrieNode* insertNode(TrieNode *root, char **labels, size_t label_count) {
    TrieNode* current = root;

    for (size_t i = 0; i < label_count; i++) {
        bool found;
        size_t index = find_child_index(current, labels[i], &found);

        if (found) {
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

            if (new_node->label == NULL) {
                fprintf(stderr, "Error: Allocation failed!\n");
                exit(EX_OSERR);
            }

            for (size_t j = current->count; j > index; j--) {
                current->children[j] = current->children[j - 1];
            }

            current->children[index] = new_node;
            current->count++;

            current = new_node;
        }
        
    }

    return current;
}

TrieNode* searchNode(TrieNode *root, char **labels, size_t label_count) {
    TrieNode* current = root;

    for (size_t i = 0; i < label_count; i++) {
        bool found;
        size_t index = find_child_index(current, labels[i], &found);

        if (! found) {
            return NULL;
        }
        
        current = current->children[index];
    }

    return current;
}

void freeNode(TrieNode *node) {
    if (node != NULL) {
        for (size_t idx = 0; idx < node->count; idx++) {
            freeNode(node->children[idx]);
        }

        free(node->children);
        free(node->label);
        if (node->zone_data != NULL) {
            
            // SOA
            if (node->zone_data->soa != NULL) {
                free(node->zone_data->soa->owner);
                free(node->zone_data->soa->mname);
                free(node->zone_data->soa->rname);
                free(node->zone_data->soa);
            }

            // NS
            for (size_t idx = 0; idx < node->zone_data->ns.count; idx++) {
                free(node->zone_data->ns.names[idx]);
            }
            free(node->zone_data->ns.names);

            // A
            for (size_t idx = 0; idx < node->zone_data->a.count; idx++) {
                free(node->zone_data->a.names[idx]);
            }
            free(node->zone_data->a.names);

            // AAAA
            for (size_t idx = 0; idx < node->zone_data->aaaa.count; idx++) {
                free(node->zone_data->aaaa.names[idx]);
            }
            free(node->zone_data->aaaa.names);

            // CNAME
            if (node->zone_data->cname != NULL){
                free(node->zone_data->cname->name);
                free(node->zone_data->cname);
            }

            // MX
            for (size_t idx = 0; idx < node->zone_data->mx_count; idx++) {
                free(node->zone_data->mx[idx].exchange);
            }
            free(node->zone_data->mx);

            free(node->zone_data);
        }

        free(node);
    }
}