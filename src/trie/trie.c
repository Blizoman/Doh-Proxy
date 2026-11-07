/**
 * @file        trie.c
 * @brief       Shared DNS trie implementation
 * @author      Andrej Bližnák (xblizna00)
 * @date        26.10.2026
 * @details     Implements trie node allocation, binary search,
 *              ordered insertion, lookup, and recursive cleanup
 *              of DNS zone and blocklist data.
 */
#include "trie.h"

TrieNode* createNode() {
    //- set node details to default -> calloc()
    TrieNode* node = calloc(1 ,sizeof(TrieNode)); 
    if (node == NULL) {
        fprintf(stderr, "Error: Allocation failed!\n");
        exit(EX_OSERR);
    }
    return node;
}
//============================================================

size_t find_child_index(TrieNode *node, char *label_to_find, bool *found) {
    //- [start,end) - 'end is excluded'
    size_t start = 0;
    size_t end = node->count;

    while (start < end) {
        size_t middle = start + (end - start) / 2;
        //- child exists -> found + child_index
        if (strcmp(label_to_find, node->children[middle]->label) == 0) {
            *found = true;
            return middle;
        }
        //- child does not exists -> not_found + position_2_insertion
        //- element (alphabetically) smaller -> middle = end
        if (strcmp(label_to_find, node->children[middle]->label) < 0) {
            end = middle;
        }
        //- element (alphabetically) bigger -> start = middle + 1
        else {
            start = middle + 1;
        }
    }
    *found = false;
    return start;
}
//============================================================

TrieNode* insertNode(TrieNode *root, char **labels, size_t label_count) {
    TrieNode* current = root;
    //- Traverse the DNS labels and reuse existing nodes
    for (size_t i = 0; i < label_count; i++) {
        bool found;
        size_t index = find_child_index(current, labels[i], &found);

        //- Child exists -> go to child and traverse again
        if (found) {
            current = current->children[index];
        }
        //- CHild does not exists -> 
        else {
            //- Node capacity does not allow to insert directly ->
            if (current->count == current->capacity) {
                //- Newborn -> default size = 4
                if (current->capacity == 0) {
                    current->capacity = 4; // starting capacity value
                }
                //- Geometrical |2|4|8|16|32|...
                else {
                    current->capacity *= 2;
                }
                //- Resize, so we can add new children
                TrieNode** tmp = realloc(current->children, current->capacity * sizeof(TrieNode *));
                if (tmp == NULL) {
                    fprintf(stderr, "Error: Allocation failed!\n");
                    exit(EX_OSERR);
                }
                current->children = tmp;
            }

            //- Allocate new node and work-copy of label
            TrieNode* new_node = createNode();
            new_node->label = strdup(labels[i]);

            if (new_node->label == NULL) {
                fprintf(stderr, "Error: Allocation failed!\n");
                exit(EX_OSERR);
            }
            //- move exsiting children to keep alphabetical order of children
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
//============================================================

TrieNode* searchNode(TrieNode *root, char **labels, size_t label_count) {
    TrieNode* current = root;
    //- Traverse the DNS labels and reuse existing nodes
    for (size_t i = 0; i < label_count; i++) {
        bool found;
        size_t index = find_child_index(current, labels[i], &found);
        //- Child does nto exist
        if (! found) {
            return NULL;
        }
        //- Retunr found child index
        current = current->children[index];
    }

    return current;
}
//============================================================

void freeNode(TrieNode *node) {
    if (node != NULL) {
        //- Children, Children storage and label
        for (size_t idx = 0; idx < node->count; idx++) {
            freeNode(node->children[idx]);
        }
        free(node->children);
        free(node->label);
        //- DNS records cleanup
        if (node->zone_data != NULL) {
            //- SOA
            if (node->zone_data->soa != NULL) {
                free(node->zone_data->soa->owner);
                free(node->zone_data->soa->mname);
                free(node->zone_data->soa->rname);
                free(node->zone_data->soa);
            }

            //- NS
            for (size_t idx = 0; idx < node->zone_data->ns.count; idx++) {
                free(node->zone_data->ns.names[idx]);
            }
            free(node->zone_data->ns.names);
            //- A
            for (size_t idx = 0; idx < node->zone_data->a.count; idx++) {
                free(node->zone_data->a.names[idx]);
            }
            free(node->zone_data->a.names);
            //- AAAA
            for (size_t idx = 0; idx < node->zone_data->aaaa.count; idx++) {
                free(node->zone_data->aaaa.names[idx]);
            }
            free(node->zone_data->aaaa.names);

            //- CNAME
            if (node->zone_data->cname != NULL){
                free(node->zone_data->cname->name);
                free(node->zone_data->cname);
            }

            //- MX
            for (size_t idx = 0; idx < node->zone_data->mx_count; idx++) {
                free(node->zone_data->mx[idx].exchange);
            }
            free(node->zone_data->mx);

            free(node->zone_data);
        }
        free(node);
    }
}