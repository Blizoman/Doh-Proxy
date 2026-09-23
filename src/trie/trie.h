#ifndef TRIE_H
#define TRIE_H

#include <stdio.h>
#include <stdbool.h>
#include <stdlib.h>
#include <sysexits.h>
#include <string.h>

typedef struct ZoneData {
    int ttl;
    char *ip;
} ZoneData;

typedef struct TrieNode {
    char *label;        // One single element of of domain
    bool is_blocked;    
    ZoneData *zone_data; // ptr for filled struct (TTL, ip,...)
    struct TrieNode **children; // lower level of nodes
    size_t count;       // actual number of children
    size_t capacity;    // actual capacity of list
} TrieNode;

TrieNode* createNode();

size_t find_child_index(TrieNode *node, char *label_to_find, bool *found);

TrieNode* insertNode(TrieNode *root, char **labels, size_t label_count);

TrieNode* searchNode(TrieNode *root, char **labels, size_t label_count);

void freeNode(TrieNode *node);

#endif TRIE_H