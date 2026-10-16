#ifndef ZONE_CONTEXT_H 
#define ZONE_CONTEXT_H

#include <stdio.h>
#include <stdbool.h>
#include <stdint.h>
#include "trie.h"

#define MAX_SINT 2147483647
#define MAX_UINT 4294967295

typedef struct {
    char *current_origin;    // Canonical copy of origin
    char *origin_storage;    // Copy of current_origin for work
    char *origin_labels[128];// Pointers to origin_storage
    size_t origin_count;     // Number of labels
    char *last_owner;        // Last known owner

    TrieNode *root;          // Pointer to a root node
    const char *filepath;          // For error messages

    uint32_t default_ttl;    // Default ttl value for current records
    size_t line_num;         // Current line number

    bool has_default_ttl; // If default ttl was set
    bool seen_record;     // Origin allowed only before first record
    bool seen_soa;        // only 1 SOA record allowed
    bool origin_known;    // Origin can be found trough owner of first record
} ZoneParseContext;

#endif