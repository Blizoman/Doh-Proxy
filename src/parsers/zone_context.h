/**
 * @file        zone_context.h
 * @brief       DNS zone parser context definitions
 * @author      Andrej Bližnák (xblizna00)
 * @date        25.10.2026
 * @details     Defines the parsing state maintained while loading
 *              a DNS zone file, including origin, TTL, owner,
 *              line tracking, and validation flags.
 */
#ifndef ZONE_CONTEXT_H 
#define ZONE_CONTEXT_H
//============================================================
#include <stdio.h>
#include <stdbool.h>
#include <stdint.h>
//============================================================
#include "trie.h"
//============================================================
#define MAX_SINT 2147483647 // Maximum TTL and SOA MINIMUM 
#define MAX_UINT 4294967295 // Maximum value of SOA serial, refresh, retry and expire.
#define DNS_LABEL_CAPACITY 128
//============================================================
/**
 * @brief Maintains parsing state for a single DNS zone file.
 *
 * The context tracks directives, previously parsed records,
 * and the current zone origin. It references the shared trie
 * where parsed resource records are stored.
 */
typedef struct {
    //-- Zone origin and name resolution
    char *current_origin;    // copy of origin -> 'home.lan.'
    char *origin_storage;    // Copy of current_origin for work -> 'home.lan.'
    char *last_owner;        // Last known owner (eg.: last known current_origin)
                             // Pointers to origin_storage -> | [0] -> 'lan', [1] -> 'home' |
    char *origin_labels[DNS_LABEL_CAPACITY];
    size_t origin_count;     // Number of labels in origin_labels
    //-- Zone storage and diagnostics
    TrieNode *root;          // Pointer to a root node
    const char *filepath;    // For error messages
    //-- Default values and position
    uint32_t default_ttl;    // Default ttl value ($TTL from .zone file is stored here)
    size_t line_num;         // Current line number
    //-- Parser state flags
    bool has_default_ttl;    // Flag activated - if default ttl has been set
    bool seen_record;        // Origin allowed only before first record
    bool seen_soa;           // only 1 SOA record allowed
    bool origin_known;       // Origin can be found trough owner of first record
} ZoneParseContext;

#endif