/**
 * @file        zone_lookup.h
 * @brief       DNS zone lookup interface
 * @author      Andrej Bližnák (xblizna00)
 * @date        26.10.2026
 * @details     Declares functions for locating DNS names and
 *              determining their membership in loaded zones.
 */
#ifndef ZONE_LOOKUP_H
#define ZONE_LOOKUP_H
//============================================================
#include "dns_parsing.h"
#include "trie.h"
#include "dns_name.h"
#include "helpers.h"
//============================================================
#define DNS_LABEL_CAPACITY 128
#define DNS_STORAGE_CAPACITY 256
//============================================================
typedef struct {
    bool is_local;
    TrieNode *apex;
    TrieNode *owner;
} ZoneLookupResult;
//============================================================
/**
 * @brief Look up a DNS question in the loaded zones.
 * @param root Root of the shared DNS trie.
 * @param question Parsed DNS question.
 * @return Zone membership, matching apex, and owner node.
 */
ZoneLookupResult zone_lookup(TrieNode *root, const DNSQuestion *question);
//============================================================
/**
 * @brief Look up an absolute DNS name in the loaded zones.
 * @param root Root of the shared DNS trie.
 * @param name Absolute DNS name in text form.
 * @return Zone membership, matching apex, and owner node.
 */
ZoneLookupResult zone_lookup_name(TrieNode *root, const char *name);

#endif