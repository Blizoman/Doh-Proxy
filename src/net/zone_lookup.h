#ifndef ZONE_LOOKUP_H
#define ZONE_LOOKUP_H

#include "dns_parsing.h"
#include "trie.h"
#include "dns_name.h"

typedef struct {
    bool is_local;
    TrieNode *apex;
    TrieNode *owner;
} ZoneLookupResult;

ZoneLookupResult zone_lookup(TrieNode *root, const DNSQuestion *question);

#endif