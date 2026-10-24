#ifndef ZONE_LOOKUP_H
#define ZONE_LOOKUP_H

#include "dns_parsing.h"
#include "trie.h"
#include "dns_name.h"
#include "helpers.h"


typedef struct {
    bool is_local;
    TrieNode *apex;
    TrieNode *owner;
} ZoneLookupResult;

ZoneLookupResult zone_lookup(TrieNode *root, const DNSQuestion *question);

ZoneLookupResult zone_lookup_name(TrieNode *root, const char *name);

#endif