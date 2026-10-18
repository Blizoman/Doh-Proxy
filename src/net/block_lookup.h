#ifndef BLOCK_LOOKUP_H
#define BLOCK_LOOKUP_H

#include "dns_parsing.h"
#include "trie.h"
#include "helpers.h"
#include "dns_name.h"


bool block_lookup(TrieNode *root, const DNSQuestion *question);

#endif