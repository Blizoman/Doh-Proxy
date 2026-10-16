#ifndef ZONE_RDATA_H
#define ZONE_RDATA_H

#include <arpa/inet.h>

#include "zone_context.h"
#include "zone_list.h"
#include "zone_name.h"
#include "helpers.h"

void parse_soa(ZoneParseContext *ctx, TrieNode *node, const char *resolved_owner, char **saveptr, uint32_t ttl);

void parse_a(ZoneParseContext *ctx, TrieNode *node, uint32_t ttl, char **saveptr);

void parse_aaaa(ZoneParseContext *ctx, TrieNode *node, uint32_t ttl, char **saveptr);

void parse_ns(ZoneParseContext *ctx, TrieNode *node, uint32_t ttl, char **saveptr);

void parse_mx(ZoneParseContext *ctx, TrieNode *node, uint32_t ttl, char **saveptr);

void parse_cname(ZoneParseContext *ctx, TrieNode *node, uint32_t ttl, char **saveptr);

#endif