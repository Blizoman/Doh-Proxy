#ifndef ZONE_ANSWER_H
#define ZONE_ANSWER_H

#include "dns_response.h"
#include "zone_lookup.h"

size_t dns_build_local_response(const uint8_t *request, const DNSQuery *query, TrieNode *zone_root,
                                const ZoneLookupResult *zone, uint8_t *response, size_t capacity);

#endif