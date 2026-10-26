#ifndef ZONE_ANSWER_H
#define ZONE_ANSWER_H

#include "dns_response.h"
#include "zone_lookup.h"
//============================================================
#define DNS_TYPE_A 1
#define DNS_TYPE_NS 2
#define DNS_TYPE_CNAME 5
#define DNS_TYPE_SOA 6
#define DNS_TYPE_MX 15
#define DNS_TYPE_AAAA 28
#define DNS_TYPE_ANY 255
//============================================================
typedef struct {
    uint8_t rcode;
    bool add_soa;
    const TrieNode *soa_apex;
} Outcome;
//============================================================

size_t dns_build_local_response(const uint8_t *request, const DNSQuery *query, TrieNode *zone_root,
                                const ZoneLookupResult *zone, uint8_t *response, size_t capacity);

#endif