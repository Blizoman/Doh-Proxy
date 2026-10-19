#ifndef DNS_RESPONSE_H
#define DNS_RESPONSE_H

#include <arpa/inet.h>
#include <string.h>
#include "dns_parsing.h"
#include "zone_lookup.h"
#include "dns_writer.h"

typedef enum {
    RCODE_NOERROR  = 0,
    RCODE_FORMERR  = 1,
    RCODE_SERVFAIL = 2,
    RCODE_NXDOMAIN = 3,
    RCODE_NOTIMP   = 4,
    RCODE_REFUSED  = 5
} DNSRcode;


size_t dns_build_response(const uint8_t *request, const DNSQuery *query, uint8_t rcode,
                            bool authoritative, uint8_t *response, size_t capacity);

size_t dns_build_local_response(const uint8_t *request, const DNSQuery *query, TrieNode *zone_root,
                                const ZoneLookupResult *zone, uint8_t *response, size_t capacity);

bool resp_begin(DNSWriter *w, const uint8_t *request, const DNSQuery *query);

size_t resp_finish(DNSWriter *w, const DNSQuery *query, uint8_t rcode, bool authoritative);

#endif