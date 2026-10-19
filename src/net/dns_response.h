#ifndef DNS_RESPONSE_H
#define DNS_RESPONSE_H

#include <arpa/inet.h>
#include <string.h>
#include "dns_parsing.h"
#include "zone_lookup.h"

typedef enum {
    RCODE_NOERROR  = 0,
    RCODE_FORMERR  = 1,
    RCODE_SERVFAIL = 2,
    RCODE_NXDOMAIN = 3,
    RCODE_NOTIMP   = 4,
    RCODE_REFUSED  = 5
} DNSRcode;

typedef struct {
    uint8_t *buf;   // Response buffer
    size_t cap;     // Buffer capacity
    size_t off;     // Current write offset

    uint16_t an;    // Answer count
    uint16_t ns;    // Authority count
    uint16_t ar;    // Additional count

    bool failed;    // Sticky error -> buff full
} DNSWriter;

size_t dns_build_response(const uint8_t *request, const DNSQuery *query, uint8_t rcode,
                            bool authoritative, uint8_t *response, size_t capacity);

size_t dns_build_local_response(const uint8_t *request, const DNSQuery *query, TrieNode *zone_root,
                                const ZoneLookupResult *zone, uint8_t *response, size_t capacity);

#endif