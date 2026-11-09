/**
 * @file        zone_answer.h
 * @brief       Local DNS response generation interface
 * @author      Andrej Bližnák (xblizna00)
 * @date        9.11.2026
 * @details     Defines supported DNS record types, response
 *              outcome information and local answer generation.
 */
#ifndef ZONE_ANSWER_H
#define ZONE_ANSWER_H
//============================================================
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
/**
 * @brief Stores the result of local DNS answer processing.
 *
 * Tracks the response code and whether an SOA record
 * should be included in the authority section.
 */
typedef struct {
    uint8_t rcode;           //- NOERROR or NXDOMAIN
    bool add_soa;            //- Add SOA for NXDOMAIN or NODATA
    const TrieNode *soa_apex;//- Zone apex containing the SOA record
} Outcome;
//============================================================
/**
 * @brief Build an authoritative DNS response from local zones.
 *
 * Writes matching resource records, follows local CNAME
 * chains and adds SOA for negative responses.
 *
 * @param request Original DNS query bytes.
 * @param query Parsed DNS query.
 * @param zone_root Root of the local zone trie.
 * @param zone Result of the local zone lookup.
 * @param response Output buffer for the DNS response.
 * @param capacity Output buffer capacity.
 * @return Response length, or 0 if building fails.
 */
size_t dns_build_local_response(const uint8_t *request, const DNSQuery *query, TrieNode *zone_root,
                                const ZoneLookupResult *zone, uint8_t *response, size_t capacity);

#endif