/**
 * @file        process.c
 * @brief       DNS query processing and decision logic
 * @author      Andrej Bližnák (xblizna00)
 * @date        9.11.2026
 * @details     Validates DNS queries and decides whether
 *              to answer locally, block or forward them.
 */
#include "process.h"

ProcessResult process_message(ServerContext *ctx, const uint8_t *request, size_t request_len, 
                              uint8_t *response, size_t capacity) {
    //- Initialization
    ProcessResult out = {
        .status = PROCESS_DROP,
        .response_len = 0,
        .rcode = RCODE_SERVFAIL
    };
    //- Initialize and Validate DNS query (1.-8. steps)
    DNSQuery query;
    DNSValidation result = dns_validate_query(request, request_len, &query);
    //- Store query and result inside ProcessResult
    out.query = query;
    out.verdict = VERDICT_INVALID;

    //- Message shorter then 12B / QR = 1 / ... -> DROP
    if (result == DNS_DROP) {
        out.verdict = VERDICT_DROPPED;
        return out;
    }

    //- Prepare response code
    uint8_t rcode = RCODE_SERVFAIL;
    if (result == DNS_FORMERR) {
        rcode = RCODE_FORMERR;
    }
    else if (result == DNS_NOTIMP) {
        rcode = RCODE_NOTIMP;
    }
    else if (result == DNS_REFUSED) {
        rcode = RCODE_REFUSED;
    }
    else if (result == DNS_VALID) {
        ZoneLookupResult zone = zone_lookup(ctx->zone_root, &query.question);
        
        //- (1) - Local zone
        if (zone.is_local) {
            out.response_len = dns_build_local_response(request, &query, ctx->zone_root, &zone, response, capacity);
            if (out.response_len > 0) {
                out.status = PROCESS_READY;
                out.rcode = (uint8_t)((response[3]) & 0x0F); //- Either NOERROR / NXDOMAIN
                out.verdict = VERDICT_LOCAL;
            }
            return out;
        }
        //- (2) - Blocked
        else if (block_lookup(ctx->block_root, &query.question)) {
            rcode = RCODE_NXDOMAIN;
            out.verdict = VERDICT_BLOCKED;
        }
        //- (3) - Forwarded
        else {
            out.status = PROCESS_FORWARD;
            out.verdict = VERDICT_FORWARDED;
            return out;
        }
    }

    //- Response build (for invalid or blocked, falsse -> AA = 0)
    out.response_len = dns_build_response(request, &query, rcode, false, response, capacity);
    if (out.response_len > 0) {
        out.status = PROCESS_READY;
        out.rcode = rcode;
    }

    return out;
}