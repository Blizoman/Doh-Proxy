#include "process.h"

ProcessResult process_message(ServerContext *ctx, const uint8_t *request, size_t request_len, 
                              uint8_t *response, size_t capacity) {
    ProcessResult out = {
        .status = PROCESS_DROP,
        .response_len = 0,
        .rcode = RCODE_SERVFAIL
    };
    // Validate DNS query (1.-8. steps)
    DNSQuery query;
    DNSValidation result = dns_validate_query(request, request_len, &query);
    out.query = query;
    out.verdict = VERDICT_INVALID;


    if (result == DNS_DROP) {
        out.verdict = VERDICT_DROPPED;
        return out;
    }

    // Prepare response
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

        if (zone.is_local) { // TODO: PROCESS_DROP moze viest na fial aj ked je platny 
            out.response_len = dns_build_local_response(request, &query, ctx->zone_root, &zone, response, capacity);
            if (out.response_len > 0) {
                out.status = PROCESS_READY;
                out.rcode = (uint8_t)((response[3]) & 0x0F);
                out.verdict = VERDICT_LOCAL;
            }
            return out;
        }
        else if (block_lookup(ctx->block_root, &query.question)) {
            rcode = RCODE_NXDOMAIN;
            out.verdict = VERDICT_BLOCKED;
        }
        else {
            out.status = PROCESS_FORWARD;
            out.verdict = VERDICT_FORWARDED;
            return out;
        }
    }

    out.response_len = dns_build_response(request, &query, rcode, false, response, capacity);
    if (out.response_len > 0) {
        out.status = PROCESS_READY;
        out.rcode = rcode;
    }

    return out;
}