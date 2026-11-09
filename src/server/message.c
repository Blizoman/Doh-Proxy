/**
 * @file        message.c
 * @brief       DNS message handling implementation
 * @author      Andrej Bližnák (xblizna00)
 * @date        9.11.2026
 * @details     Processes received DNS messages, applies
 *              UDP response limits and sends or forwards replies.
 */
#include "message.h"
#include "process.h"

bool handle_message(ServerContext *ctx, ReplyTarget *target, const uint8_t *request, 
                    size_t request_len) {
    //- Create storage buffer
    uint8_t response[65535];
    //- Get a processed DNS message
    ProcessResult result = process_message(ctx, request, request_len, response, sizeof(response));

    //- For UDP, without EDNS, payload is 512B
    if (target->kind == REPLY_UDP) {
        target->has_opt = result.query.has_opt;
        target->udp_limit = 512;
        //- With OPT (EDNS), use its declared value, limited in [512,1232]
        if (target->has_opt) {
            target->udp_limit = result.query.udp_size;

            if (target->udp_limit < 512) {
                target->udp_limit = 512;
            }
            if (target->udp_limit > 1232) {
                target->udp_limit = 1232;
            }
        }
    }

    //- DROP message, (false allows TCP to close connection)
    if (result.status == PROCESS_DROP) {
        log_message(target, &result.query, VERDICT_DROPPED, -1);
        return false;
    }
    //- FORWARD message, start asynchronous DoH
    if (result.status == PROCESS_FORWARD) {
        if (!forwarder_start(ctx->forwarder, request, request_len, target)) {
            dns_send_servfail(target, request, request_len);
        }
        return true;
    }
    //- READY, response ready to be sent
    if (result.status == PROCESS_READY && result.response_len > 0) {
        if (!reply_send(target, response, result.response_len)) {
            fprintf(stderr, "Cannot send DNS response\n");
        }
        log_message(target, &result.query, result.verdict, result.rcode);
    }

    return true;
}