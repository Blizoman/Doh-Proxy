#include "message.h"
#include "process.h"

bool handle_message(ServerContext *ctx, ReplyTarget *target, const uint8_t *request, 
                    size_t request_len) {
    uint8_t response[65535];

    ProcessResult result = process_message(ctx, request, request_len, response, sizeof(response));

    
    if (target->kind == REPLY_UDP) {
        target->has_opt = result.query.has_opt;
        target->udp_limit = 512;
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

    if (result.status == PROCESS_DROP) {
        log_message(target, &result.query, VERDICT_DROPPED, -1);
        return false;
    }

    if (result.status == PROCESS_FORWARD) {
        if (!forwarder_start(ctx->forwarder, request, request_len, target)) {
            dns_send_servfail(target, request, request_len);
        }
        return true;
    }

    if (result.status == PROCESS_READY && result.response_len > 0) {
        if (!reply_send(target, response, result.response_len)) {
            fprintf(stderr, "Cannot send DNS response\n");
        }
        log_message(target, &result.query, result.verdict, result.rcode);
    }

    return true;
}