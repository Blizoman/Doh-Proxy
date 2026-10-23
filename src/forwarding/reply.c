#include "reply.h"

bool dns_send_servfail(ReplyTarget *target, uint8_t *request, size_t received) {
    if (target == NULL || request == NULL) {
        return false;
    }
    
    DNSQuery query;
    if (dns_validate_query(request, (size_t)received, &query) != DNS_VALID) {
        return false;
    }

    uint8_t response[65535];

    size_t response_len = dns_build_response(request, &query, RCODE_SERVFAIL, false, response, sizeof(response));
    if (response_len == 0) {
        return false;
    }
    return reply_send(target, response, response_len);
}

bool reply_send(const ReplyTarget *target, const uint8_t *response, size_t response_len) {
    if (target == NULL || response == NULL) {
        return false;
    }

    if (target->kind != REPLY_UDP) {    // TODO: tcp
        return false;
    }
    ssize_t sent = sendto(target->fd, response, response_len, 0, (struct sockaddr *)&target->client, target->client_len);
    
    if (sent < 0 || (size_t)sent != response_len) {
        return false;
    }
    
    return true;
}