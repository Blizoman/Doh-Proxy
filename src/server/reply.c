/**
 * @file        reply.c
 * @brief       DNS response sending implementation
 * @author      Andrej Bližnák (xblizna00)
 * @date        9.11.2026
 * @details     Sends DNS replies over UDP or TCP,
 *              handles UDP truncation and SERVFAIL responses.
 */
#include "reply.h"
#include "logger.h"
#include "tcp.h"

/**
 * @brief Build a truncated DNS response for UDP.
 *
 * @param response DNS response.
 * @param response_len Response length.
 * @param has_opt EDNS active.
 * @param output Buffer for the truncated response.
 * @param capacity Output buffer capacity.
 * @return Truncated response length, or 0 on failure.
 */
static size_t reply_build_truncated(const uint8_t *response, size_t response_len, bool has_opt,
                                    uint8_t *output, size_t capacity) {
    DNSQuestion question;
    size_t question_end = 0;
    //- Get Question termination
    if (!dns_parse_question(response, response_len, &question, &question_end)) {
        return 0;
    }
    if (question_end > capacity) {
        return 0;
    }
    //- Copy DSN header and question (skip Answer, auth., addit.)
    memcpy(output, response, question_end);
    size_t truncated_len = question_end;

    //- Set TC=1 bit (truncated bit)
    output[2] |= 0x02;

    //- Clear ANCOUNT, NSCOUNT, ARCOUNT
    memset(output + 6, 0, 6);

    //- Add EDNS OPT if in original request
    if (has_opt) {
        const uint8_t opt[11] = {
            0x00,       //- Root owner
            0x00, 0x29, //- TYPE = 41 (OPT)
            0x04, 0xD0, //- CLASS = (UDP payload size)
            0x00,       //- Extended rcode
            0x00,       //- Version
            0x00, 0x00, //- FLAGS
            0x00, 0x00  //- RDLength
        };

        if (capacity - truncated_len < sizeof(opt)) {
            return 0;
        }
        //- Add 11B of OPT record and set ARCOUNT = 1
        memcpy(output + truncated_len, opt, sizeof(opt));
        truncated_len += sizeof(opt);

        output[11] = 1;
    }
    return truncated_len;
}
//============================================================

bool dns_send_servfail(ReplyTarget *target, const uint8_t *request, size_t received) {
    //- Input validation
    if (target == NULL || request == NULL) {
        return false;
    }
    
    //- Validate query
    DNSQuery query;
    if (dns_validate_query(request, (size_t)received, &query) != DNS_VALID) {
        return false;
    }

    uint8_t response[65535];
    //- Create DNS response with RCODE = SERVFAIL, AA = 0
    size_t response_len = dns_build_response(request, &query, RCODE_SERVFAIL, false, response, sizeof(response));
    if (response_len == 0) {
        return false;
    }
    
    //- Send response and write-out in log
    bool sent = reply_send(target, response, response_len);
    log_message(target, &query, VERDICT_FORWARDED, RCODE_SERVFAIL);

    return sent;
}
//============================================================

bool reply_send(const ReplyTarget *target, const uint8_t *response, size_t response_len) {
    if (target == NULL || response == NULL) {
        return false;
    }

    switch (target->kind) {
        //- TCP
        case REPLY_TCP: {
            if (target->conn == NULL) {
                return false;
            }
            return tcp_conn_send((TcpConn *)target->conn, target->epoll_fd, response, response_len);
        }
        //- UDP
        case REPLY_UDP: {
            //- Try to send whole message at once
            //- (DNS Qsection - 255B, Head - 12B, OPT - 11B < 300)
            uint8_t truncated[300]; 
            const uint8_t *data = response;
            size_t length = response_len;

            //- If message passes allowed size -> create a truncated repsosne
            if (response_len > target->udp_limit) {
                length = reply_build_truncated(response, response_len, target->has_opt, truncated, sizeof(truncated));
                if (length == 0 || length > target->udp_limit) {
                    return false;
                }
                data = truncated;
            }

            //- Send UDP datagram to a target cleint
            ssize_t sent = sendto(target->fd, data, length, 0, (struct sockaddr *)&target->client,
                                  target->client_len);
            return sent >= 0 && (size_t)sent == length;
        }
        default: {
            return false;
        }
    }
}