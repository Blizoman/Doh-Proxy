/**
 * @file        reply.h
 * @brief       DNS reply interface and destination structures
 * @author      Andrej Bližnák (xblizna00)
 * @date        9.11.2026
 * @details     Defines reply targets, transport types,
 *              epoll event tags and response functions.
 */
#ifndef REPLY_H
#define REPLY_H
//============================================================
#include <sys/socket.h>
#include <stdbool.h>
#include <stdint.h>
#include <stdlib.h>
//============================================================
#include "dns_parsing.h"
#include "dns_response.h"
//============================================================
/**
 * @brief Identifies the transport used for a DNS reply.
 */
typedef enum {
    REPLY_UDP,
    REPLY_TCP
} ReplyKind;
//============================================================
/**
 * @brief Stores the destination and transport of a DNS reply.
 */
typedef struct {
    size_t udp_limit; //- Maximum UDP response size
    bool has_opt;     //- EDNS OPT -> udp_limit <= 1232 & >= 512

    ReplyKind kind;   //- UDP | TCP
    int fd;           //- Socket filedescriptor

    struct sockaddr_storage client; //- Client IPv4/IPv6 address
    socklen_t client_len;           //- Length of client

    void *conn;       //- TCP connection pointer
    int epoll_fd;     //- Server epoll descriptor.
} ReplyTarget;
//============================================================
/**
 * @brief Identifies the source of an epoll event.
 */
typedef enum {
    TAG_LISTENER, //- UDP/TCP listening socket
    TAG_FORWARD,  //- Upstream child pipe
    TAG_TCP       //- Active TCP connection
} TagKind;
//============================================================
/**
 * @brief Common event identifier used by the server epoll loop.
 */
typedef struct {
    TagKind kind;
} EpollTag;
//============================================================
/**
 * @brief Send SERVFAIL for a failed upstream request.
 *
 * Builds a DNS error response from the original query,
 * sends it to the client and logs a failure.
 *
 * @param target Client reply destination.
 * @param request Original DNS query.
 * @param received Query length.
 * @return True if sending succeeded, false otherwise.
 */
bool dns_send_servfail(ReplyTarget *target, const uint8_t *request, size_t received);
//============================================================
/**
 * @brief Send a DNS response over UDP or TCP.
 *
 * Uses TCP connection buffering for TCP replies.
 * For UDP, truncates responses passing the client`s
 * payload size before sending the datagram.
 *
 * @param target Client reply destination.
 * @param response DNS response bytes.
 * @param response_len Response length.
 * @return True if accepted for sending, false on failure.
 */
bool reply_send(const ReplyTarget *target, const uint8_t *response, size_t response_len);


#endif