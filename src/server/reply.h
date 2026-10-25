#ifndef REPLY_H
#define REPLY_H

#include <sys/socket.h>
#include <stdbool.h>
#include <stdint.h>
#include <stdlib.h>

#include "dns_parsing.h"
#include "dns_response.h"


typedef enum {
    REPLY_UDP,
    REPLY_TCP
} ReplyKind;

typedef struct {
    size_t udp_limit;
    bool has_opt;

    ReplyKind kind;
    int fd;

    struct sockaddr_storage client;
    socklen_t client_len;

    void *conn;
    int epoll_fd;
} ReplyTarget;

typedef enum {
    TAG_LISTENER,
    TAG_FORWARD,
    TAG_TCP
} TagKind;

typedef struct {
    TagKind kind;
} EpollTag;

bool dns_send_servfail(ReplyTarget *target, const uint8_t *request, size_t received);

bool reply_send(const ReplyTarget *target, const uint8_t *response, size_t response_len);


#endif