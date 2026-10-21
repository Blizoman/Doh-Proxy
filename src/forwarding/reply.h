#ifndef REPLY_H
#define REPLY_H

#include <sys/socket.h>

typedef enum {
    REPLY_UDP,
    REPLY_TCP
} ReplyKind;

typedef struct {
    ReplyKind kind;
    int fd;

    struct sockaddr_storage client;
    socklen_t client_len;

    void *conn;
} ReplyTarget;

typedef enum {
    TAG_LISTENER,
    TAG_FORWARD,
    TAG_TCP
} TagKind;

typedef struct {
    TagKind kind;
} EpollTag;

#endif