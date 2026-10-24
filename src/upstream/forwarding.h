#ifndef FORWARDING_H
#define FORWARDING_H

#include <unistd.h>
#include <sys/types.h>
#include <sys/wait.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <errno.h>
#include <signal.h>
#include <sys/epoll.h>
#include <fcntl.h>
#include <time.h>
#include <limits.h>

#include "doh.h"
#include "reply.h"
#include "dns_response.h"
#include "logger.h"
#include "io.h"


typedef struct {
    EpollTag tag;

    bool active;
    pid_t pid;
    int pipe_fd;

    uint8_t *request;
    size_t request_len;

    uint8_t header[2];
    size_t header_got;

    uint8_t *response;
    size_t response_len;
    size_t received;

    ReplyTarget target;
} PendingRequest;

typedef struct {
    const Config *config;
    int epoll_fd;

    size_t max_pending;
    PendingRequest *pending;
    size_t count;
} Forwarder;


Forwarder *forward_create(const Config *config, int epoll_fd, size_t max_pending);

bool forwarder_start(Forwarder *forwarder, const uint8_t *request, size_t request_len, const ReplyTarget *target);

void forwarder_on_event(Forwarder *forwarder, EpollTag *tag, uint32_t events);

//int forwarder_timeout_ms(Forwarder *forwarder);

//void forwarder_expire(Forwarder *forwarder);

void forwarder_shutdown(Forwarder *forwarder);

void forwarder_destroy(Forwarder *forwarder);

#endif