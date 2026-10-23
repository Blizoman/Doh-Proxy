#include "server.h"

static ProcessResult process_message(ServerContext *ctx, const uint8_t *request, size_t request_len, 
                                     uint8_t *response, size_t capacity) {
    ProcessResult out = {
        .status = PROCESS_DROP,
        .response_len = 0,
        .rcode = RCODE_SERVFAIL
    };
    // Validate DNS query (1.-8. steps)
    DNSQuery query;
    DNSValidation result = dns_validate_query(request, request_len, &query);


    if (result == DNS_DROP) {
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

        if (zone.is_local) {
            out.response_len = dns_build_local_response(request, &query, ctx->zone_root, &zone, response, capacity);
            if (out.response_len > 0) {
                out.status = PROCESS_READY;
                out.rcode = (uint8_t)((response[3]) & 0x0F);
            }
            return out;
        }
        else if (block_lookup(ctx->block_root, &query.question)) {
            rcode = RCODE_NXDOMAIN;
        }
        else {
            out.status = PROCESS_FORWARD;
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

void server_run(ServerContext *ctx) {
    // Create list of followed fd`s
    int epfd = epoll_create1(EPOLL_CLOEXEC);
    if (epfd < 0) {
        perror("epoll_create1");
        return;
    }

    Forwarder *forwarder = forward_create(ctx->config, epfd, 128);
    if (forwarder == NULL) {
        fprintf(stderr, "Cannot initialize forwarding\n");
        close(epfd);
        return;
    }


    for (size_t idx = 0; idx < ctx->sockets->count; idx++) {
        SocketInfo *sock = &ctx->sockets->items[idx];

        // RN only UDP
        if (sock->type != SOCK_DGRAM) {
            continue;
        }

        struct epoll_event event = {
            .events = EPOLLIN,
            .data.ptr = &sock->tag // Load after fd wakes up
        };

        if (epoll_ctl(epfd, EPOLL_CTL_ADD, sock->fd, &event) == -1) {
            perror("epoll_ctl");
            close(epfd);
            return;
        }
    }

    // Write out listnening sockets
    sockets_print_listening(ctx->sockets);
    
    struct epoll_event events[16];
    uint8_t buffer[65535];    // Buff for DNS message
    uint8_t response[65535];  
    
    while (1) {
        // Block until smth rdy - otherwise return number of awailable fd`s
        int ready = epoll_wait(epfd, events, 16, -1);
        if (ready < 0) {
            if (errno == EINTR) { // TODO: priznak ukoncenia
                continue;
            }
            else {
                break;
            }
        }

        for (int i = 0; i < ready; i++) {
            EpollTag *tag = events[i].data.ptr;
            if(tag->kind == TAG_FORWARD) {
                forwarder_on_event(forwarder, tag, events[i].events);
                continue;
            }
            if(tag->kind != TAG_LISTENER) {
                continue;
            }

            SocketInfo *sock = (SocketInfo *)tag;
            int fd = sock->fd;
            
            struct sockaddr_storage client;         // Client address
            socklen_t client_len = sizeof(client);  // size of client addr

            ssize_t received = recvfrom(fd, buffer, sizeof(buffer), 0, (struct sockaddr *)&client, &client_len);
            if (received < 0) {
                if (errno == EAGAIN || errno == EWOULDBLOCK) {
                    continue;
                }
                perror("recvfrom");
                continue;
            }

            ReplyTarget target = {
                .kind = REPLY_UDP,
                .fd = fd,
                .client = client,
                .client_len = client_len,
                .conn = NULL
            };

            ProcessResult result = process_message(ctx, buffer, (size_t)received, response, sizeof(response));

            if (result.status == PROCESS_DROP) {
                continue;
            }

            if (result.status == PROCESS_FORWARD) {
                if (!forwarder_start(forwarder, buffer, (size_t)received, &target)) {
                    dns_send_servfail(&target, buffer, (size_t)received);
                }
                continue;
            }

            if (result.status == PROCESS_READY && result.response_len > 0) {
                if (!reply_send(&target, response, result.response_len)) {
                    fprintf(stderr, "Cannot send DNS response\n");
                }
            }

        }
    }
    
    // TODO: forwarder_destroy
    close(epfd);
    return;
}