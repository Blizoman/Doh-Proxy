#include "server.h"

void server_run(ServerContext *ctx) {
    // Create list of followed fd`s
    int epfd = epoll_create1(EPOLL_CLOEXEC);
    if (epfd < 0) {
        perror("epoll_create1");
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
            .data.fd = sock->fd // Load after fd wakes up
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
            int fd = events[i].data.fd;
            
            struct sockaddr_storage client;         // Client address
            socklen_t client_len = sizeof(client);  // size of client addr

            ssize_t received = recvfrom(fd, buffer, sizeof(buffer), 0, 
                                        (struct sockaddr *)&client, &client_len);
            if (received < 0) {
                if (errno == EAGAIN || errno == EWOULDBLOCK) {
                    continue;
                }
                perror("recvfrom");
                continue;
            }
            fprintf(stderr, "Received %zd bytes on fd %d\n", received, fd); //TODO: debug DELETE pred odovzdanim

            // Validate DNS query (1.-8. steps)
            DNSQuery query;
            DNSValidation result = dns_validate_query(buffer, (size_t)received, &query);

            fprintf(stderr, "Validation: %d\n", (int)result); //TODO: debug

            if (result == DNS_DROP) {
                continue;
            }

            // Prepare response
            uint8_t rcode = RCODE_SERVFAIL;
            size_t response_len = 0;
            bool local = false;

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
                    local = true;
                    response_len = dns_build_local_response(buffer, &query, &zone, response, sizeof(response));

                    fprintf(stderr, "Local response length: %zu\n", response_len); //TODO: debug
                }
                else if (block_lookup(ctx->block_root, &query.question)) {
                    rcode = RCODE_NXDOMAIN;
                }
            }

            // Use standard builder only for non-local responses
            if (!local) {
                response_len = dns_build_response(buffer, &query, rcode, false, response, sizeof(response));
            }

            if (response_len == 0) {
                fprintf(stderr, "Cannot build DNS response\n");
                continue;
            }

            // Send response from the same UDP socket
            ssize_t sent = sendto(fd, response, response_len, 0, (struct sockaddr *)&client, client_len);

            if (sent < 0) {
                perror("sendto");
            }
            else if ((size_t)sent != response_len) {
                fprintf(stderr, "Incomplete UDP response\n");
            }

        }
    }
    
    close(epfd);
    return;
}