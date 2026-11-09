/**
 * @file        server.c
 * @brief       Main DNS server event loop
 * @author      Andrej Bližnák (xblizna00)
 * @date        9.11.2026
 * @details     Initializes epoll, dispatches UDP, TCP and
 *              forwarding events, and handles shutdown.
 */
#include "server.h"
#include "udp.h"
#include "tcp.h"

void server_run(ServerContext *ctx) {
    //- Create list of followed fd`s
    //- Linux-specific epoll instance for monitoring multiple file descriptors
    int epfd = epoll_create1(EPOLL_CLOEXEC);
    if (epfd < 0) {
        perror("epoll_create1");
        return;
    }

    //- Create forwarder (capacity 128 DoH queries)
    Forwarder *forwarder = forward_create(ctx->config, epfd, 128);
    if (forwarder == NULL) {
        fprintf(stderr, "Cannot initialize forwarding\n");
        close(epfd);
        return;
    }
    //- Save Epoll describtor and forwarder into context
    ctx->forwarder = forwarder; 
    ctx->epoll_fd = epfd;

    //- Create TCP manager
    TcpServer *tcp = tcp_create();
    if (tcp == NULL) {
        fprintf(stderr, "Cannot initialize TCP server\n");
        forwarder_destroy(forwarder);
        close(epfd);
        return;
    }

    //- Each UDP/TCP listening socket adds to epoll
    for (size_t idx = 0; idx < ctx->sockets->count; idx++) {
        SocketInfo *sock = &ctx->sockets->items[idx];

        struct epoll_event event = {
            .events = EPOLLIN,
            .data.ptr = &sock->tag //- Load after fd wakes up
        };

        if (epoll_ctl(epfd, EPOLL_CTL_ADD, sock->fd, &event) == -1) {
            perror("epoll_ctl");
            tcp_destroy(tcp, epfd, forwarder);
            forwarder_destroy(forwarder);
            close(epfd);
            return;
        }
    }

    //- Signal init and write-out listnening sockets
    if (install_signal_handlers() != 0) {
        fprintf(stderr, "Cannot install signal handlers\n");
        tcp_destroy(tcp, epfd, forwarder);
        forwarder_destroy(forwarder);
        close(epfd);
        return;
    }
    sockets_print_listening(ctx->sockets);
    
    struct epoll_event events[16];
    
    while (!stop_requested) {
        //- Block until smth rdy - otherwise return number of awailable fd`s
        int ready = epoll_wait(epfd, events, 16, 100); //maximum 100ms of waiting
        if (ready < 0) {
            //- Retry interrupted epoll wait
            if (errno == EINTR) {
                continue;
            }
            else {
                break;
            }
        }

        //- For each event check its tag for correct handler call
        for (int idx = 0; idx < ready && !stop_requested; idx++) {
            EpollTag *tag = events[idx].data.ptr;

            switch (tag->kind) {
                case TAG_FORWARD: {
                    forwarder_on_event(ctx->forwarder, tag, events[idx].events);
                    break;
                }
                case TAG_LISTENER: {
                    SocketInfo *sock = (SocketInfo *)tag;

                    if (sock->type == SOCK_DGRAM) {
                        udp_on_readable(ctx, sock);
                    }
                    else if (sock->type == SOCK_STREAM) {
                        tcp_on_accept(tcp, epfd, sock->fd);
                    }
                    break;
                }
                case TAG_TCP: {
                    tcp_on_event(ctx, tcp, (TcpConn *)tag, events[idx].events);
                    break;
                }
                default: {
                    break;
                }
            }
        }
        //- check TCP connectiosn that are inactive atleasst 10 seconds
        tcp_expire_idle(tcp, epfd, forwarder);
    }
    //- Correct shutdown
    forwarder_shutdown(forwarder);
    tcp_flush_shutdown(tcp, forwarder->epoll_fd);
    tcp_destroy(tcp, epfd, forwarder);
    forwarder_destroy(forwarder);
    close(epfd);
    return;
}