/**
 * @file        sockets.c
 * @brief       DNS listening socket initialization
 * @author      Andrej Bližnák (xblizna00)
 * @date        9.11.2026
 * @details     Creates and configures IPv4/IPv6 UDP and TCP
 *              sockets, handles binding and listener cleanup.
 */
#include "sockets.h"

void closeSockets(ServerSockets *sockets) {
    //- Close all listening sockets and reset their count
    for (size_t i = 0; i < sockets->count; i++) {
        close(sockets->items[i].fd);
    }
    sockets->count = 0;
}
//============================================================
/**
 * @brief Create and bind a nonblocking listening socket.
 *
 * Configures IPv4 or IPv6 UDP/TCP socket options,
 * binds the address and enables listening for TCP.
 *
 * @param addr Local address to bind.
 * @param addr_len Address structure length.
 * @param type Socket type (SOCK_DGRAM or SOCK_STREAM).
 * @return Socket descriptor, or -1 on failure.
 */
static int create_listener(const struct sockaddr *addr, socklen_t addr_len, int type) {
    //- Initialize socket
    //- Linux-specific socket flags for nonblocking I/O and close-on-exec.
    int my_sock = socket(addr->sa_family, type | SOCK_NONBLOCK | SOCK_CLOEXEC, 0);
    if (my_sock < 0){
        return -1;
    }


    int optval = 1;
    //- Allow reusing local address for TCP sockets
    if (type == SOCK_STREAM) {
        if (setsockopt(my_sock, SOL_SOCKET, SO_REUSEADDR, &optval, sizeof(optval)) < 0) {
            close(my_sock);
            return -1;
        } 
    }

    //- Restrict IPv6 sockets to IPv6 traffic only
    if (addr->sa_family == AF_INET6) {
        if (setsockopt(my_sock, IPPROTO_IPV6, IPV6_V6ONLY, &optval, sizeof(optval)) < 0) {
            close(my_sock);
            return -1;
        }
    }

    //- Bind socket to the specified local address and port
    if(bind(my_sock, addr, addr_len) < 0){
        close(my_sock);
        return -1;
    }

    //- Enable listening for TCP connections (backlog 128)
    if (type == SOCK_STREAM && listen(my_sock, 128) < 0) {
        close(my_sock);
        return -1;
    }

    return my_sock;
}
//============================================================

ServerSockets initSockets(const char *address, int port) {
    ServerSockets sockets = {0};
    struct sockaddr_in addr4 = {0};
    struct sockaddr_in6 addr6 = {0};
    //- IPv4 (netwrok byte order)
    addr4.sin_family = AF_INET;
    addr4.sin_port = htons((uint16_t)port);
    //- IPv6 (netwrok byte order)
    addr6.sin6_family = AF_INET6;
    addr6.sin6_port = htons((uint16_t)port);

    int udp_socket;
    int tcp_socket;

    //- BOTH IPv4-IPv6 TCP-UDP
    if (address == NULL) {
        addr4.sin_addr.s_addr = htonl(INADDR_ANY);
        addr6.sin6_addr = in6addr_any;
        //- UDP IPv6
        udp_socket = create_listener((const struct sockaddr *)&addr6, sizeof(addr6), SOCK_DGRAM);
        if (udp_socket < 0){
            perror("Cannot create UDP listener");
            closeSockets(&sockets);
            exit(EX_UNAVAILABLE);
        }
        sockets.items[sockets.count].tag.kind = TAG_LISTENER;
        sockets.items[sockets.count].fd = udp_socket;
        sockets.items[sockets.count].family = AF_INET6;
        sockets.items[sockets.count].type = SOCK_DGRAM;
        sockets.count++;
        //- TCP IPv6
        tcp_socket = create_listener((const struct sockaddr *)&addr6, sizeof(addr6), SOCK_STREAM);
        if (tcp_socket < 0){
            perror("Cannot create TCP listener");
            closeSockets(&sockets);
            exit(EX_UNAVAILABLE);
        }
        sockets.items[sockets.count].tag.kind = TAG_LISTENER;
        sockets.items[sockets.count].fd = tcp_socket;
        sockets.items[sockets.count].family = AF_INET6;
        sockets.items[sockets.count].type = SOCK_STREAM;
        sockets.count++;
        //- UDP IPv4
        udp_socket = create_listener((const struct sockaddr *)&addr4, sizeof(addr4), SOCK_DGRAM);
        if (udp_socket < 0){
            perror("Cannot create UDP listener");
            closeSockets(&sockets);
            exit(EX_UNAVAILABLE);
        }
        sockets.items[sockets.count].tag.kind = TAG_LISTENER;
        sockets.items[sockets.count].fd = udp_socket;
        sockets.items[sockets.count].family = AF_INET;
        sockets.items[sockets.count].type = SOCK_DGRAM;
        sockets.count++;
        //- TCP IPv4
        tcp_socket = create_listener((const struct sockaddr *)&addr4, sizeof(addr4), SOCK_STREAM);
        if (tcp_socket < 0){
            perror("Cannot create TCP listener");
            closeSockets(&sockets);
            exit(EX_UNAVAILABLE);
        }
        sockets.items[sockets.count].tag.kind = TAG_LISTENER;
        sockets.items[sockets.count].fd = tcp_socket;
        sockets.items[sockets.count].family = AF_INET;
        sockets.items[sockets.count].type = SOCK_STREAM;
        sockets.count++;
    }
    // IPv4 - TCP/UDP
    else if (inet_pton(AF_INET, address, &addr4.sin_addr) == 1){
        //- UDP IPv4
        udp_socket = create_listener((const struct sockaddr *)&addr4, sizeof(addr4), SOCK_DGRAM);
        if (udp_socket < 0){
            perror("Cannot create UDP listener");
            closeSockets(&sockets);
            exit(EX_UNAVAILABLE);
        }
        sockets.items[sockets.count].tag.kind = TAG_LISTENER;
        sockets.items[sockets.count].fd = udp_socket;
        sockets.items[sockets.count].family = AF_INET;
        sockets.items[sockets.count].type = SOCK_DGRAM;
        sockets.count++;
        //- TCP IPv4
        tcp_socket = create_listener((const struct sockaddr *)&addr4, sizeof(addr4), SOCK_STREAM);
        if (tcp_socket < 0){
            perror("Cannot create TCP listener");
            closeSockets(&sockets);
            exit(EX_UNAVAILABLE);
        }
        sockets.items[sockets.count].tag.kind = TAG_LISTENER;
        sockets.items[sockets.count].fd = tcp_socket;
        sockets.items[sockets.count].family = AF_INET;
        sockets.items[sockets.count].type = SOCK_STREAM;
        sockets.count++;
    }
    // IPv6 - TCP/UDP
    else if (inet_pton(AF_INET6, address, &addr6.sin6_addr) == 1){
        //- UDP IPv6
        udp_socket = create_listener((const struct sockaddr *)&addr6, sizeof(addr6), SOCK_DGRAM);
        if (udp_socket < 0){
            perror("Cannot create UDP listener");
            closeSockets(&sockets);
            exit(EX_UNAVAILABLE);
        }
        sockets.items[sockets.count].tag.kind = TAG_LISTENER;
        sockets.items[sockets.count].fd = udp_socket;
        sockets.items[sockets.count].family = AF_INET6;
        sockets.items[sockets.count].type = SOCK_DGRAM;
        sockets.count++;
        //- TCP IPv6
        tcp_socket = create_listener((const struct sockaddr *)&addr6, sizeof(addr6), SOCK_STREAM);
        if (tcp_socket < 0){
            perror("Cannot create TCP listener");
            closeSockets(&sockets);
            exit(EX_UNAVAILABLE);
        }
        sockets.items[sockets.count].tag.kind = TAG_LISTENER;
        sockets.items[sockets.count].fd = tcp_socket;
        sockets.items[sockets.count].family = AF_INET6;
        sockets.items[sockets.count].type = SOCK_STREAM;
        sockets.count++;

    }
    else {
        fprintf(stderr, "Invalid listen address!\n");
        closeSockets(&sockets);
        exit(EX_USAGE);
    }

    return sockets;
}
//============================================================

void sockets_print_listening(const ServerSockets *sockets) {
    for (size_t idx = 0; idx < sockets->count; idx++) {
        struct sockaddr_storage addr;
        socklen_t addr_len = sizeof(addr);
        char ip[INET6_ADDRSTRLEN];

        //- Get local address and a port of socket
        if (getsockname(sockets->items[idx].fd,  (struct sockaddr *)&addr, &addr_len) < 0) {
            perror("getsockname");
            exit(EX_UNAVAILABLE);
        }

        //- IPv4
        if (addr.ss_family == AF_INET) {
            struct sockaddr_in *addr4 = (struct sockaddr_in *)&addr;

            //- binary IP -> readable text
            if (inet_ntop(AF_INET, &addr4->sin_addr, ip, sizeof(ip)) == NULL) {
                perror("inet_ntop");
                exit(EX_UNAVAILABLE);
            }
            //- Transform port from netwrok byte order to numeric value
            fprintf(stderr, "listening on %s:%u\n", ip, (unsigned)ntohs(addr4->sin_port));
        }

        //- IPv6
        else if (addr.ss_family == AF_INET6) {
            struct sockaddr_in6 *addr6 = (struct sockaddr_in6 *)&addr;

            //- binary IP -> readable text
            if (inet_ntop(AF_INET6, &addr6->sin6_addr, ip, sizeof(ip)) == NULL) {
                perror("inet_ntop");
                exit(EX_UNAVAILABLE);
            }
            //- Transform port from netwrok byte order to numeric value
            fprintf(stderr, "listening on [%s]:%u\n", ip, (unsigned)ntohs(addr6->sin6_port));
        }
    }
}

