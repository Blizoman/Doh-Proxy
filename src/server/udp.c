/**
 * @file        udp.c
 * @brief       UDP DNS message receiving implementation
 * @author      Andrej Bližnák (xblizna00)
 * @date        9.11.2026
 * @details     Receives DNS datagrams, stores client address
 *              information and passes messages for processing.
 */
#include "udp.h"
#include "message.h"

void udp_on_readable(ServerContext *ctx, SocketInfo *sock) {
    //- UDP datagram storage (buffer)
    uint8_t buffer[65535];

    //- IPv4/IPv6 storage and its cap.
    struct sockaddr_storage client; 
    socklen_t client_len = sizeof(client);

    //- Initialize listening -> sock, storage, storage size, client and client length
    ssize_t received = recvfrom(sock->fd, buffer, sizeof(buffer), 0,
                                (struct sockaddr *)&client, &client_len);

    //- Control error (no data)
    if (received < 0) {
        if (errno == EAGAIN || errno == EWOULDBLOCK) {
            return;
        }
        perror("recvfrom");
        return;
    }

    //- Build an image of target 
    ReplyTarget target = {
        .kind = REPLY_UDP,
        .fd = sock->fd,
        .client = client,
        .client_len = client_len,
        .conn = NULL // for UDP, there is no connection
    };

    handle_message(ctx, &target, buffer, (size_t)received);
}