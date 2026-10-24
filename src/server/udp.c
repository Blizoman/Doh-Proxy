#include "udp.h"
#include "message.h"

void udp_on_readable(ServerContext *ctx, SocketInfo *sock) {
    uint8_t buffer[65535];

    struct sockaddr_storage client;
    socklen_t client_len = sizeof(client);

    ssize_t received = recvfrom(sock->fd, buffer, sizeof(buffer), 0,
                                (struct sockaddr *)&client, &client_len);

    if (received < 0) {
        if (errno == EAGAIN || errno == EWOULDBLOCK) {
            return;
        }
        perror("recvfrom");
        return;
    }

    ReplyTarget target = {
        .kind = REPLY_UDP,
        .fd = sock->fd,
        .client = client,
        .client_len = client_len,
        .conn = NULL
    };

    handle_message(ctx, &target, buffer, (size_t)received);
}