#include "tcp.h"


TcpServer *tcp_create(void) {
    TcpServer *new = calloc(1,sizeof(TcpServer));
    if (new == NULL) {
        return NULL;
    }

    new->count = 0;

    for (size_t idx = 0; idx < MAX_TCP_CONNS; idx++) {
        new->conns[idx].fd = -1;
        new->conns[idx].tag.kind = TAG_TCP;
    }
    return new;
}

void tcp_on_accept(TcpServer *tcp, int epoll_fd, int listener_fd) {
    struct sockaddr_storage peer;
    int client_fd;
    
    while(1) {
        socklen_t peer_len = sizeof(peer);
        client_fd = accept(listener_fd, (struct sockaddr *)&peer, &peer_len);
        if (client_fd == -1){
            if (errno == EINTR) {
                continue;
            }
            if (errno == EAGAIN || errno == EWOULDBLOCK) {
                return;
            }

            perror("accept");
            return;
        }
        // Capacity check
        if (tcp->count >= MAX_TCP_CONNS) {
            close(client_fd);
            return;
        }

        bool slot_found = false;
        for (size_t idx = 0; idx < MAX_TCP_CONNS; idx++) {
            if (tcp->conns[idx].active) {
                continue;
            }
            slot_found = true;
    
            int flags = fcntl(client_fd, F_GETFL, 0);
            if (flags == -1) {
                close(client_fd);
                return;
            }
            if (fcntl(client_fd, F_SETFL, flags | O_NONBLOCK) == -1) {
                close(client_fd);
                return;
            }
            tcp->conns[idx].fd = client_fd;
            tcp->conns[idx].peer = peer;
            tcp->conns[idx].peer_len = peer_len;
            tcp->conns[idx].state = CONN_READ_LEN;
            tcp->conns[idx].header_got = 0;
            tcp->conns[idx].body = NULL;
            tcp->conns[idx].body_len = 0;
            tcp->conns[idx].body_got = 0;
            tcp->conns[idx].out = NULL;
            tcp->conns[idx].out_len = 0;
            tcp->conns[idx].out_sent = 0;
            tcp->conns[idx].want_out = false;
            tcp->conns[idx].tag.kind = TAG_TCP;
            tcp->conns[idx].last_activity_ms = (int64_t)monotonic_time_ms();
    
            struct epoll_event event = {
                .events = EPOLLIN,
                .data.ptr = &tcp->conns[idx].tag
            };
            if (epoll_ctl(epoll_fd, EPOLL_CTL_ADD, client_fd, &event) == -1) {
                perror("epoll_ctl");
                close(client_fd);
                tcp->conns[idx].fd = -1;
                return;
            }
            tcp->conns[idx].active = true;
            tcp->count++;
            break;
        }

        if (!slot_found) {
            close(client_fd);
            return;
        }
    }
}

void tcp_close(TcpServer *tcp, int epoll_fd, TcpConn *conn, Forwarder *forwarder) {
    if (tcp == NULL || conn == NULL || conn->active == false) {
        return;
    }
    forwarder_detach_conn(forwarder, conn);

    if(epoll_ctl(epoll_fd, EPOLL_CTL_DEL, conn->fd, NULL) != 0) {
        perror("epoll_ctl");
    }
    close(conn->fd);
    conn->fd = -1;

    free(conn->body);
    free(conn->out);
    conn->body = NULL;
    conn->out = NULL;

    conn->state = CONN_READ_LEN;
    conn->header_got = 0;
    conn->body_len = 0;
    conn->body_got = 0;
    conn->out_len = 0;
    conn->out_sent = 0;
    conn->want_out = false;
    conn->active = false;
    tcp->count--;
}

void tcp_destroy(TcpServer *tcp, int epoll_fd, Forwarder *forwarder) {
    if (tcp == NULL) {
        return;
    }
    for (size_t idx = 0; idx < MAX_TCP_CONNS; idx++) {
        if (tcp->conns[idx].active) {
            tcp_close(tcp, epoll_fd, &tcp->conns[idx], forwarder);
        }
    }
    free(tcp);
}

void tcp_on_event(ServerContext *ctx, TcpServer *tcp, TcpConn *conn, uint32_t events) {
    if (tcp == NULL || conn == NULL || !conn->active) {
        return;
    }
    if (events & EPOLLOUT) {
        if (!tcp_flush(conn, ctx->epoll_fd)) {
            tcp_close(tcp, ctx->epoll_fd, conn, ctx->forwarder);
            return;
        }
    }
    if (events & (EPOLLHUP | EPOLLERR)) {
        tcp_close(tcp, ctx->epoll_fd, conn, ctx->forwarder);
        return;
    }
    if (!(events & EPOLLIN)) {
        return;
    }
    if (conn->state == CONN_READ_LEN) {
        size_t previous_received = conn->header_got;
        ReadResult result = read_fill(conn->fd, conn->header, sizeof(conn->header), &conn->header_got);
        if (conn->header_got > previous_received) {
            conn->last_activity_ms = (int64_t)monotonic_time_ms();
        }
        
        if (result == READ_AGAIN) {
            return; // Incomplete header
        }
        if (result == READ_EOF || result == READ_ERROR) {
            tcp_close(tcp, ctx->epoll_fd, conn, ctx->forwarder);
            return;
        }
        conn->body_len = ((size_t)conn->header[0] << 8) | conn->header[1];
        if (conn->body_len > 0) {
            conn->body = malloc(conn->body_len);
        }
        else {
            conn->body = malloc(1);
        }
        if (conn->body == NULL) {
            tcp_close(tcp, ctx->epoll_fd, conn, ctx->forwarder);
            return;
        }
        conn->body_got = 0;
        conn->state = CONN_READ_BODY;
    }
    if (conn->state == CONN_READ_BODY) {
        size_t previous_received = conn->body_got;
        ReadResult result = read_fill(conn->fd, conn->body, conn->body_len, &conn->body_got);
        if (conn->body_got > previous_received) {
            conn->last_activity_ms = (int64_t)monotonic_time_ms();
        }

        if (result == READ_AGAIN) {
            return; // Incomplete body
        }
        if (result == READ_EOF || result == READ_ERROR) {
            tcp_close(tcp, ctx->epoll_fd, conn, ctx->forwarder);
            return;
        }

        ReplyTarget target = {
            .kind = REPLY_TCP,
            .fd = conn->fd,
            .client = conn->peer,
            .client_len = conn->peer_len,
            .conn = conn,
            .epoll_fd = ctx->epoll_fd
        };

        if (!handle_message(ctx, &target, conn->body, conn->body_len)) {
            tcp_close(tcp, ctx->epoll_fd, conn, ctx->forwarder);
            return;
        }

        free(conn->body);
        conn->body = NULL;

        conn->body_len = 0;
        conn->body_got = 0;
        conn->header_got = 0;
        conn->state = CONN_READ_LEN;
        conn->last_activity_ms = (int64_t)monotonic_time_ms();
    }
}

bool tcp_conn_send(TcpConn *conn, int epoll_fd, const uint8_t *response, size_t response_len) {
    if (conn == NULL || !conn->active || response == NULL || 
        response_len > 65535 || response_len < 12) {
        return false;
    }

    size_t new_length = conn->out_len + response_len + 2;
    uint8_t *new_buffer = realloc(conn->out, new_length);
    if (new_buffer == NULL) {
        return false;
    }
    conn->out = new_buffer;

    conn->out[conn->out_len] = (uint8_t)(response_len >> 8);
    conn->out[conn->out_len + 1] = (uint8_t)(response_len & 0xFF);
    memcpy(conn->out + conn->out_len + 2, response, response_len);
    conn->out_len += response_len + 2;

    struct epoll_event event = {
        .events = EPOLLIN | EPOLLOUT,
        .data.ptr = &conn->tag
    };
    if (epoll_ctl(epoll_fd, EPOLL_CTL_MOD, conn->fd, &event) != 0) {
        perror("epoll_ctl");
        return false;
    }
    conn->want_out = true;
    return true;
}

bool tcp_flush(TcpConn *conn, int epoll_fd) {
    if (conn == NULL || !conn->active) {
        return false;
    }

    while(conn->out_sent < conn->out_len) {
        ssize_t delivery = send(conn->fd, conn->out+conn->out_sent, conn->out_len-conn->out_sent, MSG_NOSIGNAL);
        if (delivery < 0) {
            if (errno == EINTR) {
                continue;
            }
            if (errno == EAGAIN) {
                return true;
            }
            return false;
        }
        else if (delivery == 0) {
            return false;
        }
        else {
            conn->out_sent += (size_t)delivery;
            conn->last_activity_ms = (int64_t)monotonic_time_ms();
        }
    }
    free(conn->out);
    conn->out = NULL;
    conn->out_len = 0;
    conn->out_sent = 0;
    conn->want_out = false;

    struct epoll_event event = {
        .events = EPOLLIN,
        .data.ptr = &conn->tag
    };
    if (epoll_ctl(epoll_fd, EPOLL_CTL_MOD, conn->fd, &event) != 0) {
        perror("epoll_ctl");
        return false;
    }
    return true;
}

void tcp_flush_shutdown(TcpServer *tcp, int epoll_fd) {
    if (tcp == NULL) {
        return;
    }
    for (size_t idx = 0; idx < MAX_TCP_CONNS; idx++) {
        if (tcp->conns[idx].active && tcp->conns[idx].want_out) {
            tcp_flush(&tcp->conns[idx], epoll_fd);
        }
    }
}

void forwarder_detach_conn(Forwarder *forwarder, void *conn) {
    if (forwarder == NULL || conn == NULL) {
        return;
    }
    for (size_t idx = 0; idx < forwarder->max_pending; idx++) {
        PendingRequest *slot = &forwarder->pending[idx];
        if (slot->active && slot->target.kind == REPLY_TCP && slot->target.conn == conn) {
            slot->target.conn = NULL;
        }
    }
}

bool forwarder_has_pending_for(Forwarder *forwarder, void *conn) {
    if (forwarder == NULL || conn == NULL) {
        return false;
    }
    for (size_t idx = 0; idx < forwarder->max_pending; idx++) {
        PendingRequest *slot = &forwarder->pending[idx];
        if (slot->active && slot->target.kind == REPLY_TCP && slot->target.conn == conn) {
            return true;
        }
    }
    return false;
}

void tcp_expire_idle(TcpServer *tcp, int epoll_fd, Forwarder *forwarder) {
    if (tcp == NULL) {
        return;
    }

    uint64_t time_now = monotonic_time_ms();
    for (size_t idx = 0; idx < MAX_TCP_CONNS; idx++) {
        if (!tcp->conns[idx].active) {
            continue;
        }
        if (!forwarder_has_pending_for(forwarder, &tcp->conns[idx])) {
            if (time_now - tcp->conns[idx].last_activity_ms > 9999) {
                tcp_close(tcp, epoll_fd, &tcp->conns[idx], forwarder);
            }
        }
    }
}