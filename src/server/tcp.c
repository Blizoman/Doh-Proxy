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

void tcp_close(TcpServer *tcp, int epoll_fd, TcpConn *conn) {
    if (tcp == NULL || conn == NULL || conn->active == false) {
        return;
    }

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

void tcp_destroy(TcpServer *tcp, int epoll_fd) {
    if (tcp == NULL) {
        return;
    }
    for (size_t idx = 0; idx < MAX_TCP_CONNS; idx++) {
        if (tcp->conns[idx].active) {
            tcp_close(tcp, epoll_fd, &tcp->conns[idx]);
        }
    }
    free(tcp);
}

void tcp_on_event(TcpServer *tcp, int epoll_fd, TcpConn *conn, uint32_t events) {
    if (tcp == NULL || conn == NULL || !conn->active) {
        return;
    }
    if (events & (EPOLLHUP | EPOLLERR)) {
        tcp_close(tcp, epoll_fd, conn);
        return;
    }
    if (!(events & EPOLLIN)) {
        return;
    }
    if (conn->state == CONN_READ_LEN) {
        ReadResult result = read_fill(conn->fd, conn->header, sizeof(conn->header), &conn->header_got);
        if (result == READ_AGAIN) {
            return; // Incomplete header
        }
        if (result == READ_EOF || result == READ_ERROR) {
            tcp_close(tcp, epoll_fd, conn);
            return;
        }
        conn->body_len = ((size_t)conn->header[0] << 8) | conn->header[1];
        if (conn->body_len < 12) {
            tcp_close(tcp, epoll_fd, conn);
            return;
        }

        conn->body = malloc(conn->body_len);
        if (conn->body == NULL) {
            tcp_close(tcp, epoll_fd, conn);
            return;
        }
        conn->body_got = 0;
        conn->state = CONN_READ_BODY;
    }
    if (conn->state == CONN_READ_BODY) {
        ReadResult result = read_fill(conn->fd, conn->body, conn->body_len, &conn->body_got);
        if (result == READ_AGAIN) {
            return; // Incomplete body
        }

        if (result == READ_EOF || result == READ_ERROR) {
            tcp_close(tcp, epoll_fd, conn);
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