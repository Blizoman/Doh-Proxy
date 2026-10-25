#ifndef TCP_H
#define TCP_H

#include <unistd.h>
#include <stdio.h>
#include <stdlib.h>
#include <stdint.h>
#include <fcntl.h>
#include <sys/epoll.h>
#include <poll.h>

#include "reply.h"
#include "io.h"
#include "message.h"
#include "server.h"


#define MAX_TCP_CONNS 128

typedef enum { 
    CONN_READ_LEN, 
    CONN_READ_BODY 
} ConnState;

typedef struct TcpConn {
    EpollTag tag;   

    bool active;
    int fd;
    struct sockaddr_storage peer;
    socklen_t peer_len;

    ConnState state;
    uint8_t header[2];
    size_t header_got;
    uint8_t *body;
    size_t body_len;
    size_t body_got;

    uint8_t *out;                 
    size_t out_len;
    size_t out_sent;
    bool want_out;             

    int64_t last_activity_ms;
} TcpConn;

typedef struct {
    TcpConn conns[MAX_TCP_CONNS]; 
    size_t  count;
} TcpServer;

TcpServer *tcp_create(void);

void tcp_on_accept(TcpServer *tcp, int epoll_fd, int listener_fd);

void tcp_close(TcpServer *tcp, int epoll_fd, TcpConn *conn, Forwarder *forwarder);

void tcp_destroy(TcpServer *tcp, int epoll_fd, Forwarder *forwarder);

void tcp_on_event(ServerContext *ctx, TcpServer *tcp, TcpConn *conn, uint32_t events);

bool tcp_conn_send(TcpConn *conn, int epoll_fd, const uint8_t *response, size_t response_len);

bool tcp_flush(TcpConn *conn, int epoll_fd);

void tcp_flush_shutdown(TcpServer *tcp, int epoll_fd);

void forwarder_detach_conn(Forwarder *forwarder, void *conn);

bool forwarder_has_pending_for(Forwarder *forwarder, void *conn);

void tcp_expire_idle(TcpServer *tcp, int epoll_fd, Forwarder *forwarder);

#endif