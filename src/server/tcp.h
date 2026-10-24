#ifndef TCP_H
#define TCP_H

#include <unistd.h>
#include <stdio.h>
#include <stdlib.h>
#include <stdint.h>
#include <fcntl.h>
#include <sys/epoll.h>

#include "reply.h"
#include "io.h"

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

void tcp_close(TcpServer *tcp, int epoll_fd, TcpConn *conn);

void tcp_destroy(TcpServer *tcp, int epoll_fd);

void tcp_on_event(TcpServer *tcp, int epoll_fd, TcpConn *conn, uint32_t events);

#endif