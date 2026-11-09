/**
 * @file        tcp.h
 * @brief       TCP DNS connection management interface
 * @author      Andrej Bližnák (xblizna00)
 * @date        9.11.2026
 * @details     Defines TCP connection states, input/output
 *              buffers and functions for non-blocking
 *              DNS communication using epoll.
 */
#ifndef TCP_H
#define TCP_H
//============================================================
#include <unistd.h>
#include <stdio.h>
#include <stdlib.h>
#include <stdint.h>
#include <fcntl.h>
#include <sys/epoll.h>
#include <poll.h>
//============================================================
#include "reply.h"
#include "io.h"
#include "message.h"
#include "server.h"
//============================================================

#define MAX_TCP_CONNS 128
//============================================================
typedef enum { 
    CONN_READ_LEN, //- 2B of Lenght
    CONN_READ_BODY //- XB of message
} ConnState;
//============================================================
/**
 * @brief Stores the state of one TCP client connection.
 *
 * Keeps the client socket, DNS frame reading state,
 * output buffer and last activity time.
 */
typedef struct TcpConn {
    EpollTag tag;   //- Epoll event identification
    //- Identitiy of connection with client
    bool active;    
    int fd;
    struct sockaddr_storage peer;
    socklen_t peer_len;
    //- DNS message accepting
    ConnState state; 
    uint8_t header[2];
    size_t header_got;
    uint8_t *body;
    size_t body_len;
    size_t body_got;
    //- DSN response sending   
    uint8_t *out;              
    size_t out_len;
    size_t out_sent;
    bool want_out;             
    //- Timeo f last activity
    int64_t last_activity_ms;
} TcpConn;
//============================================================
/**
 * @brief Manages active TCP client connections.
 *
 * Stores a fixed-size array of connection slots
 * and tracks the number of active clients.
 */
typedef struct {
    TcpConn conns[MAX_TCP_CONNS]; 
    size_t  count;
} TcpServer;
//============================================================
/**
 * @brief Create the TCP connection manager.
 *
 * Allocates and initializes the connection slots.
 *
 * @return TCP server pointer, or NULL on allocation failure.
 */
TcpServer *tcp_create(void);
//============================================================
/**
 * @brief Accept new TCP client connections.
 *
 * Sets client sockets to nonblocking mode, initializes
 * their state and registers them with epoll.
 *
 * @param tcp TCP connection manager.
 * @param epoll_fd Server epoll descriptor.
 * @param listener_fd Listening TCP socket.
 */
void tcp_on_accept(TcpServer *tcp, int epoll_fd, int listener_fd);
//============================================================
/**
 * @brief Close an active TCP client connection.
 *
 * Detaches upstream requests, removes the socket
 * from epoll, free buffers and resets the connection slot.
 *
 * @param tcp TCP connection manager.
 * @param epoll_fd Server epoll descriptor.
 * @param conn Connection to close.
 * @param forwarder Upstream request manager.
 */
void tcp_close(TcpServer *tcp, int epoll_fd, TcpConn *conn, Forwarder *forwarder);
//============================================================
/**
 * @brief Destroy the TCP connection manager.
 *
 * Closes all active connections and frees
 * the TCP server structure.
 *
 * @param tcp TCP connection manager.
 * @param epoll_fd Server epoll descriptor.
 * @param forwarder Upstream request manager.
 */
void tcp_destroy(TcpServer *tcp, int epoll_fd, Forwarder *forwarder);
//============================================================
/**
 * @brief Handle an epoll event on a TCP connection.
 *
 * Flushes pending responses and reads length prefixed
 * DNS messages using a two state read machine.
 * Closes the connection on errors or dropped messages.
 *
 * @param ctx Shared server context.
 * @param tcp TCP connection manager.
 * @param conn Active client connection.
 * @param events Reported epoll events.
 */
void tcp_on_event(ServerContext *ctx, TcpServer *tcp, TcpConn *conn, uint32_t events);
//============================================================
/**
 * @brief Queue a DNS response for a TCP client.
 *
 * Appends the length prefix and response data to the
 * output buffer and enables EPOLLOUT.
 *
 * @param conn TCP client connection.
 * @param epoll_fd Server epoll descriptor.
 * @param response DNS response bytes.
 * @param response_len DNS response length.
 * @return True if queued successfully, false otherwise.
 */
bool tcp_conn_send(TcpConn *conn, int epoll_fd, const uint8_t *response, size_t response_len);
//============================================================
/**
 * @brief Flush queued DNS responses to a TCP client.
 *
 * Handles partial sends and nonblocking socket errors.
 * Clears the output buffer after successful delivery.
 *
 * @param conn TCP client connection.
 * @param epoll_fd Server epoll descriptor.
 * @return True on success or EAGAIN, false on failure.
 */
bool tcp_flush(TcpConn *conn, int epoll_fd);
//============================================================
/**
 * @brief Flush pending TCP output during server shutdown.
 *
 * Attempts to send queued responses on all active
 * connections before they are closed.
 *
 * @param tcp TCP connection manager.
 * @param epoll_fd Server epoll descriptor.
 */
void tcp_flush_shutdown(TcpServer *tcp, int epoll_fd);
//============================================================
/**
 * @brief Detach a closed TCP connection from pending requests.
 *
 * Clears matching reply targets to prevent forwarding
 * results to a connection that is no longer available.
 *
 * @param forwarder Upstream request manager.
 * @param conn TCP connection to detach.
 */
void forwarder_detach_conn(Forwarder *forwarder, void *conn);
//============================================================
/**
 * @brief Check for pending upstream requests on a TCP connection.
 *
 * @param forwarder Upstream request manager.
 * @param conn TCP connection to check.
 * @return True if a matching active request exists.
 */
bool forwarder_has_pending_for(Forwarder *forwarder, void *conn);
//============================================================
/**
 * @brief Close TCP connections idle for ten seconds.
 *
 * Checks the last activity time and skips connections
 * waiting for an upstream DNS response.
 *
 * @param tcp TCP connection manager.
 * @param epoll_fd Server epoll descriptor.
 * @param forwarder Upstream request manager.
 */
void tcp_expire_idle(TcpServer *tcp, int epoll_fd, Forwarder *forwarder);

#endif