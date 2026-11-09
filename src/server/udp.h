/**
 * @file        udp.h
 * @brief       UDP DNS listener interface
 * @author      Andrej Bližnák (xblizna00)
 * @date        9.11.2026
 * @details     Declares the handler for incoming UDP
 *              DNS datagrams.
 */
#ifndef UDP_H
#define UDP_H
//============================================================
#include "server.h"
//============================================================
/**
 * @brief Receive and process one UDP DNS datagram.
 *
 * Reads the message and client address from a socket
 * and passes them to the common DNS message handler.
 *
 * @param ctx Shared server context.
 * @param sock UDP listening socket.
 */
void udp_on_readable(ServerContext *ctx, SocketInfo *sock);

#endif