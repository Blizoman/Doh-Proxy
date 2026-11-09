/**
 * @file        sockets.h
 * @brief       DNS listening socket structures and interface
 * @author      Andrej Bližnák (xblizna00)
 * @date        9.11.2026
 * @details     Defines listening socket information and
 *              functions for initialization and cleanup.
 */
#ifndef SOCKETS_H
#define SOCKETS_H
//============================================================
#include <stdint.h>
#include <stddef.h>
#include <sys/types.h>
#include <sys/socket.h>
#include <netdb.h>
#include <stdio.h>
#include <sysexits.h>
#include <string.h>
#include <stdlib.h>
#include <unistd.h>
#include <arpa/inet.h>
#include <stdbool.h>
//============================================================
#include "reply.h"
//============================================================
/**
 * @brief Stores information about one listening socket.
 */
typedef struct {
    EpollTag tag; //- Identifies listener events in epoll
    int fd;       //- Socket file descriptor
    int family;   //- Ipv4 (AFINET) / Ipv6 (AFINET6) 
    int type;     //- TCP (STREAM) / UDP (DGRAM)
} SocketInfo;
//============================================================
/**
 * @brief Stores all active DNS listening sockets.
 *
 * Supports up to four sockets for IPv4/IPv6
 * over UDP and TCP.
 */
typedef struct {         //  |TCP4|UDP4|TCP6|UDP6|
    SocketInfo items[4]; //- Listening socket array
    size_t count;        //- Number of active sockets
} ServerSockets;
//============================================================
/**
 * @brief Close all initialized listening sockets.
 *
 * @param sockets Collection of sockets to close.
 */
void closeSockets(ServerSockets *sockets);
//============================================================
/**
 * @brief Initialize DNS listening sockets.
 *
 * Creates UDP and TCP sockets for IPv4 and IPv6,
 * or only for the address family selected by -a.
 *
 * @param address Optional listening IP address.
 * @param port DNS listening port.
 * @return Initialized collection of listening sockets.
 * @note Terminates with EX_UNAVAILABLE on socket failure.
 */
ServerSockets initSockets(const char *address, int port);
//============================================================
/**
 * @brief Print addresses of all listening sockets.
 *
 * Uses getsockname() to obtain the bound addresses
 * and prints them to stderr in the required format.
 *
 * @param sockets Collection of listening sockets.
 */
void sockets_print_listening(const ServerSockets *sockets);

#endif