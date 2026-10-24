#ifndef SOCKETS_H
#define SOCKETS_H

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

#include "reply.h"

typedef struct {
    EpollTag tag;
    int fd;
    int family;
    int type;
} SocketInfo;

typedef struct {
    SocketInfo items[4];
    size_t count;
} ServerSockets;

void closeSockets(ServerSockets *sockets);

ServerSockets initSockets(const char *address, int port);

void sockets_print_listening(const ServerSockets *sockets);

#endif