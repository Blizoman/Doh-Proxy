#ifndef SOCKETS_H
#define SOCKETS_H

//#define _POSIX_C_SOURCE 200112L

#include <sys/types.h>
#include <sys/socket.h>
#include <netdb.h>
#include <stdio.h>
#include <sysexits.h>
#include <string.h>
#include <stdlib.h>
#include <unistd.h>

typedef struct {
    int arr[4];
    size_t counter;
} ServerSockets;

ServerSockets initSockets(char *address, int port);

#endif