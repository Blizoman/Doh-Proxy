#ifndef UDP_H
#define UDP_H

#include "server.h"

void udp_on_readable(ServerContext *ctx, SocketInfo *sock);

#endif