/**
 * @file        server.h
 * @brief       Shared DNS server context and interface
 * @author      Andrej Bližnák (xblizna00)
 * @date        9.11.2026
 * @details     Defines shared server resources and
 *              the main event loop interface.
 */
#ifndef SERVER_H
#define SERVER_H
//============================================================
#include <sys/epoll.h>
#include <errno.h>
//============================================================
#include "sockets.h"
#include "dns_parsing.h"
#include "dns_response.h"
#include "trie.h"
#include "config.h"
#include "block_lookup.h"
#include "zone_lookup.h"
#include "zone_answer.h"
#include "forwarding.h"
#include "signals.h"
#include "logger.h"
//============================================================
/**
 * @brief Stores shared DNS server resources.
 *
 * Provides access to configuration, local data tries,
 * listening sockets, forwarding and epoll.
 */
typedef struct {
    const Config *config;   //- CLI configuration
    TrieNode *block_root;   //- Root of block-trie
    TrieNode *zone_root;    //- Root of zone-trie
    ServerSockets *sockets; //- UDP/TCP sockets
    Forwarder *forwarder;   //- DoH forwarder
    int epoll_fd;           //- Epoll descriptor
} ServerContext;
//============================================================
/**
 * @brief Run the DNS proxy event loop.
 *
 * Initializes forwarding and TCP management, monitors
 * sockets and pipes through epoll, and performs cleanup
 * when the server terminates.
 *
 * @param ctx Shared server context.
 */
void server_run(ServerContext *ctx);

#endif