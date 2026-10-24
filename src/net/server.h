#ifndef SERVER_H
#define SERVER_H

#include <sys/epoll.h>
#include <errno.h>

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

typedef enum {
    PROCESS_DROP,
    PROCESS_READY,
    PROCESS_FORWARD
} ProcessStatus;

typedef struct {
    ProcessStatus status;
    size_t response_len;
    uint8_t rcode;
    Verdict verdict;
    DNSQuery query;
} ProcessResult;

typedef struct {
    const Config *config;
    TrieNode *block_root;
    TrieNode *zone_root;
    ServerSockets *sockets;
} ServerContext;

void server_run(ServerContext *ctx);

#endif