#ifndef PROCESS_H
#define PROCESS_H

#include "server.h"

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

ProcessResult process_message(ServerContext *ctx, const uint8_t *request, size_t request_len,
                              uint8_t *response, size_t capacity);

#endif