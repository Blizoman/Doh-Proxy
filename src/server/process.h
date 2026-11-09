/**
 * @file        process.h
 * @brief       DNS query processing interface
 * @author      Andrej Bližnák (xblizna00)
 * @date        9.11.2026
 * @details     Defines processing results and the interface
 *              for DNS query classification.
 */
#ifndef PROCESS_H
#define PROCESS_H
//============================================================
#include "server.h"
//============================================================
/**
 * @brief Defines the result of DNS message processing.
 */
typedef enum {
    PROCESS_DROP,  //- Drop message without response
    PROCESS_READY, //- Response ready inside buffer
    PROCESS_FORWARD//- Query has to be sent onto upstream
} ProcessStatus;
//============================================================
/**
 * @brief Stores the result of processing one DNS message.
 */
typedef struct {
    ProcessStatus status; //- What server will do next
    size_t response_len;  //- Size of DNS resposne
    uint8_t rcode;        //- DNS return code (ex.: NXDOMAIN)
    Verdict verdict;      //- category ('local','blocked',...)
    DNSQuery query;       //- Parsed DNS question with header
} ProcessResult;
//============================================================
/**
 * @brief Validate and classificate incoming DNS message.
 *
 * Checks local zones first, then blocklists, and forwards
 * queries that do not match either one.
 *
 * @param ctx Server context with zone and blocklist tries.
 * @param request Received DNS message.
 * @param request_len Message length.
 * @param response Output buffer for a local built response.
 * @param capacity Output bufer capacity.
 * @return Processing status, verdict and response metadata.
 */
ProcessResult process_message(ServerContext *ctx, const uint8_t *request, size_t request_len,
                              uint8_t *response, size_t capacity);

#endif