/**
 * @file        forwarding.h
 * @brief       DNS forwarding interface
 * @author      Andrej Bližnák (xblizna00)
 * @date        8.11.2026
 * @details     Defines pending requests and asynchronous
 *              forwarding functions.
 */
#ifndef FORWARDING_H
#define FORWARDING_H
//============================================================
#include <unistd.h>
#include <sys/types.h>
#include <sys/wait.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <errno.h>
#include <signal.h>
#include <sys/epoll.h>
#include <fcntl.h>
#include <time.h>
#include <limits.h>
//============================================================
#include "doh.h"
#include "reply.h"
#include "dns_response.h"
#include "logger.h"
#include "io.h"
//============================================================
/**
 * @brief Stores one active upstream DNS request.
 *
 * Keep the child process, pipe, DNS buffers and
 * client destination until the request complete.
 */
typedef struct {
    EpollTag tag;       //- Epoll event identification

    bool active;        //- If actual slot is being used
    pid_t pid;          //- ID of child (created trough fork())
    int pipe_fd;        //- Reading-end of pipe inside parent process

    uint8_t *request;   //- Copy of original DNS query
    size_t request_len; //- Lenght of DNS query

    uint8_t header[2];  //- 2B header response of child
    size_t header_got;  //- How many bytes already received from header

    uint8_t *response;  //- Buffer for DNS response
    size_t response_len;//- Expected response lenght
    size_t received;    //- How many bytes of response we already received

    ReplyTarget target; //- Original client (for reply management)
} PendingRequest;
//============================================================
/**
 * @brief Manages concurrent upstream DNS requests.
 *
 * Stores the configuration, epoll instance and
 * fixed-size array of pending request slots.
 */
typedef struct {
    const Config *config;   //- URL of upstream, timeout, TLS settings
    int epoll_fd;           //- epoll instance of server

    size_t max_pending;     //- Maximum number of parallel upstream requests
    PendingRequest *pending;//- Array of all slots
    size_t count;           //- Number of active requests
} Forwarder;
//============================================================
/**
 * @brief Create a forwarder with a fixed request limit.
 *
 * @param config Proxy configuration.
 * @param epoll_fd Server epoll descriptor.
 * @param max_pending Maximum concurrent upstream requests.
 * @return Forwarder pointer, or NULL on failure.
 */
Forwarder *forward_create(const Config *config, int epoll_fd, size_t max_pending);
//============================================================
/**
 * @brief Start an asynchronous upstream DNS request.
 *
 * Creates a child process for the blocking DoH request
 * and registers its pipe with the server epoll instance.
 *
 * @param forwarder Forwarder context.
 * @param request Original DNS query.
 * @param request_len Query length.
 * @param target Client reply destination.
 * @return True if started, false on failure.
 */
bool forwarder_start(Forwarder *forwarder, const uint8_t *request, size_t request_len, const ReplyTarget *target);
//============================================================
/**
 * @brief Process an event from a DoH child pipe.
 *
 * Reads the response length and DNS message.
 * Completes the request when all data is received
 * or sends SERVFAIL if reading fails.
 *
 * @param forwarder Forwarder context.
 * @param tag Epoll tag identifying the pending request.
 * @param events Reported epoll events.
 */
void forwarder_on_event(Forwarder *forwarder, EpollTag *tag, uint32_t events);
//============================================================
/**
 * @brief Stop all active upstream requests.
 *
 * Sends SERVFAIL for pending requests and
 * terminates their child processes.
 *
 * @param forwarder Forwarder context.
 */
void forwarder_shutdown(Forwarder *forwarder);
//============================================================
/**
 * @brief Destroy the forwarder and release its resources.
 *
 * Stops pending requests and frees the request array
 * and forwarder structure.
 *
 * @param forwarder Forwarder context.
 */
void forwarder_destroy(Forwarder *forwarder);

#endif