/**
 * @file        logger.h
 * @brief       DNS query logging interface
 * @author      Andrej Bližnák (xblizna00)
 * @date        7.11.2026
 * @details     Defines DNS query verdicts and the interface
 *              for writing structured query logs to stdout.
 */
//============================================================
#ifndef LOGGER_H
#define LOGGER_H
//============================================================
#include <arpa/inet.h>
#include <stdio.h>
#include <string.h>
#include <time.h>
#include <unistd.h>
#include <stdint.h>
#include "reply.h"
#include "dns_parsing.h"
//============================================================
/**
 * @brief Classification assigned to a received DNS message.
 */
typedef enum {
    VERDICT_LOCAL,      // Answered from a loaded DNS zone
    VERDICT_BLOCKED,    // Matched a blocklist entry
    VERDICT_FORWARDED,  // Handled by the upstream 
    VERDICT_INVALID,    // Rejected with a DNS error response
    VERDICT_DROPPED     // Discarded without sending a response
} Verdict;
//============================================================
/**
 * @brief Maps a numeric DNS value to its textual mnemonic.
 */
typedef struct {       // |1| -> "A", |28| -> "AAAA", ...
    int value;         // Numeric QTYPE or RCODE
    const char *name;  // Text mnemonic, (ex.: "AAAA" or "NXDOMAIN")
} NameEntry;
//============================================================

void log_message(const ReplyTarget *target, const DNSQuery *query, Verdict verdict, int rcode);

#endif