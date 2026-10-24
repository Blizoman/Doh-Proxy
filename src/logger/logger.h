#ifndef LOGGER_H
#define LOGGER_H

#include <arpa/inet.h>
#include <stdio.h>
#include <string.h>
#include <time.h>
#include <unistd.h>
#include <stdint.h>
#include "reply.h"
#include "dns_parsing.h"

typedef enum {
    VERDICT_LOCAL,
    VERDICT_BLOCKED,
    VERDICT_FORWARDED,
    VERDICT_INVALID,
    VERDICT_DROPPED
} Verdict;

typedef struct {
    int value;
    const char *name;
} NameEntry;


void log_message(const ReplyTarget *target, const DNSQuery *query, Verdict verdict, int rcode);

#endif