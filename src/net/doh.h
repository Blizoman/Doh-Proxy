#ifndef DOH_H
#define DOH_H

#include <stdint.h>
#include <stdlib.h>
#include <stddef.h>
#include <stdbool.h>
#include <config.h>
#include <curl/curl.h>
#include <string.h>

#include "dns_parsing.h"

typedef struct {
    uint8_t *data;
    size_t capacity;
    size_t length;
} DohBuffer;

typedef struct {
    CURL *curl;
    struct curl_slist *headers;
    DohBuffer buffer;
} DohContext;

bool doh_query(const Config *config, const uint8_t *request, size_t request_len, uint8_t *response,
               size_t capacity, size_t *response_len);

#endif