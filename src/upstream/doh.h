/**
 * @file        doh.h
 * @brief       DNS-over-HTTPS client interface
 * @author      Andrej Bližnák (xblizna00)
 * @date        8.11.2026
 * @details     Defines DoH request data and the upstream
 *              query interface using libcurl.
 */
#ifndef DOH_H
#define DOH_H
//============================================================
#include <stdint.h>
#include <stdlib.h>
#include <stddef.h>
#include <stdbool.h>
#include <config.h>
#include <curl/curl.h>
#include <string.h>
//============================================================
#include "dns_parsing.h"
//============================================================
typedef struct {
    uint8_t *data;  //- Data buffer
    size_t capacity;//- Maximum bytes to store inside data buff
    size_t length;  //- Actually stored bytes inside data buff
} DohBuffer;
//============================================================
typedef struct {
    CURL *curl;      //- Configuration/state of HTTP request
    struct curl_slist *headers;//- List of HTTP headers
    DohBuffer buffer;//- Data buffer for response
} DohContext;
//============================================================
bool doh_query(const Config *config, const uint8_t *request, size_t request_len, uint8_t *response,
               size_t capacity, size_t *response_len);

#endif