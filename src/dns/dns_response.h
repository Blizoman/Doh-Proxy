/**
 * @file        dns_response.h
 * @brief       DNS response construction   
 * @author      Andrej Bližnák (xblizna00)
 * @date        8.11.2026
 * @details     Defines DNS response codes and functions
 *              for building and finalizing  DNS responses.
 */
#ifndef DNS_RESPONSE_H
#define DNS_RESPONSE_H
//============================================================
#include <arpa/inet.h>
#include <string.h>
#include "dns_parsing.h"
#include "dns_writer.h"
//============================================================
/**
 * @brief DNS response codes used by the proxy.
 */
typedef enum {
    RCODE_NOERROR  = 0,
    RCODE_FORMERR  = 1,
    RCODE_SERVFAIL = 2,
    RCODE_NXDOMAIN = 3,
    RCODE_NOTIMP   = 4,
    RCODE_REFUSED  = 5
} DNSRcode;
//============================================================
/**
 * @brief Build a DNS response with the given RCODE.
 *
 * @param request Original DNS request.
 * @param query Parsed DNS query.
 * @param rcode Response code.
 * @param authoritative Whether to set AA.
 * @param response Output buffer.
 * @param capacity Output buffer capacity.
 * @return Response length, or 0 on failure.
 */
size_t dns_build_response(const uint8_t *request, const DNSQuery *query, uint8_t rcode,
                            bool authoritative, uint8_t *response, size_t capacity);
//============================================================
/**
 * @brief Start a DNS response and copy the question.
 *
 * @param w DNS writer.
 * @param request Original DNS request.
 * @param query Parsed DNS query.
 * @return True on success, false otherwise.
 */
bool resp_begin(DNSWriter *w, const uint8_t *request, const DNSQuery *query);
//============================================================
/**
 * @brief Finalize the DNS header and optional EDNS record.
 *
 * @param w DNS writer.
 * @param query Parsed DNS query.
 * @param rcode Response code.
 * @param authoritative Whether to set AA.
 * @return Response length, or 0 on failure.
 */
size_t resp_finish(DNSWriter *w, const DNSQuery *query, uint8_t rcode, bool authoritative);

#endif