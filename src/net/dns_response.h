#ifndef DNS_RESPONSE_H
#define DNS_RESPONSE_H


#include "dns_parsing.h"

size_t dns_build_response(const uint8_t *request, const DNSQuery *query, uint8_t rcode,
                            bool authoritative, uint8_t *response, size_t capacity);

#endif