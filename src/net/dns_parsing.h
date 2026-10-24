#ifndef DNS_PARSING_H
#define DNS_PARSING_H

#include <stdint.h>
#include <stddef.h>
#include <stdbool.h>
#include <string.h>


typedef enum {
    DNS_VALID,  // HEAD OK   -> continue
    DNS_DROP,   // QR=1      -> drop message
    DNS_NOTIMP, // OPCODE!=0 -> ret RDCODE 4
    DNS_FORMERR,// QDCOUNT!=1-> ret RCODE 1
    DNS_REFUSED //           -> ret RCODE 5
} DNSValidation;

typedef struct {
    uint16_t id;
    uint16_t flags;
    uint16_t qdcount;
    uint16_t ancount;
    uint16_t nscount;
    uint16_t arcount;
} DNSHeader;

typedef struct {
    uint8_t name[255];     // Original QNAME in DNS wire format
    size_t name_length;    // Number of bytes in QNAME
    uint16_t qtype;
    uint16_t qclass;
} DNSQuestion;

typedef struct {
    DNSHeader header;
    DNSQuestion question;
    bool question_parsed;
    bool has_opt;
    uint16_t udp_size;
    size_t question_end;
} DNSQuery;

bool dns_parse_header(const uint8_t *buffer, size_t length, DNSHeader *header);

DNSValidation dns_validate_header(const DNSHeader *header);

bool dns_parse_question(const uint8_t *buffer, size_t length, DNSQuestion *question, size_t *end_offset);

DNSValidation dns_validate_query(const uint8_t *buffer, size_t length, DNSQuery *query);

bool dns_question_equal(const DNSQuestion *a, const DNSQuestion *b);

bool dns_validate_response(const uint8_t *buffer, size_t length, const DNSQuestion *expected);
#endif