#ifndef DNS_PARSING_H
#define DNS_PARSING_H
//============================================================
#include <stdint.h>
#include <stddef.h>
#include <stdbool.h>
#include <string.h>
//============================================================
typedef enum {
    DNS_VALID,  // HEAD OK   -> continue
    DNS_DROP,   // QR=1      -> drop message
    DNS_NOTIMP, // OPCODE!=0 -> ret RDCODE 4
    DNS_FORMERR,// QDCOUNT!=1-> ret RCODE 1
    DNS_REFUSED //           -> ret RCODE 5
} DNSValidation;
//============================================================
/**
 * @brief Represents the fixed 12 byte DNS message header.
 *
 * Stores the transaction ID, control flags, and record
 * counts for the four DNS message sections.
 */
typedef struct {
    uint16_t id;     // 2B 
    uint16_t flags;  // 2B - QR, OPCODE, AA, TC, RD,...
    uint16_t qdcount;// 2B - Questions (proxy expects 1 by assign.)
    uint16_t ancount;// 2B - Answer records
    uint16_t nscount;// 2B - Authority records
    uint16_t arcount;// 2B - Additional records
} DNSHeader;
//============================================================
/**
 * @brief Stores a parsed DNS question.
 *
 * Keeps the original QNAME wire representation,
 * its byte length, and the requested DNS type and class.
 */
typedef struct {       
    uint8_t name[255];  // QNAME (wire-format) (ex.: [3]www[1]a[2]sk[0])
    size_t name_length; // Number of bytes in QNAME
    uint16_t qtype;     // QTYPE (RRtype) (ex.: "A", "AAAA", "MX", ...)
    uint16_t qclass;    // QCLASS (Class) (ex.: "IN")
} DNSQuestion;
//============================================================
/**
 * @brief Stores a parsed DNS query and validation metadata.
 *
 * Combines the DNS header, question, EDNS information,
 * and parsing state needed for response construction.
 */
typedef struct {
    DNSHeader header;    // Parsed 12-byte DNS header
    DNSQuestion question;// QNAME, QTYPE and QCLASS
    bool question_parsed;// True after successful question parsing
    bool has_opt;        // EDNS OPT record present
    uint16_t udp_size;   // Advertised EDNS UDP payload size
    size_t question_end; // Offset immediately after QTYPE/QCLASS
} DNSQuery;
//============================================================
bool dns_parse_header(const uint8_t *buffer, size_t length, DNSHeader *header);
//============================================================
DNSValidation dns_validate_header(const DNSHeader *header);
//============================================================
/**
 * @brief Parse an uncompressed DNS question from a message.
 *
 * Reads QNAME labels, validates their boundaries and 
 * total wire length, decodes QTYPE
 * and QCLASS in network byte order.
 *
 * @param buffer Raw DNS message bytes.
 * @param length Message length in bytes.
 * @param question Output structure for parsed question.
 * @param end_offset Output offset after QCLASS.
 * @return True on successful parsing, false on malformed input.
 */
bool dns_parse_question(const uint8_t *buffer, size_t length, DNSQuestion *question, size_t *end_offset);
//============================================================
DNSValidation dns_validate_query(const uint8_t *buffer, size_t length, DNSQuery *query);
//============================================================
bool dns_question_equal(const DNSQuestion *a, const DNSQuestion *b);
//============================================================
bool dns_validate_response(const uint8_t *buffer, size_t length, const DNSQuestion *expected);
#endif