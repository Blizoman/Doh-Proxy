/**
 * @file        dns_parsing.h
 * @brief       DNS message parsing interface
 * @author      Andrej Bližnák (xblizna00)
 * @date        8.11.2026
 * @details     Defines DNS message structures and functions
 *              for parsing and validating DNS queries
 *              and upstream responses.
 */
#ifndef DNS_PARSING_H
#define DNS_PARSING_H
//============================================================
#include <stdint.h>
#include <stddef.h>
#include <stdbool.h>
#include <string.h>
//============================================================
/**
 * @brief Result of DNS query validation.
 *
 * Indicates wheen the message is accepted, silently
 * dropped, or rejected with a specific DNS response code.
 */
typedef enum {
    DNS_VALID,  // Query accepted        -> continue processing
    DNS_DROP,   // No response is sent   -> drop message
    DNS_NOTIMP, // Unsupported opclass   -> ret RDCODE 4
    DNS_FORMERR,// Malformed DNS message -> ret RCODE 1
    DNS_REFUSED // AXFR/IXFR requests    -> ret RCODE 5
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
    uint16_t qtype;     // numeric QTYPE (RRtype) (ex.: "A = 1", "AAAA = 28"...)
    uint16_t qclass;    // numeric QCLASS (Class) (ex.: "IN = 1")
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
    uint16_t udp_size;   // Declared EDNS UDP payload size
    size_t question_end; // Offset immediately after QTYPE/QCLASS
} DNSQuery;
//============================================================
/**
 * @brief Parse the fixed 12B DNS message header.
 *
 * Reads six 16bit fields from network byte order
 * into the DNSHeader structure.
 *
 * @param buffer DNS message bytes.
 * @param length Message length in bytes.
 * @param header Output structure for parsed header fields.
 * @return True if the complete header is available, false otherwise.
 */
bool dns_parse_header(const uint8_t *buffer, size_t length, DNSHeader *header);
//============================================================
/**
 * @brief Validate the DNS header control fields.
 *
 * Drop incoming responses (QR = 1), reject unsupported
 * operations (OPCODE != 0), and requires only one
 * question (QDCOUNT = 1).
 *
 * @param header Previously parsed DNS header.
 * @return DNS_DROP, DNS_NOTIMP, DNS_FORMERR, or DNS_VALID.
 */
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
/**
 * @brief Parse and validate an incoming DNS query.
 *
 * Validates DNS header, question, resource record
 * sections, EDNS OPT, supported query class,
 * and refuses IXFR and AXFR QTYPE.
 *
 * @param buffer DNS message bytes.
 * @param length Message length.
 * @param query Output structure for parsed query metadata.
 * @return DNS_VALID or the corresponding validation result.
 */
DNSValidation dns_validate_query(const uint8_t *buffer, size_t length, DNSQuery *query);
//============================================================
/**
 * @brief Compare two DNS questions if they r equal.
 *
 * Checks QTYPE, QCLASS, and QNAME wire length.
 * Compares QNAME bytes (case-insensitive) for ASCII letters.
 *
 * @param a First DNS question.
 * @param b Second DNS question.
 * @return True if both questions match, false otherwise.
 */
bool dns_question_equal(const DNSQuestion *a, const DNSQuestion *b);
//============================================================
/**
 * @brief Validate an upstream DNS response with a user query.
 *
 * Checks the response size, DNS header fields, and
 * Question section. The returned question must
 * match the original QNAME, QTYPE, and QCLASS.
 *
 * @param buffer Upstream DNS response.
 * @param length Response length in bytes.
 * @param expected Original DNS question sent upstream.
 * @return True if the checked response fields are valid
 *         and the question matches, false otherwise.
 */
bool dns_validate_response(const uint8_t *buffer, size_t length, const DNSQuestion *expected);
#endif