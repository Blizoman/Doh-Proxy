/**
 * @file        dns_parsing.c
 * @brief       DNS message parsing and validation
 * @author      Andrej Bližnák (xblizna00)
 * @date        8.11.2026
 * @details     Parses DNS headers and questions, validates
 *              incoming queries and upstream responses,
 *              handles compressed RR names, and extracts
 *              EDNS metadata.
 */
#include "dns_parsing.h"

//============================================================
//=====================HEADER PARSE===========================
//============================================================
/**
 * @brief Parse the fixed 12-byte DNS message header.
 *
 * Reads six 16-bit fields from network byte order
 * into the DNSHeader structure.
 *
 * @param buffer Raw DNS message bytes.
 * @param length Total message length in bytes.
 * @param header Output structure for parsed header fields.
 * @return True if at least 12 bytes are available, false otherwise.
 */
bool dns_parse_header(const uint8_t *buffer, size_t length, DNSHeader *header) {
    //- Atleast 12B before reading 
    if (length < 12) {
        return false;
    }
    //: 0x12 -> shift left -> 0x1200 -> OR 0x34 -> 0x1234
    header->id = ((uint16_t)buffer[0] << 8) | buffer[1];
    header->flags = ((uint16_t)buffer[2] << 8) | buffer[3];
    header->qdcount = ((uint16_t)buffer[4] << 8) | buffer[5];
    header->ancount = ((uint16_t)buffer[6] << 8) | buffer[7];
    header->nscount = ((uint16_t)buffer[8] << 8) | buffer[9];
    header->arcount = ((uint16_t)buffer[10] << 8) | buffer[11];

    return true;
}
//============================================================
/**
 * @brief Validate the DNS header control fields.
 *
 * Rejects incoming responses (QR = 1), unsupported
 * operations (OPCODE != 0), and queries without
 * exactly one question (QDCOUNT != 1).
 *
 * @param header Previously parsed DNS header.
 * @return DNS_DROP, DNS_NOTIMP, DNS_FORMERR, or DNS_VALID.
 */
DNSValidation dns_validate_header(const DNSHeader *header) {
    uint16_t qr = (header->flags >> 15) & 0x0001;
    uint16_t opcode = (header->flags >> 11) & 0x000F; 
    uint16_t qdc = header->qdcount;
    //- QR = 1 -> response, not query -> drop
    if (qr == 1) {
        return DNS_DROP;
    }
    //- Only standard QUERY (OPCODE = 0) is supported
    if (opcode != 0) {
        return DNS_NOTIMP;
    }
    //- Only one DNS question is required (QDCOUNT = 1)
    if (qdc != 1) {
        return DNS_FORMERR;
    }
    return DNS_VALID;
}
//============================================================
//=====================QUESTION PARSE=========================
//============================================================

bool dns_parse_question(const uint8_t *buffer, size_t length, DNSQuestion *question, size_t *end_offset) {
    //- Skip header
    size_t offset = 12; 
    //- Track the QNAME terminator ("[0]")
    bool name_ended = false;

    while (offset < length) {
        uint8_t label_length = buffer[offset];

        //- Found terminator ("[0]")
        if (label_length == 0) {
            offset++;
            name_ended = true;
            break;
        }
        //- Reject compression ptrs (max length of label is 63 -> 0011 1111)
        if (label_length & 0xC0) {
            return false;
        }
        //- Check that the whole label fits inside the message
        if (label_length > length - offset - 1) {
            return false;
        }
        //- Next label 
        offset += 1 + label_length;
    }
    //- Reject QNAME without a terminator ("[0]")
    if (!name_ended) {
        return false;
    }

    //- QNAME length = Offset without header
    question->name_length = offset - 12;

    //- After QNAME, QTYPE and QCLASS require 4 bytes
    if (length - offset < 4) {
        return false;
    }

    //- Check maximum DNS QNAME wire length (255 bytes)
    if (offset - 12 > 255) {
        return false;
    }
    //- Preserve QNAME wire representation
    memcpy(question->name, buffer + 12, question->name_length);
    
    //- 0x12 -> shift left -> 0x1200 -> OR 0x34 -> 0x1234
    //- Two bytes into one 16 bite value
    question->qtype = ((uint16_t)buffer[offset] << 8) | buffer[offset + 1];
    question->qclass = ((uint16_t)buffer[offset + 2] << 8) | buffer[offset + 3];

    *end_offset = offset + 4;

    return true;
}
//============================================================
/**
 * @brief Skip a DNS name while validating its wire format.
 *
 * Supports length prefixed labels ([3]www) and backward
 * compression pointers. Validates reserved label types
 * and the maximum expanded name length.
 *
 * @param buffer DNS message bytes.
 * @param length Total DNS message length.
 * @param offset Position in the DNS message.
 * @return True if the name is valid, false otherwise.
 */
static bool dns_skip_name(const uint8_t *buffer, size_t length, size_t *offset) {
    size_t position = *offset;
    size_t end = 0;
    size_t name_length = 1;
    bool jumped = false;

    while(position < length) {
        uint8_t label_length = buffer[position];
        //- Gets 2highest bites (ex.: '00' - basic label, '11' - compress ptr)
        uint8_t label_type = label_length & 0xC0; // True whne type is CPTR

        //- End of name ("[0]"), restores the offset
        if (label_length == 0) {
            if (jumped) {
                *offset = end;
            }
            else{
                *offset = position + 1;
            }
            return true;
        }
        //- Compression pointer (first two bites = 1)
        if (label_type == 0xC0) {
            //- Requires 2B of PTR to determinate its target
            if (length - position < 2) {
                return false;
            }

            //- Determinate its value by ZERO-ing first two CPTR bites, shift left and join another byte
            //- (ex.: |C0 & 3F = 11000000 & 00111111| -> 00 << 8 = 0000 -> 0000 | 0C = 000C = 12)
            size_t target = ((size_t)(label_length & 0x3F) << 8) | buffer[position + 1];

            //- Accept only backward CPTR`s outside the DNS header
            if (target < 12 || target >= position) {
                return false;
            }
            //- Remember where the original name ends before jumping
            if (!jumped) {
                end = position + 2;
                jumped = true;
            }

            position = target;
            continue;
        }

        //- Unsupported label type
        if (label_type != 0) {
            return false;
        }

        //- Label must be storable inside DNS meessage
        if (label_length > length - position - 1) {
            return false;
        }
        //- ADD length of label with its lenght_byte 
        name_length += label_length + 1;
        //- Defined DNS message must be shorter then 255B in wire-fromat
        if (name_length > 255) {
            return false;
        }

        position += label_length + 1;
    }
    return false;
}
//============================================================
/**
 * @brief Validate and skip a DNS record.
 *
 * Parses the RR name, reads TYPE, CLASS and RDLENGTH,
 * validates the size of RDATA and skip them.
 *
 * @param buffer DNS message bytes.
 * @param length DNS message length.
 * @param offset Position of the record.
 * @param type Output RR type (ex.: A = 1, OPT = 41).
 * @param rr_class Output RR class or EDNS UDP payload size.
 * @param root_owner Output flag indicating the root owner ".".
 * @return True if the RR is valid, false otherwise.
 */
static bool dns_skip_rr(const uint8_t *buffer, size_t length, size_t *offset, 
                        uint16_t *type, uint16_t *rr_class, bool *root_owner) {
    //- Reject RR if its owner starts outside the DNS message
    if (*offset >= length) {
        return false;
    }
    //- Detect Root owner ('.') represented as one Zero-byte ("00")
    *root_owner = (buffer[*offset] == 0);

    //- Skip and validate RR name
    if (!dns_skip_name(buffer, length, offset)) {
        return false;
    }

    //- After RRname, requires 10B -> |TYPE(2B)|CLASS(2B)|TTL(4B)|RDlen(2B)| 
    if (length - *offset < 10) {
        return false;
    }
    //- Decodes RR TYPE, CLASS and LENGTH, TTL is skipped 
    //- [0]+[1] bytes for TYPE
    *type = ((uint16_t)buffer[*offset] << 8) | buffer[*offset + 1];
    //- [2]+[3] bytes for CLASS
    *rr_class = ((uint16_t)buffer[*offset + 2] << 8) | buffer[*offset + 3];
    //- [8]+[9] bytes for RDLENGTH
    uint16_t rd_length = ((uint16_t)buffer[*offset + 8] << 8) | buffer[*offset + 9];

    //- Jump to RDATA, validate if they can be stored inside packet
    *offset+=10;
    if (length - *offset < rd_length) {
        return false;
    }
    //- Skip RDATA and continue with next record
    *offset += rd_length;

    return true;
}
//============================================================

DNSValidation dns_validate_query(const uint8_t *buffer, size_t length, DNSQuery *query) {
    //- Init Default zero-ed query
    memset(query, 0, sizeof(*query));

    //- Parse DNS header
    if (!dns_parse_header(buffer, length, &query->header)) {
        return DNS_DROP;
    }

    //- Validate DNS header
    DNSValidation result = dns_validate_header(&query->header);
    if (result != DNS_VALID) {
        return result;
    }

    //- Parse QNAME, QTYPE and QCLASS
    if (!dns_parse_question(buffer, length, &query->question, &query->question_end)) {
        return DNS_FORMERR;
    }
    query->question_parsed = true;

    //- Parsed HEADER and QUESTION, offset pointing on ANSWER
    size_t offset = query->question_end;
    bool has_opt = false; // EDNS ?
    uint16_t udp_size = 0;

    //- RR Sections (ANSWER|AUTHORITY|ADDITIONAL)
    //- ANSWER SECTION
    for (uint16_t i = 0; i < query->header.ancount; i++) {
        uint16_t type;
        uint16_t rr_class;
        bool root_owner;
        //- Checks RR struct, get its TYPE, refuse OPT (OPT belongs to ADDITIONAL section)
        if (!dns_skip_rr(buffer, length, &offset, &type, &rr_class, &root_owner)) {
            return DNS_FORMERR;
        }
        if (type == 41) {
            return DNS_FORMERR;
        }
    }
    //- AUTHORITY SECTION
    for (uint16_t i = 0; i < query->header.nscount; i++) {
        uint16_t type;
        uint16_t rr_class;
        bool root_owner;
        //- Checks RR struct, get its TYPE, refuse OPT (OPT belongs to ADDITIONAL section)
        if (!dns_skip_rr(buffer, length, &offset, &type, &rr_class, &root_owner)) {
            return DNS_FORMERR;
        }
        if (type == 41) {
            return DNS_FORMERR;
        }
    }
    //- ADDITIONAL SECTION
    for (uint16_t i = 0; i < query->header.arcount; i++) {
        uint16_t type;
        uint16_t rr_class;
        bool root_owner;
        //- Checks RR struct, get its TYPE
        if (!dns_skip_rr(buffer, length, &offset, &type, &rr_class, &root_owner)) {
            return DNS_FORMERR;
        }
        //- OPT -> only one & has root-owner, otherwise false
        if (type == 41) {
            if (has_opt || !root_owner) {
                return DNS_FORMERR;
            }
            has_opt = true;
            udp_size = rr_class; //- When OPT active, CLASS declares its UDP payload size
        }
    }

    //- Reject garbage after last declared record (HEAD|QUE.|ANS.|AUT.|ADD.|''GARBAGE'')
    if (offset != length) {
        return DNS_FORMERR;
    }
    //- Set results into DNSQuery
    query->has_opt = has_opt;
    query->udp_size = udp_size;

    //- Support only IN (IN = 1) class
    if (query->question.qclass != 1) {
        return DNS_NOTIMP;
    }

    //- Refuse IXFR and AXFR 
    if (query->question.qtype == 251 || query->question.qtype == 252) {
        return DNS_REFUSED;
    }
    return DNS_VALID;
}
//============================================================

bool dns_question_equal(const DNSQuestion *a, const DNSQuestion *b) {
    //- Both questions have to be totally identical
    if (a->qtype != b->qtype || a->qclass != b->qclass || a->name_length != b->name_length) {
        return false;
    }
    //- QNAME compare
    for (size_t i = 0; i < a->name_length; i++) {
        unsigned char x = a->name[i];
        unsigned char y = b->name[i];
        //- lowercase every letter
        if (x >= 'A' && x <= 'Z') {
            x += 'a' - 'A';
        }
        if (y >= 'A' && y <= 'Z') {
            y += 'a' - 'A';
        }
        if (x != y) {
            return false;
        }
    }
    return true;
}
//============================================================

bool dns_validate_response(const uint8_t *buffer, size_t length, const DNSQuestion *expected) {
    DNSHeader header;    // Received response HEADER
    DNSQuestion question;// Received response QUESTION
    size_t end = 0;      // offset after question section

    //- Message has to be smaller then 65535B and has to own 12B header
    if (length > 65535 || !dns_parse_header(buffer, length, &header)) {
        return false;
    }

    uint16_t qr = (header.flags >> 15) & 0x0001;
    uint16_t opcode = (header.flags >> 11) & 0x000F;

    //- Require a standard DNS response (only one question)
    if (qr != 1 || opcode != 0 || header.qdcount != 1) {
        return false;
    }
    //- Parse the question QNAME, QTYPE, QCLASS
    if (!dns_parse_question(buffer, length, &question, &end)) {
        return false;
    }
    //- Compare obtained upstream question with original user question
    return dns_question_equal(&question, expected);
}
