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

static bool dns_skip_name(const uint8_t *buffer, size_t length, size_t *offset) {
    size_t position = *offset;
    size_t end = 0;
    size_t name_length = 1;
    bool jumped = false;

    while(position < length) {
        uint8_t label_length = buffer[position];
        uint8_t label_type = label_length & 0xC0;

        // End of name
        if (label_length == 0) {
            if (jumped) {
                *offset = end;
            }
            else{
                *offset = position + 1;
            }
            return true;
        }
        // Compression pointer
        if (label_type == 0xC0) {
            if (length - position < 2) {
                return false;
            }

            size_t target = ((size_t)(label_length & 0x3F) << 8) | buffer[position + 1];

            if (target < 12 || target >= position) {
                return false;
            }
            if (!jumped) {
                end = position + 2;
                jumped = true;
            }

            position = target;
            continue;
        }

        // Reserved label type
        if (label_type != 0) {
            return false;
        }

        // Label outside packet
        if (label_length > length - position - 1) {
            return false;
        }

        name_length += label_length + 1;

        if (name_length > 255) {
            return false;
        }

        position += label_length + 1;
    }
    return false;
}
//============================================================

static bool dns_skip_rr(const uint8_t *buffer, size_t length, size_t *offset, 
            uint16_t *type, uint16_t *rr_class, bool *root_owner) {
        
    if (*offset >= length) {
        return false;
    }
    *root_owner = (buffer[*offset] == 0);

    if (!dns_skip_name(buffer, length, offset)) {
        return false;
    }

    if (length - *offset < 10) {
        return false;
    }

    *type = ((uint16_t)buffer[*offset] << 8) | buffer[*offset + 1];
    *rr_class = ((uint16_t)buffer[*offset + 2] << 8) | buffer[*offset + 3];
    uint16_t rd_length = ((uint16_t)buffer[*offset + 8] << 8) | buffer[*offset + 9];

    *offset+=10;

    if (length - *offset < rd_length) {
        return false;
    }

    *offset += rd_length;

    return true;
}
//============================================================

DNSValidation dns_validate_query(const uint8_t *buffer, size_t length, DNSQuery *query) {
    memset(query, 0, sizeof(*query));

    // Steps 1-2-3-4
    if (!dns_parse_header(buffer, length, &query->header)) {
        return DNS_DROP;
    }

    DNSValidation result = dns_validate_header(&query->header);
    if (result != DNS_VALID) {
        return result;
    }

    // Step 5
    if (!dns_parse_question(buffer, length, &query->question, &query->question_end)) {
        return DNS_FORMERR;
    }
    query->question_parsed = true;

    // Step 6
    size_t offset = query->question_end;
    bool has_opt = false;
    uint16_t udp_size = 0;

    // ANSWER
    for (uint16_t i = 0; i < query->header.ancount; i++) {
        uint16_t type, rr_class;
        bool root_owner;

        if (!dns_skip_rr(buffer, length, &offset, &type, &rr_class, &root_owner)) {
            return DNS_FORMERR;
        }
        if (type == 41) {
            return DNS_FORMERR;
        }
    }
    // AUTHORITY
    for (uint16_t i = 0; i < query->header.nscount; i++) {
        uint16_t type, rr_class;
        bool root_owner;

        if (!dns_skip_rr(buffer, length, &offset, &type, &rr_class, &root_owner)) {
            return DNS_FORMERR;
        }
        if (type == 41) {
            return DNS_FORMERR;
        }
    }
    // ADDITIONAL
    for (uint16_t i = 0; i < query->header.arcount; i++) {
        uint16_t type, rr_class;
        bool root_owner;

        if (!dns_skip_rr(buffer, length, &offset, &type, &rr_class, &root_owner)) {
            return DNS_FORMERR;
        }
        if (type == 41) {
            if (has_opt || !root_owner) {
                return DNS_FORMERR;
            }
            has_opt = true;
            udp_size = rr_class;
        }
    }

    // TODO: overit v issues (trailing bytes).
    if (offset != length) {
        return DNS_FORMERR;
    }

    query->has_opt = has_opt;
    query->udp_size = udp_size;

    // Step 7
    if (query->question.qclass != 1) {
        return DNS_NOTIMP;
    }

    // step 8
    if (query->question.qtype == 251 || query->question.qtype == 252) {
        return DNS_REFUSED;
    }
    return DNS_VALID;
}
//============================================================

bool dns_question_equal(const DNSQuestion *a, const DNSQuestion *b) {
    if (a->qtype != b->qtype || a->qclass != b->qclass || a->name_length != b->name_length) {
        return false;
    }

    for (size_t i = 0; i < a->name_length; i++) {
        unsigned char x = a->name[i];
        unsigned char y = b->name[i];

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
    DNSHeader header;
    DNSQuestion question;
    size_t end = 0;

    if (length > 65535 || !dns_parse_header(buffer, length, &header)) {
        return false;
    }

    uint16_t qr = (header.flags >> 15) & 0x0001;
    uint16_t opcode = (header.flags >> 11) & 0x000F;

    if (qr != 1 || opcode != 0 || header.qdcount != 1) {
        return false;
    }
    if (!dns_parse_question(buffer, length, &question, &end)) {
        return false;
    }
    return dns_question_equal(&question, expected);
}
