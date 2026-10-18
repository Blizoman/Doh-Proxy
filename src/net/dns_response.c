#include "dns_response.h"


// Write a 16-bit value in network byte order
static void write_u16(uint8_t *buffer, uint16_t value) {
    buffer[0] = (uint8_t)(value >> 8);
    buffer[1] = (uint8_t)(value & 0xFF);
}
// Write a 32-bit value in network byte order
static void write_u32(uint8_t *buffer, uint32_t value) {
    buffer[0] = (uint8_t)(value >> 24);
    buffer[1] = (uint8_t)(value >> 16);
    buffer[2] = (uint8_t)(value >> 8);
    buffer[3] = (uint8_t)(value & 0xFF);
}

// Build DNS response flags.
static uint16_t build_flags(uint16_t request_flags, uint8_t rcode, bool authoritative) {
    uint16_t flags = 0;

    flags |= 0x8000;                 // QR = response
    flags |= request_flags & 0x7800; // Copy OPCODE
    flags |= request_flags & 0x0100; // Copy RD
    flags |= request_flags & 0x0010; // Copy CD
    flags |= 0x0080;                 // RA = 1

    if (authoritative) {
        flags |= 0x0400;             // AA = 1
    }

    flags |= (rcode & 0x0F);

    return flags;
}

static bool write_a_record(uint8_t *response, size_t capacity, size_t *offset, uint32_t ttl, const char *ip) {
    if (*offset > capacity || capacity - *offset < 16) {
        return false;
    }
    write_u16(response + *offset, 0xC00C); //TODO: kompresny pointer
    *offset += 2;
    write_u16(response + *offset, 1); // A
    *offset += 2;
    write_u16(response + *offset, 1); // IN
    *offset += 2;
    write_u32(response + *offset, ttl); // TTL
    *offset += 4;
    write_u16(response + *offset, 4); // RDLENGHT
    *offset += 2;
    uint8_t ipv4[4];                        // IPv4
    if (inet_pton(AF_INET, ip, ipv4) != 1) {
        return false;
    }
    memcpy(response + *offset, ipv4, 4);
    *offset += 4;
    return true;
}

size_t dns_build_response(const uint8_t *request, const DNSQuery *query, uint8_t rcode,
                            bool authoritative, uint8_t *response, size_t capacity) {
    // Check for capacity (coudl store onyl 12b)
    if (capacity < 12) {
        return 0;
    }
    write_u16(response, query->header.id); // first two bytes for ID
    // Writeout and create flags
    uint16_t flags = build_flags(query->header.flags, rcode, authoritative);
    write_u16(response + 2, flags); // 3rd and 4th bytes for FLAGS
    
    size_t offset = 12;

    if (query->question_parsed) {
        if (query->question_end < 12) {
            return 0;
        }
        write_u16(response + 4, 1);

        // Determine bytes lenght of question
        size_t question_length = query->question_end - 12;
        if (question_length > capacity - offset) {
            return 0;
        }

        memcpy(response + offset, request + 12, question_length);
        offset += question_length;
    }
    else {
        write_u16(response + 4, 0);
    }
    
    write_u16(response + 6, 0);  // ANCOUNT
    write_u16(response + 8, 0);  // NSCOUNT
    write_u16(response + 10, 0); // ARCOUNT

    if (query->has_opt) {
        if (capacity - offset < 11) {
            return 0;
        }

        response[offset++] = 0;            // Root NAME
        write_u16(response + offset, 41);  // OPT TYPE
        offset += 2;
        write_u16(response + offset, 1232);// UDP payload size
        offset += 2;
        memset(response + offset, 0, 6);   // TTL(4) + RDLENGTH(2)
        offset += 6;
        write_u16(response + 10, 1);       // ARCOUNT
    }
    
    return offset;
}