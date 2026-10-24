#include "dns_response.h"


// Re-write 2-bytes without moving head
static void put_u16(uint8_t *p, uint16_t value) {
    p[0] = (uint8_t)(value >> 8);
    p[1] = (uint8_t)(value & 0xFF);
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

bool resp_begin(DNSWriter *w, const uint8_t *request, const DNSQuery *query) {
    if (w->cap < 12) {
        return false;
    }
    uint8_t header[12] = {0};
    w_bytes(w, header, sizeof(header));

    // QUESTION
    if (query->question_parsed) {
        if (query->question_end < 12) {
            return false;
        }

        size_t question_length = query->question_end - 12;
        w_bytes(w, request + 12, question_length);
    }
    return !w->failed;
}

size_t resp_finish(DNSWriter *w, const DNSQuery *query, uint8_t rcode, bool authoritative) {
    if (query->has_opt) {
        uint8_t root = 0;
        w_bytes(w, &root, 1);
        w_u16(w, 41);
        w_u16(w, 1232);
        w_u32(w, 0);
        w_u16(w, 0);
        
        if (!w->failed) {
            w->ar++;
        }
    }

    if (w->failed || w->off < 12) {
        return 0;
    }
   
    uint16_t flags = build_flags(query->header.flags, rcode, authoritative);

    put_u16(w->buf + 0, query->header.id);
    put_u16(w->buf + 2, flags);
    put_u16(w->buf + 4, query->question_parsed ? 1 : 0);
    put_u16(w->buf + 6, w->an);
    put_u16(w->buf + 8, w->ns);
    put_u16(w->buf + 10, w->ar);

    return w->off;
}


size_t dns_build_response(const uint8_t *request, const DNSQuery *query, uint8_t rcode,
                            bool authoritative, uint8_t *response, size_t capacity) {
    DNSWriter w;
    w_init(&w, response, capacity);

    if (!resp_begin(&w, request, query)) {
        return 0;
    }

    return resp_finish(&w, query, rcode, authoritative);
}