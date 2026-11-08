/**
 * @file        dns_response.c
 * @brief       DNS response construction
 * @author      Andrej Bližnák (xblizna00)
 * @date        8.11.2026
 * @details     Builds DNS response headers, flags,
 *              question sections and EDNS OPT records.
 */
#include "dns_response.h"

/**
 * @brief Write a 16 bites value at a fixed buffer position.
 *
 * @param p Destination buffer position.
 * @param value Value in host byte order.
 */
static void put_u16(uint8_t *p, uint16_t value) {
    //- Re-write 2B without moving offset
    p[0] = (uint8_t)(value >> 8);
    p[1] = (uint8_t)(value & 0xFF);
}
//============================================================
/**
 * @brief Build DNS response flags from request flags.
 *
 * @param request_flags Original DNS request flags.
 * @param rcode DNS response code.
 * @param authoritative Whether to set the AA flag.
 * @return Encoded 16-bit DNS response flags.
 */
static uint16_t build_flags(uint16_t request_flags, uint8_t rcode, bool authoritative) {
    uint16_t flags = 0;
    //- |QR(1)|OPCODE(4)|AA(1)|TC(1)|RD(1)|RA(1)|Z(1)|AD(1)|CD(1)|RCODE(4)|
    flags |= 0x8000;                 // QR = response (b.: 1000 0. 0. 0.)
    flags |= request_flags & 0x7800; // Copy OPCODE (b.: 0111 1000 0. 0.)
    flags |= request_flags & 0x0100; // Copy RD     (b.: 0000 0001 0. 0.)
    flags |= request_flags & 0x0010; // Copy CD     (b.: 0. 0. 0001 0.)
    flags |= 0x0080;                 // RA = 1      (b.: 0. 0. 1000 0.)

    if (authoritative) {
        flags |= 0x0400;             // AA = 1      (b.: 0. 0100 0. 0.)
    }

    flags |= (rcode & 0x0F);         // RCODE       (b.: 0. 0. 0. 1111)

    return flags;
}
//============================================================

bool resp_begin(DNSWriter *w, const uint8_t *request, const DNSQuery *query) {
    if (w->cap < 12) {
        return false;
    }
    //- HEADER
    uint8_t header[12] = {0};
    w_bytes(w, header, sizeof(header));

    //- QUESTION
    if (query->question_parsed) {
        if (query->question_end < 12) {
            return false;
        }
        //- Copy original question section (QNAME, QTYPE, QCLASS)
        size_t question_length = query->question_end - 12;
        w_bytes(w, request + 12, question_length);
    }
    return !w->failed;
}
//============================================================

size_t resp_finish(DNSWriter *w, const DNSQuery *query, uint8_t rcode, bool authoritative) {
    if (query->has_opt) {
        uint8_t root = 0;    
        w_bytes(w, &root, 1);//- QNAME -> root owner
        w_u16(w, 41);        //- QTYPE -> OPT
        w_u16(w, 1232);      //- QCALSS UDP payload size
        w_u32(w, 0);         //- TTL
        w_u16(w, 0);         //- RDlen
        
        if (!w->failed) {
            w->ar++;    //- additional answer cnt
        }
    }
    //- Incomplete header or buffer is full
    if (w->failed || w->off < 12) {
        return 0;
    }
    //- Build the flags
    uint16_t flags = build_flags(query->header.flags, rcode, authoritative);

    //- Build the header
    put_u16(w->buf + 0, query->header.id);               //- 2B for an ID
    put_u16(w->buf + 2, flags);                          //- 2B for flags
    put_u16(w->buf + 4, query->question_parsed ? 1 : 0); //- 2B for a QR
    put_u16(w->buf + 6, w->an);                          //- 2B for an Answer section
    put_u16(w->buf + 8, w->ns);                          //- 2B for an Authority section
    put_u16(w->buf + 10, w->ar);                         //- 2B for an Additional section

    return w->off;
}
//============================================================

size_t dns_build_response(const uint8_t *request, const DNSQuery *query, uint8_t rcode,
                            bool authoritative, uint8_t *response, size_t capacity) {
    //- Initialize Writer
    DNSWriter w;
    w_init(&w, response, capacity);
    //- Start DNS response
    if (!resp_begin(&w, request, query)) {
        return 0;
    }
    //- Finish and return length of builded response
    return resp_finish(&w, query, rcode, authoritative);
}