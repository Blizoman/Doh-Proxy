/* AI-ASSISTED: test scaffolding drafted with an AI assistant. */

/**
 * @file test_util.h
 * @brief Helpers that build raw DNS messages for the unit tests.
 *
 * Messages are assembled byte by byte so that tests can also produce
 * malformed input (bad labels, truncated questions, wrong counts, ...).
 */
#ifndef TEST_UTIL_H
#define TEST_UTIL_H

#include <stddef.h>
#include <stdint.h>
#include <string.h>

#define TU_HEADER_SIZE 12
#define TU_FLAG_RD     0x0100

/** Store a 16-bit value in network byte order. */
static inline void tu_put16(uint8_t *p, uint16_t value) {
    p[0] = (uint8_t)(value >> 8);
    p[1] = (uint8_t)(value & 0xFF);
}

/** Read a 16-bit value in network byte order. */
static inline uint16_t tu_get16(const uint8_t *p) {
    return (uint16_t)((p[0] << 8) | p[1]);
}

/**
 * Encode "www.example.com" as DNS wire format (3www7example3com0).
 * The empty string (or ".") is the root name. Label lengths are NOT validated,
 * so tests can build 63/64 octet labels on purpose.
 * @return number of bytes written.
 */
static inline size_t tu_name(uint8_t *out, const char *name) {
    size_t pos = 0;
    const char *label = name;

    while (*label != '\0' && !(label[0] == '.' && label[1] == '\0')) {
        const char *dot = strchr(label, '.');
        size_t len = (dot != NULL) ? (size_t)(dot - label) : strlen(label);

        out[pos++] = (uint8_t)len;
        memcpy(out + pos, label, len);
        pos += len;
        if (dot == NULL) {
            break;
        }
        label = dot + 1;
    }
    out[pos++] = 0;
    return pos;
}

/**
 * Build a complete query: header (QDCOUNT=1) + question from a ready wire name.
 * @return message length.
 */
static inline size_t tu_query_wire(uint8_t *buf, uint16_t id, uint16_t flags,
                                   const uint8_t *wire_name, size_t wire_len,
                                   uint16_t qtype, uint16_t qclass) {
    memset(buf, 0, TU_HEADER_SIZE);
    tu_put16(buf, id);
    tu_put16(buf + 2, flags);
    tu_put16(buf + 4, 1);

    size_t pos = TU_HEADER_SIZE;
    memcpy(buf + pos, wire_name, wire_len);
    pos += wire_len;
    tu_put16(buf + pos, qtype);
    tu_put16(buf + pos + 2, qclass);
    return pos + 4;
}

/** Build a standard query for a dotted name (class IN, RD set). */
static inline size_t tu_query(uint8_t *buf, const char *name, uint16_t qtype) {
    uint8_t wire[300];
    size_t wire_len = tu_name(wire, name);
    return tu_query_wire(buf, 0x1234, TU_FLAG_RD, wire, wire_len, qtype, 1);
}

/** Section selector for tu_add_rr(). */
enum { TU_AN = 6, TU_NS = 8, TU_AR = 10 };

/**
 * Append an empty resource record (TTL 0, RDLENGTH 0) and increase the count
 * of the chosen section. Call it in section order (AN, then NS, then AR).
 * @return new message length.
 */
static inline size_t tu_add_rr(uint8_t *buf, size_t len, int section, const char *owner,
                               uint16_t type, uint16_t rclass) {
    len += tu_name(buf + len, owner);
    tu_put16(buf + len, type);
    tu_put16(buf + len + 2, rclass);
    memset(buf + len + 4, 0, 6);            /* TTL (4) + RDLENGTH (2) */
    len += 10;

    tu_put16(buf + section, (uint16_t)(tu_get16(buf + section) + 1));
    return len;
}

/** Append an EDNS OPT record (root owner) advertising @p udp_size. */
static inline size_t tu_add_opt(uint8_t *buf, size_t len, uint16_t udp_size) {
    return tu_add_rr(buf, len, TU_AR, "", 41, udp_size);
}

#endif
