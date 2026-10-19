#ifndef DNS_WRITER_H
#define DNS_WRITER_H

#include <arpa/inet.h>
#include <string.h>
#include <stdbool.h>
#include <stdint.h>

typedef struct {
    uint8_t *buf;   // Response buffer
    size_t cap;     // Buffer capacity
    size_t off;     // Current write offset

    uint16_t an;    // Answer count
    uint16_t ns;    // Authority count
    uint16_t ar;    // Additional count

    bool failed;    // Sticky error -> buff full
} DNSWriter;

void w_init(DNSWriter *w, uint8_t *buffer, size_t capacity);

void w_bytes(DNSWriter *w, const void *data, size_t length);

void w_u16(DNSWriter *w, uint16_t value);

void w_u32(DNSWriter *w, uint32_t value);

void w_name(DNSWriter *w, const char *name);

void w_owner(DNSWriter *w, const uint8_t *wire, size_t len, const char *text);

size_t w_rr_begin(DNSWriter *w, uint16_t type, uint32_t ttl);

void rr_commit(DNSWriter *w, size_t len_pos, uint16_t *count);

#endif