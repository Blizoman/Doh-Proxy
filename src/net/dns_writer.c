#include "dns_writer.h"

void w_init(DNSWriter *w, uint8_t *buffer, size_t capacity) {
    w->buf = buffer;
    w->cap = capacity;
    w->off = 0;
    w->an = 0;
    w->ns = 0;
    w->ar = 0;
    w->failed = false;
}

void w_bytes(DNSWriter *w, const void *data, size_t length) {
    if (w->failed) {
        return;
    }
    // Check if length bytes fit into buff
    if (w->off > w->cap || w->cap - w->off < length) {
        w->failed = true;
        return;
    }
    memcpy(w->buf + w->off, data, length);
    w->off += length;
}

// Write a 16-bit value in network byte order
void w_u16(DNSWriter *w, uint16_t value) {
    uint8_t bytes[2];

    bytes[0] = (uint8_t)(value >> 8);
    bytes[1] = (uint8_t)(value & 0xFF);

    w_bytes(w, bytes, sizeof(bytes));
}

// Write a 32-bit value in network byte order
void w_u32(DNSWriter *w, uint32_t value) {
    uint8_t bytes[4];

    bytes[0] = (uint8_t)(value >> 24);
    bytes[1] = (uint8_t)(value >> 16);
    bytes[2] = (uint8_t)(value >> 8);
    bytes[3] = (uint8_t)(value & 0xFF);

    w_bytes(w, bytes, sizeof(bytes));
}

void w_name(DNSWriter *w, const char *name) {
    uint8_t zero = 0;
    
    if (name == NULL || name[0] == '\0') {
        w->failed = true;
        return;
    }
    
    if (strcmp(name, ".") == 0) {
        w_bytes(w, &zero, 1);
        return;
    }
    // name is only for reading purposes
    const char *current = name;
    // Final zero byte
    size_t wire_length = 1;     
    while (*current != '\0') {
        const char *dot = strchr(current, '.');
        size_t label_length;
        if (dot == NULL) {
            label_length = strlen(current);
        }
        else{
            label_length = dot - current;
        }
        if (label_length < 1 || label_length > 63) {
            w->failed = true;
            return;
        }
        wire_length += label_length + 1;
        
        if (wire_length > 255) {
            w->failed = true;
            return;
        }
        
        uint8_t length_byte = (uint8_t)label_length;
        w_bytes(w, &length_byte, 1);
        w_bytes(w, current, label_length);
        
        if (dot == NULL) {
            break;
        }
        // Edge case when home.lan.. -> should be denied chichi
        if (dot[1] == '.') {
            w->failed = true;
            return;
        }
        
        current = dot + 1;
        
    }
    // Termiantor
    w_bytes(w, &zero, 1);
}

void w_owner(DNSWriter *w, const uint8_t *wire, size_t len, const char *text) {
    if (text != NULL) {
        w_name(w, text);
    }
    else {
        w_bytes(w, wire, len);
    }
}

size_t w_rr_begin(DNSWriter *w, uint16_t type, uint32_t ttl) {
    w_u16(w, type); // TYPE
    w_u16(w, 1);    // CLASS
    w_u32(w, ttl);  // TLL
    size_t len_pos = w->off;
    w_u16(w, 0);    // RDLEN

    return len_pos;
}

static void w_rr_end(DNSWriter *w, size_t len_pos) {
    if (w->failed) {
        return;
    }
    // COntorl before calculation of RDATA_len
    if (len_pos > w->off || w->off - len_pos < 2) {
        w->failed = true;
        return;
    }
    size_t rd_length = w->off - (len_pos + 2);
    // UP to 65535
    if (rd_length > UINT16_MAX) {
        w->failed = true;
        return;
    }
    w->buf[len_pos] = (uint8_t)(rd_length >> 8);
    w->buf[len_pos + 1] = (uint8_t)(rd_length & 0xFF);
}

void rr_commit(DNSWriter *w, size_t len_pos, uint16_t *count) {
    w_rr_end(w, len_pos);
    if (w->failed) {
        return;
    }
    if (*count == UINT16_MAX) {
        w->failed = true;
        return;
    }
    (*count)++;
}