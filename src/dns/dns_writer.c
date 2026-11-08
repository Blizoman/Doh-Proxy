/**
 * @file        dns_writer.c
 * @brief       DNS message writing implementation
 * @author      Andrej Bližnák (xblizna00)
 * @date        8.11.2026
 * @details     Writes DNS names, integers and resource
 *              records into a bounded response buffer.
 */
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
//============================================================

void w_bytes(DNSWriter *w, const void *data, size_t length) {
    if (w->failed) {
        return;
    }
    //- Check if enough buffer space remains
    if (w->off > w->cap || w->cap - w->off < length) {
        w->failed = true;
        return;
    }
    //- Write-out bytes 
    memcpy(w->buf + w->off, data, length);
    w->off += length;
}
//============================================================

void w_u16(DNSWriter *w, uint16_t value) {
    uint8_t bytes[2];
    // Write a 16-bit value in network byte order
    //- (ex.: val = 0x1234 -> |byt[0]=0x12, byt[1]=0x34|)
    bytes[0] = (uint8_t)(value >> 8);
    bytes[1] = (uint8_t)(value & 0xFF);

    w_bytes(w, bytes, sizeof(bytes));
}
//============================================================

void w_u32(DNSWriter *w, uint32_t value) {
    uint8_t bytes[4];
    // Write a 32-bit value in network byte order
    bytes[0] = (uint8_t)(value >> 24);
    bytes[1] = (uint8_t)(value >> 16);
    bytes[2] = (uint8_t)(value >> 8);
    bytes[3] = (uint8_t)(value & 0xFF);

    w_bytes(w, bytes, sizeof(bytes));
}
//============================================================

void w_name(DNSWriter *w, const char *name) {
    uint8_t zero = 0;
    //- Reject null or empty string
    if (name == NULL || name[0] == '\0') {
        w->failed = true;
        return;
    }
    //- if name is a root owner ("."), write-out zero-byte
    if (strcmp(name, ".") == 0) {
        w_bytes(w, &zero, 1);
        return;
    }
    
    const char *current = name;//- Reading purposes of given name
    size_t wire_length = 1;    //- Final zero byte 

    while (*current != '\0') {
        //- Searches for first dot in name
        const char *dot = strchr(current, '.');

        //- Determine label length -> 
        size_t label_length;
        if (dot == NULL) { //- dot NULL -> keep counting
            label_length = strlen(current);
        }
        else{              //- dot exists -> get length of label
            label_length = dot - current;
        }

        //- Validate label length
        if (label_length < 1 || label_length > 63) {
            w->failed = true;
            return;
        }
        wire_length += label_length + 1;
        //- Validate wire-name length
        if (wire_length > 255) {
            w->failed = true;
            return;
        }
        
        //- Write-out LENGTH-BYTE and CHARS of label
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
        //- Jump behind dot
        current = dot + 1;
        
    }
    //- Termiantor
    w_bytes(w, &zero, 1);
}
//============================================================

void w_owner(DNSWriter *w, const uint8_t *wire, size_t len, const char *text) {
    //- OWNER represesnted as a text (ex.: "example.com")
    if (text != NULL) {
        w_name(w, text);
    }
    //- OWNER represented as wire-name (ex.: [7]example[3]com[0])
    else {
        w_bytes(w, wire, len);
    }
}
//============================================================

size_t w_rr_begin(DNSWriter *w, uint16_t type, uint32_t ttl) {
    //- Write RR fields and reserve two bytes for RDLENGTH
    w_u16(w, type); //- TYPE
    w_u16(w, 1);    //- CLASS ('IN' = 1)
    w_u32(w, ttl);  //- TLL
    size_t len_pos = w->off;
    w_u16(w, 0);    //- RDLEN (temp 0)

    return len_pos;
}
//============================================================
/**
 * @brief Fill the RDLENGTH field after writing RDATA.
 *
 * @param w DNS writer.
 * @param len_pos Offset of the reserved RDLENGTH field.
 */
static void w_rr_end(DNSWriter *w, size_t len_pos) {
    if (w->failed) {
        return;
    }
    //- COntorl before calculation of RDATA_len
    //- (ex.: RDlen on off=30 -> RDlen[30,31] -> RData[32,...])
    if (len_pos > w->off || w->off - len_pos < 2) {
        w->failed = true;
        return;
    }
    //- TYPE|CLASS|TTL|00 00|RDATA, len_pos->|00 00|
    size_t rd_length = w->off - (len_pos + 2);
    //- UP to 65535
    if (rd_length > UINT16_MAX) {
        w->failed = true;
        return;
    }
    w->buf[len_pos] = (uint8_t)(rd_length >> 8);
    w->buf[len_pos + 1] = (uint8_t)(rd_length & 0xFF);
}
//============================================================

void rr_commit(DNSWriter *w, size_t len_pos, uint16_t *count) {
    //- Finalize RR and increment its section record count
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