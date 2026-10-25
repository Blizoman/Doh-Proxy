/* AI-ASSISTED: test helper drafted with an AI assistant. */

/**
 * @file test_dns_view.h
 * @brief Reads a DNS response back into a structure so tests can assert on sections,
 *        record types and rdata instead of comparing raw bytes.
 */
#ifndef TEST_DNS_VIEW_H
#define TEST_DNS_VIEW_H

#include <arpa/inet.h>
#include <stdbool.h>
#include <stdint.h>
#include <stdio.h>
#include <string.h>

#define TV_MAX_RR 32

typedef struct {
    char owner[256];            /**< lowercase, dotted, with the trailing dot */
    uint16_t type;
    uint16_t rclass;
    uint32_t ttl;
    size_t rdata_off;           /**< offset of RDATA in the message */
    uint16_t rdlen;
} TvRecord;

typedef struct {
    const uint8_t *msg;
    size_t len;
    uint16_t id, flags;
    int rcode;
    uint16_t qdcount;
    TvRecord an[TV_MAX_RR], ns[TV_MAX_RR], ar[TV_MAX_RR];
    size_t an_count, ns_count, ar_count;
} TvView;

/** Decode a (possibly compressed) name at @p off into dotted lowercase text. Returns the offset after it. */
static inline size_t tv_name(const uint8_t *msg, size_t len, size_t off, char *out, size_t cap) {
    size_t pos = 0, next = 0;
    int hops = 0;
    bool jumped = false;

    while (off < len && hops < 32) {
        uint8_t l = msg[off];
        if (l == 0) {
            if (!jumped) next = off + 1;
            break;
        }
        if ((l & 0xC0) == 0xC0) {
            if (!jumped) next = off + 2;
            off = (size_t)(((l & 0x3F) << 8) | msg[off + 1]);
            jumped = true;
            hops++;
            continue;
        }
        for (uint8_t i = 0; i < l && pos + 2 < cap; i++) {
            char c = (char)msg[off + 1 + i];
            out[pos++] = (c >= 'A' && c <= 'Z') ? (char)(c + 32) : c;
        }
        if (pos + 2 < cap) out[pos++] = '.';
        off += 1 + (size_t)l;
    }
    if (pos == 0 && cap > 1) out[pos++] = '.';
    out[pos] = '\0';
    return next;
}

static inline size_t tv_records(const uint8_t *msg, size_t len, size_t off, uint16_t count,
                                TvRecord *out, size_t *stored) {
    *stored = 0;
    for (uint16_t i = 0; i < count && off < len; i++) {
        TvRecord r;
        off = tv_name(msg, len, off, r.owner, sizeof(r.owner));
        if (off + 10 > len) return len;
        r.type = (uint16_t)((msg[off] << 8) | msg[off + 1]);
        r.rclass = (uint16_t)((msg[off + 2] << 8) | msg[off + 3]);
        r.ttl = ((uint32_t)msg[off + 4] << 24) | ((uint32_t)msg[off + 5] << 16) |
                ((uint32_t)msg[off + 6] << 8) | msg[off + 7];
        r.rdlen = (uint16_t)((msg[off + 8] << 8) | msg[off + 9]);
        r.rdata_off = off + 10;
        off = r.rdata_off + r.rdlen;
        if (*stored < TV_MAX_RR) out[(*stored)++] = r;
    }
    return off;
}

/** Parse a whole response. @return false if it is malformed. */
static inline bool tv_parse(const uint8_t *msg, size_t len, TvView *v) {
    if (len < 12) return false;
    memset(v, 0, sizeof(*v));
    v->msg = msg;
    v->len = len;
    v->id = (uint16_t)((msg[0] << 8) | msg[1]);
    v->flags = (uint16_t)((msg[2] << 8) | msg[3]);
    v->rcode = msg[3] & 0x0F;
    v->qdcount = (uint16_t)((msg[4] << 8) | msg[5]);
    uint16_t an = (uint16_t)((msg[6] << 8) | msg[7]);
    uint16_t ns = (uint16_t)((msg[8] << 8) | msg[9]);
    uint16_t ar = (uint16_t)((msg[10] << 8) | msg[11]);

    size_t off = 12;
    char skip[256];
    for (uint16_t i = 0; i < v->qdcount; i++) {
        off = tv_name(msg, len, off, skip, sizeof(skip)) + 4;
    }
    off = tv_records(msg, len, off, an, v->an, &v->an_count);
    off = tv_records(msg, len, off, ns, v->ns, &v->ns_count);
    tv_records(msg, len, off, ar, v->ar, &v->ar_count);
    return off <= len;
}

/** RDATA of A, AAAA, NS, CNAME, MX or SOA (owner of mname only) as text; other types as "type<N>". */
static inline void tv_rdata(const TvView *v, const TvRecord *r, char *out, size_t cap) {
    const uint8_t *p = v->msg + r->rdata_off;
    char name[200];                 /* short enough for "<pref> <name>" to fit into 256 */

    switch (r->type) {
        case 1:  inet_ntop(AF_INET, p, out, (socklen_t)cap); break;
        case 28: inet_ntop(AF_INET6, p, out, (socklen_t)cap); break;
        case 2:
        case 5:  tv_name(v->msg, v->len, r->rdata_off, out, cap); break;
        case 15: tv_name(v->msg, v->len, r->rdata_off + 2, name, sizeof(name));
                 snprintf(out, cap, "%u %s", (unsigned)((p[0] << 8) | p[1]), name); break;
        case 6: {                   /* "<mname> <rname> <serial> <refresh> <retry> <expire> <minimum>" */
            char mname[90], rname[90];
            size_t o = tv_name(v->msg, v->len, r->rdata_off, mname, sizeof(mname));
            o = tv_name(v->msg, v->len, o, rname, sizeof(rname));
            const uint8_t *n = v->msg + o;
            unsigned long f[5];
            for (int i = 0; i < 5; i++) {
                f[i] = ((unsigned long)n[4 * i] << 24) | ((unsigned long)n[4 * i + 1] << 16) |
                       ((unsigned long)n[4 * i + 2] << 8) | n[4 * i + 3];
            }
            snprintf(out, cap, "%s %s %lu %lu %lu %lu %lu", mname, rname, f[0], f[1], f[2], f[3], f[4]);
            break;
        }
        default: snprintf(out, cap, "type%u", (unsigned)r->type);
    }
}

/** Number of records of @p type in a section. */
static inline size_t tv_count(const TvRecord *section, size_t count, uint16_t type) {
    size_t n = 0;
    for (size_t i = 0; i < count; i++) if (section[i].type == type) n++;
    return n;
}

/** True if the section holds a record with this owner, type and rdata text. */
static inline bool tv_has(const TvView *v, const TvRecord *section, size_t count,
                          const char *owner, uint16_t type, const char *rdata) {
    char text[256];
    for (size_t i = 0; i < count; i++) {
        if (section[i].type != type || strcmp(section[i].owner, owner) != 0) continue;
        tv_rdata(v, &section[i], text, sizeof(text));
        if (strcmp(text, rdata) == 0) return true;
    }
    return false;
}

#endif
