#include "dns_response.h"


// Re-write 2-bytes without moving head
static void put_u16(uint8_t *p, uint16_t value) {
    p[0] = (uint8_t)(value >> 8);
    p[1] = (uint8_t)(value & 0xFF);
}

static void add_rrsets(DNSWriter *w, const uint8_t *owner_wire, size_t owner_len, const char *owner_text, 
                        const ZoneData *data, uint16_t qtype) {
    // ANSWER - A records
    if (qtype == 1 || qtype == 255) {

        const NameRecords *a = &data->a;

        for (size_t i = 0; i < a->count; i++) {
            uint8_t ipv4[4];

            // Convert text IPv4 address into 4 bytes
            if (inet_pton(AF_INET, a->names[i], ipv4) != 1) {
                w->failed = true;
                break;
            }
            // Write original QNAME as record owner
            w_owner(w, owner_wire, owner_len, owner_text);
            // Write TYPE, CLASS, TTL and reserve RDLENGTH
            size_t len_pos = w_rr_begin(w, 1, a->ttl);
            // Write IPv4 address as RDATA
            w_bytes(w, ipv4, sizeof(ipv4));
            // Fill RDLENGTH
            rr_commit(w, len_pos, &w->an);
            if (w->failed) {
                break;
            }
        }
    }

    // ANSWER - AAAA records
    if (qtype == 28 || qtype == 255) {

        const NameRecords *aaaa = &data->aaaa;

        for (size_t i = 0; i < aaaa->count; i++) {
            uint8_t ipv6[16];

            // Convert text IPv6 address into 4 bytes
            if (inet_pton(AF_INET6, aaaa->names[i], ipv6) != 1) {
                w->failed = true;
                break;
            }
            // Write original QNAME as record owner
            w_owner(w, owner_wire, owner_len, owner_text);
            // Write TYPE, CLASS, TTL and reserve RDLENGTH
            size_t len_pos = w_rr_begin(w, 28, aaaa->ttl);
            // Write IPv6 address as RDATA
            w_bytes(w, ipv6, sizeof(ipv6));
            // Fill RDLENGTH
            rr_commit(w, len_pos, &w->an);
            if (w->failed) {
                break;
            }
        }
    }
    

    // ANSWER - NS records
    if (qtype == 2 || qtype == 255) {

        const NameRecords *ns = &data->ns;

        for (size_t i = 0; i < ns->count; i++) {

            // Write original QNAME as record owner
            w_owner(w, owner_wire, owner_len, owner_text);
            // TYPE = 2, CLASS = IN, TTL and reserve RDLENGTH
            size_t len_pos = w_rr_begin(w, 2, ns->ttl);
            // RDATA = domain name of nameserver
            w_name(w, ns->names[i]);
            // Fill RDLENGTH
            rr_commit(w, len_pos, &w->an);
            if (w->failed) {
                break;
            }
        }
    } 


    // ANSWER - MX records
    if (qtype == 15 || qtype == 255) {

        for (size_t i = 0; i < data->mx_count; i++) {

            // Owner = original QNAME
            w_owner(w, owner_wire, owner_len, owner_text);
            // TYPE = MX (15), CLASS = IN, TTL
            size_t len_pos = w_rr_begin(w, 15, data->mx_ttl);
            // RDATA = preference + exchange
            w_u16(w, data->mx[i].preference);
            w_name(w, data->mx[i].exchange);
            // Fill RDLENGTH
            rr_commit(w, len_pos, &w->an);
            if (w->failed) {
                break;
            }
        }
    }
    
    // ANSWER - SOA records
    if (qtype == 6 || qtype == 255) {

        if (data->soa != NULL) {
            const SOARecord *soa = data->soa;

            // Owner = original QNAME
            w_owner(w, owner_wire, owner_len, owner_text);
            // TYPE = SOA (6), CLASS = IN, TTL
            size_t len_pos = w_rr_begin(w, 6, soa->ttl);
            // SOA RDATA
            w_name(w, soa->mname);
            w_name(w, soa->rname);
            w_u32(w, soa->serial);
            w_u32(w, soa->refresh);
            w_u32(w, soa->retry);
            w_u32(w, soa->expire);
            w_u32(w, soa->minimum);
            // Fill RDLENGTH
            rr_commit(w, len_pos, &w->an);
        }
    }

    // ANSWER - CNAME records
    if (qtype == 5 || qtype == 255) {

        if (data->cname != NULL) {
            const CNAMERecord *cname = data->cname;

            // Owner = original QNAME
            w_owner(w, owner_wire, owner_len, owner_text);
            // TYPE = CNAME (5), CLASS = IN, TTL
            size_t len_pos = w_rr_begin(w, 5, cname->ttl);
            // CNAME RDATA
            w_name(w, cname->name);
            // Fill RDLENGTH
            rr_commit(w, len_pos, &w->an);
        }
    }
    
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

size_t dns_build_local_response(const uint8_t *request, const DNSQuery *query, TrieNode *zone_root,
                                const ZoneLookupResult *zone, uint8_t *response, size_t capacity) {
    DNSWriter w;
    w_init(&w, response, capacity);

    // Check for capacity (coudl store onyl 12b)
    if (capacity < 12) {
        return 0;
    }

    uint8_t header[12] = {0};
    w_bytes(&w, header, sizeof(header));

    uint8_t rcode = RCODE_NOERROR;
    if (zone->owner == NULL) {
        rcode = RCODE_NXDOMAIN;
    }

    // QUESTION
    if (query->question_parsed) {
        if (query->question_end < 12) {
            return 0;
        }

        size_t question_length = query->question_end - 12;
        w_bytes(&w, request + 12, question_length);
    }

    // ANSWER Registered
    uint16_t qtype = query->question.qtype;
    ZoneLookupResult authority_zone = *zone;
    bool add_negative_soa = false;
    bool cname_stopped = false;

    if (zone->owner != NULL && zone->owner->zone_data != NULL) {
        const ZoneData *data = zone->owner->zone_data;

        if (data->cname != NULL && qtype != 5 && qtype != 255) {
            TrieNode *current = zone->owner;
            TrieNode *seen[8]; // 8 hopps max
            size_t seen_count = 0;

            const char *current_name = NULL;
        
            while (current != NULL && current->zone_data != NULL &&
                current->zone_data->cname != NULL && seen_count < 8) {

                // Detect repeated CNAME nodes
                bool repeated = false;
                for (size_t i = 0; i < seen_count; i++) {
                    if (seen[i] == current) {
                        repeated = true;
                        break;
                    }
                }

                if (repeated) {
                    cname_stopped = true;
                    break;
                }

                seen[seen_count++] = current;

                // Write current CNAME into ANSWER
                if (current_name == NULL) {
                    add_rrsets(&w, query->question.name, query->question.name_length, NULL, current->zone_data, 5);
                }
                else {
                    add_rrsets(&w, NULL, 0, current_name, current->zone_data, 5);
                }

                if (w.failed) {
                    break;
                }

                // Follow CNAME target
                const char *target = current->zone_data->cname->name;
                ZoneLookupResult next = zone_lookup_name(zone_root, target);

                if (!next.is_local) {
                    cname_stopped = true;
                    break;
                }

                authority_zone = next;
                current_name = target;
                current = next.owner;
            }

            if (!w.failed && !cname_stopped) {
                if (current != NULL && current->zone_data != NULL &&
                    current->zone_data->cname != NULL) {
                    cname_stopped = true;
                }
                // Final target exists: write requested RRset
                else if (current == NULL) {
                    rcode = RCODE_NXDOMAIN;
                    add_negative_soa = true;
                }
                else {
                    // Final target exists
                    size_t previous_an = w.an;

                    if (current->zone_data != NULL) {
                        add_rrsets(&w, NULL, 0, current_name, current->zone_data, qtype);
                    }

                    // Final target exists but has no requested RR type
                    if (w.an == previous_an) {
                        add_negative_soa = true;
                    }
                }
            }
        }
        else {
            add_rrsets(&w, query->question.name, query->question.name_length, NULL, data, query->question.qtype);
            if (w.an == 0) {
                add_negative_soa = true;
            }
        }
    }
    else {
        // Original owner does not exist or has no ZoneData
        add_negative_soa = true;
    }
    // CNAME cycle, external target or hop limit:
    // return only collected CNAME records, without SOA.
    if (cname_stopped) {
        rcode = RCODE_NOERROR;
        add_negative_soa = false;
    }
       

    // AUTHORITY - SOA for NXDOMAIN / NODATA
    if (add_negative_soa) {
        if (authority_zone.apex != NULL && authority_zone.apex->zone_data != NULL) {
            const SOARecord *soa = authority_zone.apex->zone_data->soa;
            if (soa != NULL) {
                // Owner
                w_name(&w, soa->owner);
                // TYPE = SOA (6), CLASS = IN, TTL
                size_t len_pos = 0;
                if (soa->ttl < soa->minimum) {
                    len_pos = w_rr_begin(&w, 6, soa->ttl);
                }
                else {
                    len_pos = w_rr_begin(&w, 6, soa->minimum);
                }
                // SOA RDATA
                w_name(&w, soa->mname);
                w_name(&w, soa->rname);
                w_u32(&w, soa->serial);
                w_u32(&w, soa->refresh);
                w_u32(&w, soa->retry);
                w_u32(&w, soa->expire);
                w_u32(&w, soa->minimum);
                // Fill RDLENGTH
                rr_commit(&w, len_pos, &w.ns);
            }
            
        }
    }

    // OPT
    if (query->has_opt) {
        uint8_t root = 0;
        w_bytes(&w, &root, 1);
        w_u16(&w, 41);
        w_u16(&w, 1232);
        w_u32(&w, 0);
        w_u16(&w, 0);
        w.ar++;
    }

    if (w.failed) {
        return 0;
    }

    put_u16(response + 0, query->header.id);
    uint16_t flags = build_flags(query->header.flags, rcode, true);
    put_u16(response + 2, flags);
    put_u16(response + 4, 1);
    put_u16(response + 6, w.an);
    put_u16(response + 8, w.ns);
    put_u16(response + 10, w.ar);

    return w.off;
}