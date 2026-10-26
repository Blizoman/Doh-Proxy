#include "zone_answer.h"

/**
 * @brief Write matching resource record sets into the ANSWER section.
 *
 * Selects records according to QTYPE, or all supported record
 * sets for ANY. Encodes each record using DNSWriter and updates
 * the answer count.
 *
 * @param w DNS response writer.
 * @param owner_wire Owner name in DNS wire format, if available.
 * @param owner_len Length of the wire-format owner name.
 * @param owner_text Textual owner name used for CNAME targets.
 * @param data Zone records belonging to the owner.
 * @param qtype Requested DNS record type.
 */
static void add_rrsets(DNSWriter *w, const uint8_t *owner_wire, size_t owner_len, const char *owner_text, 
                        const ZoneData *data, uint16_t qtype) {
    //============================================================
    // ANSWER - A records
    if (qtype == DNS_TYPE_A || qtype == DNS_TYPE_ANY) {
        const NameRecords *a = &data->a;

        for (size_t i = 0; i < a->count; i++) {
            uint8_t ipv4[4];

            //- Convert text IPv4 address into 4 bytes
            if (inet_pton(AF_INET, a->names[i], ipv4) != 1) {
                w->failed = true;
                break;
            }
            //- Write record owner
            w_owner(w, owner_wire, owner_len, owner_text);
            //- Write TYPE, CLASS, TTL and reserve RDLENGTH
            size_t len_pos = w_rr_begin(w, 1, a->ttl);
            //- Write IPv4 address as RDATA
            w_bytes(w, ipv4, sizeof(ipv4));
            //- Fill RDLENGTH
            rr_commit(w, len_pos, &w->an);
            if (w->failed) {
                break;
            }
        }
    }
    //============================================================
    // ANSWER - AAAA records
    if (qtype == DNS_TYPE_AAAA || qtype == DNS_TYPE_ANY) {
        const NameRecords *aaaa = &data->aaaa;

        for (size_t i = 0; i < aaaa->count; i++) {
            uint8_t ipv6[16];

            // Convert text IPv6 address into 4 bytes
            if (inet_pton(AF_INET6, aaaa->names[i], ipv6) != 1) {
                w->failed = true;
                break;
            }
            // Write record owner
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
    //============================================================
    // ANSWER - NS records
    if (qtype == DNS_TYPE_NS || qtype == DNS_TYPE_ANY) {
        const NameRecords *ns = &data->ns;

        for (size_t i = 0; i < ns->count; i++) {

            // Write record owner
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
    //============================================================
    // ANSWER - MX records
    if (qtype == DNS_TYPE_MX || qtype == DNS_TYPE_ANY) {

        for (size_t i = 0; i < data->mx_count; i++) {

            // Write record owner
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
    //============================================================
    // ANSWER - SOA records
    if (qtype == DNS_TYPE_SOA || qtype == DNS_TYPE_ANY) {

        if (data->soa != NULL) {
            const SOARecord *soa = data->soa;

            // Write record owner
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
    //============================================================
    // ANSWER - CNAME records
    if (qtype == DNS_TYPE_CNAME || qtype == DNS_TYPE_ANY) {

        if (data->cname != NULL) {
            const CNAMERecord *cname = data->cname;

            // Write record owner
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
//============================================================

static void write_soa_authority(DNSWriter *w, const TrieNode *apex) {
    if (apex != NULL && apex->zone_data != NULL) {
        const SOARecord *soa = apex->zone_data->soa;

        if (soa != NULL) {
            // Owner
            w_name(w, soa->owner);
            // TYPE = SOA (6), CLASS = IN, TTL
            size_t len_pos = 0;
            if (soa->ttl < soa->minimum) {
                len_pos = w_rr_begin(w, 6, soa->ttl);
            }
            else {
                len_pos = w_rr_begin(w, 6, soa->minimum);
            }
            // SOA RDATA
            w_name(w, soa->mname);
            w_name(w, soa->rname);
            w_u32(w, soa->serial);
            w_u32(w, soa->refresh);
            w_u32(w, soa->retry);
            w_u32(w, soa->expire);
            w_u32(w, soa->minimum);
            // Fill RDLENGTH
            rr_commit(w, len_pos, &w->ns);
        }
        
    }
}
//============================================================

static void follow_cname_chain(DNSWriter *w, const DNSQuery *query, TrieNode *zone_root, 
                               const ZoneLookupResult *zone, Outcome *out) {
    TrieNode *current = zone->owner;
    TrieNode *seen[8]; // 8 hopps max
    size_t seen_count = 0;

    const char *current_name = NULL;
    bool cname_stopped = false;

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
            add_rrsets(w, query->question.name, query->question.name_length, NULL, current->zone_data, 5);
        }
        else {
            add_rrsets(w, NULL, 0, current_name, current->zone_data, 5);
        }

        if (w->failed) {
            break;
        }

        // Follow CNAME target
        const char *target = current->zone_data->cname->name;
        ZoneLookupResult next = zone_lookup_name(zone_root, target);

        if (!next.is_local) {
            cname_stopped = true;
            break;
        }

        out->soa_apex = next.apex;
        current_name = target;
        current = next.owner;
    }

    if (!w->failed && !cname_stopped) {
        if (current != NULL && current->zone_data != NULL &&
            current->zone_data->cname != NULL) {
            cname_stopped = true;
        }
        // Final target exists: write requested RRset
        else if (current == NULL) {
            out->rcode = RCODE_NXDOMAIN;
            out->add_soa = true;
        }
        else {
            // Final target exists
            size_t previous_an = w->an;

            if (current->zone_data != NULL) {
                add_rrsets(w, NULL, 0, current_name, current->zone_data, query->question.qtype);
            }

            // Final target exists but has no requested RR type
            if (w->an == previous_an) {
                out->add_soa = true;
            }
        }
    }

    // return only collected CNAME records, without SOA.
    if (cname_stopped) {
        out->rcode = RCODE_NOERROR;
        out->add_soa = false;
    }
}
//============================================================

size_t dns_build_local_response(const uint8_t *request, const DNSQuery *query, TrieNode *zone_root,
                                const ZoneLookupResult *zone, uint8_t *response, size_t capacity) {
    DNSWriter w;
    w_init(&w, response, capacity);

    if (!resp_begin(&w, request, query)) {
        return 0;
    }

    Outcome out = {
        .rcode = RCODE_NOERROR,
        .add_soa = false,
        .soa_apex = zone->apex
    };

    if (zone->owner == NULL) {
        out.rcode = RCODE_NXDOMAIN;
    }

    uint16_t qtype = query->question.qtype;

    if (zone->owner != NULL && zone->owner->zone_data != NULL) {
        const ZoneData *data = zone->owner->zone_data;

        if (data->cname != NULL && qtype != 5 && qtype != 255) {
            follow_cname_chain(&w, query, zone_root, zone, &out);
        }
        else {
            add_rrsets(&w, query->question.name, query->question.name_length, NULL, data, query->question.qtype);
            if (w.an == 0) {
                 out.add_soa = true;
            }
        }
    }
    else {
        // Original owner does not exist or has no ZoneData
        out.add_soa = true;
    }  

    // AUTHORITY - SOA for NXDOMAIN / NODATA
    if (out.add_soa) {
        write_soa_authority(&w, out.soa_apex);
    }

    return resp_finish(&w, query, out.rcode, true);
}