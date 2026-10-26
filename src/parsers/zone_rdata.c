/**
 * @file        zone_rdata.c
 * @brief       DNS zone resource record data parsing
 * @author      Andrej Bližnák (xblizna00)
 * @date        26.10.2026
 * @details     Implements parsing and validation of SOA, NS,
 *              A, AAAA, CNAME, and MX resource record data,
 *              including storage in the zone trie.
 */
#include "zone_rdata.h"

/**
 * @brief Check whether a value already exists in an RRset.
 * @param records Resource record set to search.
 * @param value Record value to compare.
 * @return True if an identical value is already stored.
 */
static bool is_duplicate_record(NameRecords *records, const char *value) {
    for (size_t i = 0; i < records->count; i++) {
        if (strcmp(records->names[i], value) == 0) {
            return true;
        }
    }
    return false;
}
//============================================================

void parse_soa(ZoneParseContext *ctx, TrieNode *node, const char *resolved_owner, char **saveptr, uint32_t ttl) {
    //- One Zonefile -> exactly one SOA record
    if (ctx->seen_soa) {
        fail(ctx->filepath, ctx->line_num, "More than one SOA record!");
    }
    //- Reject a zone apex already loaded from another zonefile
    if (node->zone_data != NULL && node->zone_data->is_apex) {
        fail(ctx->filepath, ctx->line_num, "Duplicate zone apex!");
    }
    //- SOA has to belong into a zone apex
    if (strcmp(resolved_owner, ctx->current_origin) != 0) {
        fail(ctx->filepath, ctx->line_num, "SOA owner is not the origin!");
    }

    //- Get a 7 tokens (explained bellow)
    // RGL mname         rname           serial     refresh retry expire  minimum
    // EX: ns1.home.lan. admin.home.lan. 2026091401 7200    3600  1209600 3600
    char *mname = strtok_r(NULL, " \t", saveptr);  // -> "ns1.home.lan."
    char *rname = strtok_r(NULL, " \t", saveptr);  // -> "admin.home.lan."
    char *serial = strtok_r(NULL, " \t", saveptr); // -> "2026091401" |
    char *refresh = strtok_r(NULL, " \t", saveptr);// -> "7200"       |
    char *retry = strtok_r(NULL, " \t", saveptr);  // -> "3600"       |-> needs to be converted
    char *expire = strtok_r(NULL, " \t", saveptr); // -> "1209600"    |   from string to dec. num
    char *minimum = strtok_r(NULL, " \t", saveptr);// -> "3600"       |

    // All fields checker
    if (mname == NULL || rname == NULL || serial == NULL ||
        refresh == NULL || retry == NULL || expire == NULL ||
        minimum == NULL) {
            fail(ctx->filepath, ctx->line_num, "Invalid SOA record!");
        }
        
        //- Check, that nothing is following those 7 fields (Exactly seven fields)
        if (strtok_r(NULL, " \t", saveptr) != NULL) {
            fail(ctx->filepath, ctx->line_num, "Too many SOA fields!");
        }
        
        //- Create one SOA record
        SOARecord *soa = malloc(sizeof(SOARecord));
        if (soa == NULL) {
            fail(ctx->filepath, ctx->line_num, "Memory allocation failed!");
        }
        
        //- Safe convertions of strings to a decimal numbers (ex.: "16698" -> 16698)
        uint32_t serial_value = converter(serial, ctx->filepath, ctx->line_num, MAX_UINT);
        uint32_t refresh_value = converter(refresh, ctx->filepath, ctx->line_num, MAX_UINT); 
        uint32_t retry_value = converter(retry, ctx->filepath, ctx->line_num, MAX_UINT); 
        uint32_t expire_value = converter(expire, ctx->filepath, ctx->line_num, MAX_UINT); 
        uint32_t minimum_value = converter(minimum, ctx->filepath, ctx->line_num, MAX_SINT); 
        
        //- Fill SOA record
        soa->owner = strdup(resolved_owner);
        soa->mname = resolve_name(mname, ctx->current_origin);
        soa->rname = resolve_name(rname, ctx->current_origin);
        if (soa->owner == NULL || soa->mname == NULL || soa->rname == NULL) {
            free(soa->owner);
            free(soa->mname);
            free(soa->rname);
            free(soa);
            fail(ctx->filepath, ctx->line_num, "Cannot resolve SOA name!");
        }

        //- Correct DNS name format
        if (!is_token_valid(soa->mname) || !has_trailing_dot(soa->mname) ||
            !is_token_valid(soa->rname) || !has_trailing_dot(soa->rname)) {
            free(soa->owner);
            free(soa->mname);
            free(soa->rname);
            free(soa);
            fail(ctx->filepath, ctx->line_num, "Invalid SOA domain name!");
        }
        //- Write-out dceminal values
        soa->serial = serial_value;
        soa->refresh = refresh_value;
        soa->retry = retry_value;
        soa->expire = expire_value;
        soa->minimum = minimum_value;
        soa->ttl = ttl;
        
        //- Prepare storage (ZoneData) if they don`t exist yet
        if (node->zone_data == NULL) {
            node->zone_data = calloc(1, sizeof(ZoneData));
            if (node->zone_data == NULL) {
                fail(ctx->filepath, ctx->line_num, "Memory allocation failed!");
            }
        }
        
        node->zone_data->soa = soa;
        node->zone_data->is_apex = true;
        
        ctx->seen_soa = true;
}
//============================================================

void parse_a(ZoneParseContext *ctx, TrieNode *node, uint32_t ttl, char **saveptr) {
    //- Get an address
    char *next_token = strtok_r(NULL, " \t", saveptr);
    if (next_token == NULL) {
        fail(ctx->filepath, ctx->line_num, "Invalid A record!");
    }

    //- Check, that nothing is following an address (Exactly one field)
    if (strtok_r(NULL, " \t", saveptr) != NULL) {
        fail(ctx->filepath, ctx->line_num, "Too many A fields!");
    }

    //- Control, if given address has a correct IPv4 format
    struct in_addr address;
    if (inet_pton(AF_INET, next_token, &address) != 1) {
        fail(ctx->filepath, ctx->line_num, "Invalid IPv4 address!");
    }

    //- Prepare storage (ZoneData) if they don`t exist yet
    if (node->zone_data == NULL) {
        node->zone_data = calloc(1, sizeof(ZoneData));
        if (node->zone_data == NULL) {
            fail(ctx->filepath, ctx->line_num, "Memory allocation failed!");
        }
    }

    //- One RR set has only one common TTL for every record
    NameRecords *records = &node->zone_data->a;
    // New A record cannot have different TTL
    if (records->count > 0 && records->ttl != ttl) {
        fail(ctx->filepath, ctx->line_num, "Different TTLs in A RRset!");
    }
    //- Duplicite RR is skipped 
    if (is_duplicate_record(records, next_token)) {
        return;
    }

    //- Realloc for new address -> add new record into set
    char **new_names = realloc(records->names, (records->count + 1) * sizeof(char *));
    if (new_names == NULL) {
        fail(ctx->filepath, ctx->line_num, "Memory allocation failed!");
    }

    records->names = new_names;
    records->names[records->count] = strdup(next_token);
    if (records->names[records->count] == NULL) {
        fail(ctx->filepath, ctx->line_num, "Memory allocation failed!");
    }

    //Store TTL and increment count
    records->ttl = ttl;
    records->count++;
}
//============================================================

void parse_aaaa(ZoneParseContext *ctx, TrieNode *node, uint32_t ttl, char **saveptr) {
    //- Get an address
    char *next_token = strtok_r(NULL, " \t", saveptr);
    if (next_token == NULL) {
        fail(ctx->filepath, ctx->line_num, "Invalid AAAA record!");
    }

    //- Check, that nothing is following an address (Exactly one field)
    if (strtok_r(NULL, " \t", saveptr) != NULL) {
        fail(ctx->filepath, ctx->line_num, "Too many AAAA fields!");
    }

    //- Control, if given address has a correct IPv6 format
    struct in6_addr address;
    if (inet_pton(AF_INET6, next_token, &address) != 1) {
        fail(ctx->filepath, ctx->line_num, "Invalid IPv6 address!");
    }

    //- Prepare storage (ZoneData) if they don`t exist yet
    if (node->zone_data == NULL) {
        node->zone_data = calloc(1, sizeof(ZoneData));
        if (node->zone_data == NULL) {
            fail(ctx->filepath, ctx->line_num, "Memory allocation failed!");
        }
    }

    //- One RR set has only one common TTL for every record
    NameRecords *records = &node->zone_data->aaaa;
    // New AAAA record cannot have different TTL
    if (records->count > 0 && records->ttl != ttl) {
        fail(ctx->filepath, ctx->line_num, "Different TTLs in AAAA RRset!");
    }
    
    //- Duplicite RR is skipped 
    if (is_duplicate_record(records, next_token)) {
        return;
    }

    //- Realloc for new address -> add new record into set
    char **new_names = realloc(records->names, (records->count + 1) * sizeof(char *));
    if (new_names == NULL) {
        fail(ctx->filepath, ctx->line_num, "Memory allocation failed!");
    }

    records->names = new_names;
    records->names[records->count] = strdup(next_token);
    if (records->names[records->count] == NULL) {
        fail(ctx->filepath, ctx->line_num, "Memory allocation failed!");
    }

    //Store TTL and increment count
    records->ttl = ttl;
    records->count++;
}
//============================================================

void parse_ns(ZoneParseContext *ctx, TrieNode *node, uint32_t ttl, char **saveptr) {
    //- Get a RDATA token
    char *next_token = strtok_r(NULL, " \t", saveptr);
    if (next_token == NULL) {
        fail(ctx->filepath, ctx->line_num, "Invalid NS record!");
    }

    //- Check, that nothing is following an address (Exactly one field)
    if (strtok_r(NULL, " \t", saveptr) != NULL) {
        fail(ctx->filepath, ctx->line_num, "Too many NS fields!");
    }

    // Name resolvence (ex.: 'nas' -> 'nas.home.lan.')
    char *resolved_ns = resolve_name(next_token, ctx->current_origin);
    if (resolved_ns == NULL) {
        fail(ctx->filepath, ctx->line_num, "Cannot resolve NS name!");
    }

    // Validation of DNS name (length,syntax and trailing dot)
    if (!is_token_valid(resolved_ns) || !has_trailing_dot(resolved_ns)) {
        free(resolved_ns);
        fail(ctx->filepath, ctx->line_num, "Invalid NS name!");
    }

    //- Prepare storage (ZoneData) if they don`t exist yet
    if (node->zone_data == NULL) {
        node->zone_data = calloc(1, sizeof(ZoneData));
        if (node->zone_data == NULL) {
            fail(ctx->filepath, ctx->line_num, "Memory allocation failed!");
        }
    }

    //- One RR set has only one common TTL for every record
    NameRecords *records = &node->zone_data->ns;
    // New NS record cannot have different TTL
    if (records->count > 0 && records->ttl != ttl) {
        fail(ctx->filepath, ctx->line_num, "Different TTLs in NS RRset!");
    }

    //- Duplicite RR is skipped 
    if (is_duplicate_record(records, resolved_ns)) {
        free(resolved_ns);
        return;
    }

    //- Realloc for new address -> add new record into set
    char **new_names = realloc(records->names, (records->count + 1) * sizeof(char *));
    if (new_names == NULL) {
        fail(ctx->filepath, ctx->line_num, "Memory allocation failed!");
    }

    records->names = new_names;
    records->names[records->count] = resolved_ns;

    //Store TTL and increment count
    records->ttl = ttl;
    records->count++;
}
//============================================================

void parse_mx(ZoneParseContext *ctx, TrieNode *node, uint32_t ttl, char **saveptr) {
    //- Get a preferecne value
    char *first_token = strtok_r(NULL, " \t", saveptr);
    if (first_token == NULL) {
        fail(ctx->filepath, ctx->line_num, "Invalid MX record!");
    }
    //- Get a dns name
    char *second_token = strtok_r(NULL, " \t", saveptr);
    if (second_token == NULL) {
        fail(ctx->filepath, ctx->line_num, "Invalid MX record!");
    }

    //- Check, that nothing is following a preference value and name (Exactly two fields)
    if (strtok_r(NULL, " \t", saveptr) != NULL) {
        fail(ctx->filepath, ctx->line_num, "Too many MX fields!");
    }

    // Re-used is_decimal_number() for correct format ov first_token (negative values, etc) before convertion
    if (!is_decimal_number(first_token)){
        fail(ctx->filepath, ctx->line_num, "Invalid format of MX record!");
    }
    uint16_t preference = converter(first_token, ctx->filepath, ctx->line_num, UINT16_MAX);

    // Name resolvence (ex.: 'nas' -> 'nas.home.lan.')
    char *resolved_exchange = resolve_name(second_token, ctx->current_origin);
    if (resolved_exchange == NULL) {
        fail(ctx->filepath, ctx->line_num, "Cannot resolve MX name!");
    }

    // Validation of DNS name (length,syntax and trailing dot)
    if (!is_token_valid(resolved_exchange) || !has_trailing_dot(resolved_exchange)) {
        free(resolved_exchange);
        fail(ctx->filepath, ctx->line_num, "Invalid MX name!");
    }

    //- Prepare storage (ZoneData) if they don`t exist yet
    if (node->zone_data == NULL) {
        node->zone_data = calloc(1, sizeof(ZoneData));
        if (node->zone_data == NULL) {
            fail(ctx->filepath, ctx->line_num, "Memory allocation failed!");
        }
    }

    ZoneData *data = node->zone_data;

    //- One RR set has only one common TTL for every record
    if (data->mx_count > 0 && data->mx_ttl != ttl) {
        fail(ctx->filepath, ctx->line_num, "Different TTLs in MX RRset!");
    }

    //- Ignore duplicate MX records.
    for (size_t i = 0; i < data->mx_count; i++) {
        if (data->mx[i].preference == preference &&
            strcmp(data->mx[i].exchange, resolved_exchange) == 0) {
            free(resolved_exchange);
            return;
        }
    }

    //- Realloc for new address -> add new record into set
    MXRecord *new_mx = realloc(data->mx, (data->mx_count + 1) * sizeof(MXRecord));
    if (new_mx == NULL) {
        fail(ctx->filepath, ctx->line_num, "Memory allocation failed!");
    }   

    data->mx = new_mx;

    // Store the new MX record
    data->mx[data->mx_count].preference = preference;
    data->mx[data->mx_count].exchange = resolved_exchange;

    data->mx_ttl = ttl;
    data->mx_count++;
}
//============================================================

void parse_cname(ZoneParseContext *ctx, TrieNode *node, uint32_t ttl, char **saveptr) {
    //- Get a RDATA token
    char *next_token = strtok_r(NULL, " \t", saveptr);
    if (next_token == NULL) {
        fail(ctx->filepath, ctx->line_num, "Invalid CNAME record!");
    }

    //- Check, that nothing is following an address (Exactly one field)
    if (strtok_r(NULL, " \t", saveptr) != NULL) {
        fail(ctx->filepath, ctx->line_num, "Too many CNAME fields!");
    }

    // Name resolvence (ex.: 'nas' -> 'nas.home.lan.')
    char *resolved_cname = resolve_name(next_token, ctx->current_origin);
    if (resolved_cname == NULL) {
        fail(ctx->filepath, ctx->line_num, "Cannot resolve CNAME name!");
    }

    // Validation of DNS name (length,syntax and trailing dot) 
    if (!is_token_valid(resolved_cname) || !has_trailing_dot(resolved_cname)) {
        free(resolved_cname);
        fail(ctx->filepath, ctx->line_num, "Invalid CNAME name!");
    }

    //- Prepare storage (ZoneData) if they don`t exist yet
    if (node->zone_data == NULL) {
        node->zone_data = calloc(1, sizeof(ZoneData));
        if (node->zone_data == NULL) {
            fail(ctx->filepath, ctx->line_num, "Memory allocation failed!");
        }
    }

    ZoneData *data = node->zone_data;

    //- CNAME cannot coexist with other record types
    if (data->cname != NULL || data->soa != NULL ||
        data->a.count > 0 || data->aaaa.count > 0 ||
        data->ns.count > 0 || data->mx_count > 0 || 
        data->has_unsupported_rr) 
        {
        free(resolved_cname);
        fail(ctx->filepath, ctx->line_num, "CNAME conflicts with another record!");
    }

    //- Allocate one CNAME record
    CNAMERecord *cname = malloc(sizeof(CNAMERecord));
    if (cname == NULL) {
        fail(ctx->filepath, ctx->line_num, "Memory allocation failed!");
    }

    // store TTL and name
    cname->name = resolved_cname;
    cname->ttl = ttl;

    data->cname = cname;
}