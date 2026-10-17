#include "zone_record.h"

// Check for registered types 
static bool is_registered_rr(const char *type_token) {
    char *const registered_types[] = {
        "TXT", "PTR", "SRV", "CAA", "DNAME", "HINFO",
        "DNSKEY", "DS", "RRSIG", "NSEC", "MD", "LOC",
        "TLSA", "SSHFP", "SVCB", "MF", "NAPTR", "WKS",
        "URI", "AVC", "DOA", "AMTRELAY", "IXFR", "NULL", 
        "RESINFO", "WALLET", "CLA", "IPN", "TKEY", "TSIG",
        "TA", "DLV", "DELEG", "AXFR", "MAILB", "MAILA",
        "SPF", "UINFO", "UID", "GID", "UNSPEC", "HTTPS",
        "NID", "L32", "L64", "LP", "EUI48", "SMIMEA",
        "EUI64", "NXNAME", "CSYNC", "ZONEMD", "RT", 
        "DSYNC", "HHIT", "BRID", "UNECE", "ISO", "NSEC3PARAM",
        "DELEGPARAM", "HIP", "NINFO", "RKEY", "DHCID", "NSEC3",
        "TALINK", "CDS", "CDNSKEY", "OPENPGPKEY", "NSAP-PTR",
        "ATMA", "KX", "CERT", "SIG", "KEY", "PX", "GPOS",
        "A6", "DNAME", "SINK", "OPT", "APL", "AAAA", 
        "IPSECKEY", "NXT", "EID", "NIMLOC", "NSAP",
        "MINFO", "MX", "RP", "AFSDB", "X25", "ISDN", 
        "A", "NS", "MD", "CNAME", "SOA",  "MB", "MG", "MR"
    };

    size_t count = sizeof(registered_types) / sizeof(registered_types[0]);
    for (size_t i = 0; i < count; i++) {
        if (strcasecmp(type_token, registered_types[i]) == 0) {
            return true;
        }
    }
    return false;
}

// Resolve owner and initialize implicit origin if needed
static char *parse_owner(ZoneParseContext *ctx, char **token, bool has_owner_prefix, char **saveptr, bool *implicit_origin) {
    bool is_first_record = !ctx->seen_record;
    ctx->seen_record = true;

    char *owner;

    if (has_owner_prefix) {
        owner = *token;
        free(ctx->last_owner);
        ctx->last_owner = strdup(owner);
        if (ctx->last_owner == NULL) {
            fail(ctx->filepath, ctx->line_num, "Allocation failed while duplicating owner!");
        }
        *token = strtok_r(NULL, " \t", saveptr);
    }
    else {
        if (ctx->last_owner == NULL) {
            fail(ctx->filepath, ctx->line_num, "First record without owner!");
        }
        owner = ctx->last_owner;
    }

    *implicit_origin = false;

    if (!ctx->origin_known) {
        if (!is_first_record) {
            fail(ctx->filepath, ctx->line_num, "Missing $ORIGIN!");
        }
        if (!has_trailing_dot(owner)) {
            fail(ctx->filepath, ctx->line_num, "First record without $ORIGIN must have absolute owner!");
        }
        if (!is_token_valid(owner)) {
            fail(ctx->filepath, ctx->line_num, "Invalid origin!");
        }

        set_zone_origin(ctx, owner);
        *implicit_origin = true;
    }

    return owner;
}


// Resolve name, check zone membership and find/create trie node
static TrieNode *find_owner_node(ZoneParseContext *ctx, const char *resolved_owner) {
    char *owner_storage = strdup(resolved_owner);
    if (owner_storage == NULL) {
        fail(ctx->filepath, ctx->line_num, "Allocation failed while setting owner!");
    }

    char *owner_labels[128];

    //Tokenize owner
    size_t owner_count = split_domain(owner_storage, owner_labels, 128);

    // Reversing before Trie insertion
    change_order(owner_count, owner_labels);

    if (!is_name_in_zone(owner_labels, owner_count, ctx->origin_labels, ctx->origin_count)) {
        free(owner_storage);
        fail(ctx->filepath, ctx->line_num, "Owner is outside the zone!");
    }

    // Search for node
    TrieNode *node = searchNode(ctx->root, owner_labels, owner_count);

    // If does not exists, try to create him
    if (node == NULL) {
        node = insertNode(ctx->root, owner_labels, owner_count);
    }
    // Control if node was created
    if (node == NULL) {
        fail(ctx->filepath, ctx->line_num, "Cannot create owner node!");
    }

    free(owner_storage);

    return node;
}

// Parse record header: TTL / IN / TYPE
static char *parse_record_type(ZoneParseContext *ctx, char *token, char **saveptr, uint32_t *effective_ttl) {
    bool has_explicit_ttl = false;
    uint32_t ttl = 0;
    // TTL
    if (token != NULL && is_ttl_format(token)) {
        ttl = converter(token, ctx->filepath, ctx->line_num, MAX_SINT);

        has_explicit_ttl = true;
        token = strtok_r(NULL, " \t", saveptr);
    }
    // IN
    if (token != NULL && strcasecmp(token, "IN") == 0) {
        token = strtok_r(NULL, " \t", saveptr);
    }
    // Record control
    if (token == NULL) {
        fail(ctx->filepath, ctx->line_num, "Missing record type!");
    }
    // Use given TTL
    if (has_explicit_ttl) {
        *effective_ttl = ttl;
    }
    // Use default '3600' TTL
    else if (ctx->has_default_ttl) {
        *effective_ttl = ctx->default_ttl;
    }
    // TTL is obligatoire
    else {
        fail(ctx->filepath, ctx->line_num, "Missing TTL!");
    }
    return token;
}

// Dispatch to the corresponding RDATA parser
static void dispatch_record(ZoneParseContext *ctx, TrieNode *node, const char *resolved_owner, char *type_token, char **saveptr, uint32_t effective_ttl) {
    // Reject records of other types if this owner already has a CNAME.
    // A CNAME cannot coexist with other RR types at the same owner.
    if (node->zone_data != NULL && node->zone_data->cname != NULL) {
        if(strcasecmp(type_token, "CNAME") != 0) {
            fail(ctx->filepath, ctx->line_num, "CNAME conflicts with another record!");
        } 
    }
    if (strcasecmp(type_token, "SOA") == 0) {
        parse_soa(ctx, node, resolved_owner, saveptr, effective_ttl);
    }
    else if (strcasecmp(type_token, "NS") == 0) {
        parse_ns(ctx, node, effective_ttl, saveptr);
    }
    else if (strcasecmp(type_token, "A") == 0) {
        parse_a(ctx, node, effective_ttl, saveptr);
    }
    else if (strcasecmp(type_token, "AAAA") == 0) {
        parse_aaaa(ctx, node, effective_ttl, saveptr);
    }
    else if (strcasecmp(type_token, "CNAME") == 0) {
        parse_cname(ctx, node, effective_ttl, saveptr);
    }
    else if (strcasecmp(type_token, "MX") == 0) {
        parse_mx(ctx, node, effective_ttl, saveptr);
    }
    else if (is_registered_rr(type_token)) {
        fprintf(stderr, "%s:%zu: Warning: Unsupported RR type %s\n",
                ctx->filepath, ctx->line_num, type_token);
        // Remember that this owner has an unsupported RR type.
        if (node->zone_data == NULL) {
            node->zone_data = calloc(1, sizeof(ZoneData));

            if (node->zone_data == NULL) {
                fail(ctx->filepath, ctx->line_num, "Memory allocation failed!");
            }
        }
        node->zone_data->has_unsupported_rr = true;
    }
    else {
        fail(ctx->filepath, ctx->line_num, "Unknown record type!");
    }
}

void parse_zone_record(ZoneParseContext *ctx, char *token, bool has_owner_prefix, char **saveptr) {
    bool implicit_origin = false;

    char *owner = parse_owner(ctx, &token, has_owner_prefix, saveptr, &implicit_origin);

    char *resolved_owner = resolve_name(owner, ctx->current_origin);

    if (resolved_owner == NULL) {
        fail(ctx->filepath, ctx->line_num, "Cannot resolve owner!");
    }

    // Validate the resolved owner before inserting it into the trie.
    if (!is_token_valid(resolved_owner) || !has_trailing_dot(resolved_owner)) {

        free(resolved_owner);
        fail(ctx->filepath, ctx->line_num, "Invalid owner name!");
    }

    TrieNode *node = find_owner_node(ctx, resolved_owner);

    uint32_t effective_ttl = 0;
    char *type_token = parse_record_type(ctx, token, saveptr, &effective_ttl);

    if (implicit_origin && strcasecmp(type_token, "SOA") != 0) {
        fail(ctx->filepath, ctx->line_num,"First record without $ORIGIN must be SOA!");
    }

    dispatch_record(ctx, node, resolved_owner, type_token, saveptr, effective_ttl);

    free(resolved_owner);
}

