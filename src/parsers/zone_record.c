/**
 * @file        zone_record.c
 * @brief       DNS zone resource record parsing
 * @author      Andrej Bližnák (xblizna00)
 * @date        26.10.2026
 * @details     Resolves record owners, validates zone membership,
 *              parses record headers, and dispatches resource
 *              records to their type-specific parsers.
 */
#include "zone_record.h"

/**
 * @brief Check whether a DNS type mnemonic is registered by IANA.
 * @param type_token DNS type mnemonic to check.
 * @return True if the type is registered, false otherwise.
 */
static bool is_registered_rr(const char *type_token) {
    /**
     * @brief Registered DNS type mnemonics.
     *
     * Contains DNS types listed in the IANA DNS RR TYPE registry,
     * including unsupported and meta types.
     *
     * Registered but unsupported types are skipped with a warning,
     * while their owner names remain present in the zone.
     *
     * The ANY query type (255) is intentionally excluded.
     *
     * @see https://www.iana.org/assignments/dns-parameters/
     * @note Registry checked against the 2026-10-16 version.
     */
    char *const registered_types[] = {
        "TXT", "PTR", "SRV", "CAA", "HINFO",
        "DNSKEY", "DS", "RRSIG", "NSEC", "LOC",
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
//============================================================
/**
 * @brief Resolve the record owner and initialize an implicit origin.
 *
 * Explicit owners are saved for subsequent records with omitted
 * owner fields. If $ORIGIN is absent, the first absolute owner
 * temporarily establishes the zone origin; the caller verifies
 * that the first record is SOA.
 *
 * @param ctx Current zone parsing context.
 * @param token Pointer to the current token, advanced past an explicit owner.
 * @param has_owner_prefix Whether the line contains an explicit owner.
 * @param saveptr Tokenizer state for the current record.
 * @param implicit_origin Set to true if the origin was inferred.
 * @return Owner name borrowed from the line buffer or ctx->last_owner.
 */
static char *parse_owner(ZoneParseContext *ctx, char **token, bool has_owner_prefix, char **saveptr, bool *implicit_origin) {
    bool is_first_record = !ctx->seen_record;
    ctx->seen_record = true;

    char *owner;
    //- explicit owner sign.: '@'
    if (has_owner_prefix) {
        owner = *token;
        // gets copy of an owner into last_owner, before line changes and erase actual holded token
        free(ctx->last_owner);
        ctx->last_owner = strdup(owner);
        if (ctx->last_owner == NULL) {
            fail(ctx->filepath, ctx->line_num, "Allocation failed while duplicating owner!");
        }
        *token = strtok_r(NULL, " \t", saveptr);
    }
    //- Gets an owner from last known (last_owner)
    else {
        if (ctx->last_owner == NULL) {
            fail(ctx->filepath, ctx->line_num, "First record without owner!");
        }
        owner = ctx->last_owner;
    }

    // Owner was not given, first record has to be SOA containing absolute owner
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
//============================================================
/**
 * @brief Find or create the trie node for a DNS record owner.
 *
 * Splits the absolute owner name into reversed labels and
 * verifies that it belongs to the current zone. An existing
 * trie node is reused; otherwise, a new one is created.
 *
 * @param ctx Current zone parsing context.
 * @param resolved_owner Absolute DNS owner name.
 * @return Pointer to the corresponding trie node.
 * @note The returned node belongs to the shared trie.
 *       The caller must not free it.
 */
static TrieNode *find_owner_node(ZoneParseContext *ctx, const char *resolved_owner) {
    //- Initialize storage
    char *owner_storage = strdup(resolved_owner);
    if (owner_storage == NULL) {
        fail(ctx->filepath, ctx->line_num, "Allocation failed while setting owner!");
    }

    //- Tokenize owner
    char *owner_labels[DNS_LABEL_CAPACITY];
    size_t owner_count = split_domain(owner_storage, owner_labels, DNS_LABEL_CAPACITY);

    // Reversing before Trie insertion
    change_order(owner_count, owner_labels);

    //- ex.: | owner:  [lan, home, router] | 
    //-      | origin: [lan, home]         |
    if (!is_name_in_zone(owner_labels, owner_count, ctx->origin_labels, ctx->origin_count)) {
        free(owner_storage);
        fail(ctx->filepath, ctx->line_num, "Owner is outside the zone!");
    }

    // Search for existing node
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
//============================================================
/**
 * @brief Parse the TTL, class, and type fields of a zone record.
 *
 * Accepts an optional explicit TTL followed by an optional IN
 * class. If no TTL is provided, the current default TTL is used.
 *
 * @param ctx Current zone parsing context.
 * @param token First token following the record owner.
 * @param saveptr Tokenizer state for the current record.
 * @param effective_ttl Output parameter for the resolved TTL.
 * @return Pointer to the record type token in the line buffer.
 * @note Terminates the process on invalid or missing fields.
 */
static char *parse_record_type(ZoneParseContext *ctx, char *token, char **saveptr, uint32_t *effective_ttl) {
    bool has_explicit_ttl = false;
    uint32_t ttl = 0;
    //-[owner] [ttl] [IN] type rdata
    // TTL
    if (token != NULL && is_decimal_number(token)) {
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
    // Use given TTL or Use default '3600' TTL
    if (has_explicit_ttl) {
        *effective_ttl = ttl;
    }
    else if (ctx->has_default_ttl) {
        *effective_ttl = ctx->default_ttl;
    }
    else { // TTL is obligatoire inside ZoneFile
        fail(ctx->filepath, ctx->line_num, "Missing TTL!");
    }
    return token;
}
//============================================================
/**
 * @brief Dispatch a DNS resource record to its RDATA parser.
 *
 * Enforces CNAME coexistence rules and delegates mandatory
 * record types to their dedicated parsers. Registered but
 * unsupported types are skipped with a warning while
 * preserving the existence of their owner.
 *
 * @param ctx Current zone parsing context.
 * @param node Trie node belonging to the record owner.
 * @param resolved_owner Absolute owner name.
 * @param type_token DNS resource record type mnemonic.
 * @param saveptr Tokenizer state positioned before RDATA.
 * @param effective_ttl Validated TTL for the record.
 */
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
    else if (is_registered_rr(type_token)) { // Unsupported but approved type by IANA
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
//============================================================

void parse_zone_record(ZoneParseContext *ctx, char *token, bool has_owner_prefix, char **saveptr) {
    bool implicit_origin = false;
    //- Get owner and implicit origin (if exists)
    char *owner = parse_owner(ctx, &token, has_owner_prefix, saveptr, &implicit_origin);

    //- Create absolute name
    char *resolved_owner = resolve_name(owner, ctx->current_origin);
    if (resolved_owner == NULL) {
        fail(ctx->filepath, ctx->line_num, "Cannot resolve owner!");
    }

    //- Validate the resolved owner before inserting it into the trie.
    if (!is_token_valid(resolved_owner) || !has_trailing_dot(resolved_owner)) {
        free(resolved_owner);
        fail(ctx->filepath, ctx->line_num, "Invalid owner name!");
    }

    //- Find a place in TRIE (Search or create)
    TrieNode *node = find_owner_node(ctx, resolved_owner);

    //- Get a record type
    uint32_t effective_ttl = 0;
    char *type_token = parse_record_type(ctx, token, saveptr, &effective_ttl);

    //- If given record does have implicit origin -> first record must be a SOA type
    if (implicit_origin && strcasecmp(type_token, "SOA") != 0) {
        fail(ctx->filepath, ctx->line_num,"First record without $ORIGIN must be SOA!");
    }

    //- Proccess the data and save the record
    dispatch_record(ctx, node, resolved_owner, type_token, saveptr, effective_ttl);

    free(resolved_owner);
}