#include "zone_record.h"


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
static char *parse_record_type(ZoneParseContext *ctx, char *token, char **saveptr) {
    char *type_token = NULL;

    for (size_t idx = 0; idx < 3 && token != NULL; idx++) {
        if (is_ttl_format(token)) {
            // TODO: TTL
        }
        else if (strcasecmp(token, "IN") == 0) {
            // TODO: IN
        }
        else {
            // TYPE
            type_token = token;
            break;
        }

        token = strtok_r(NULL, " \t", saveptr);
    }

    if (type_token == NULL) {
        fail(ctx->filepath, ctx->line_num, "Line does not match record form!");
    }

    return type_token;
}

// Dispatch to the corresponding RDATA parser
static void dispatch_record(ZoneParseContext *ctx, TrieNode *node, const char *resolved_owner, char *type_token, char **saveptr) {
    if (strcasecmp(type_token, "SOA") == 0) {
        parse_soa(ctx, node, resolved_owner, saveptr);
    }
    else if (strcasecmp(type_token, "NS") == 0) {
        parse_ns(ctx, node, resolved_owner, saveptr);
    }
    else if (strcasecmp(type_token, "A") == 0) {
        parse_a(ctx, node, resolved_owner, saveptr);
    }
    else if (strcasecmp(type_token, "AAAA") == 0) {
        parse_aaaa(ctx, node, resolved_owner, saveptr);
    }
    else if (strcasecmp(type_token, "CNAME") == 0) {
        parse_cname(ctx, node, resolved_owner, saveptr);
    }
    else if (strcasecmp(type_token, "MX") == 0) {
        parse_mx(ctx, node, resolved_owner, saveptr);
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

    TrieNode *node = find_owner_node(ctx, resolved_owner);

    char *type_token = parse_record_type(ctx, token, saveptr);

    if (implicit_origin && strcasecmp(type_token, "SOA") != 0) {
        fail(ctx->filepath, ctx->line_num,"First record without $ORIGIN must be SOA!");
    }

    dispatch_record(ctx, node, resolved_owner, type_token, saveptr);

    free(resolved_owner);
}
