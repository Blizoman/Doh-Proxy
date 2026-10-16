#include "zone_rdata.h"

void parse_soa(ZoneParseContext *ctx, TrieNode *node, const char *resolved_owner, char **saveptr) {

    if (ctx->seen_soa) {
        fail(ctx->filepath, ctx->line_num, "More than one SOA record!");
    }
    
    if (strcmp(resolved_owner, ctx->current_origin) != 0) {
        fail(ctx->filepath, ctx->line_num, "SOA owner is not the origin!");
    }
    
    char *mname = strtok_r(NULL, " \t", saveptr);
    char *rname = strtok_r(NULL, " \t", saveptr);
    char *serial = strtok_r(NULL, " \t", saveptr);
    char *refresh = strtok_r(NULL, " \t", saveptr);
    char *retry = strtok_r(NULL, " \t", saveptr);
    char *expire = strtok_r(NULL, " \t", saveptr);
    char *minimum = strtok_r(NULL, " \t", saveptr);
    
    // All fields checker
    if (mname == NULL || rname == NULL || serial == NULL ||
        refresh == NULL || retry == NULL || expire == NULL ||
        minimum == NULL) {
            fail(ctx->filepath, ctx->line_num, "Invalid SOA record!");
        }
        
        // Exactly 7 fields
        if (strtok_r(NULL, " \t", saveptr) != NULL) {
            fail(ctx->filepath, ctx->line_num, "Too many SOA fields!");
        }
        
        SOARecord *soa = malloc(sizeof(SOARecord));
        if (soa == NULL) {
            fail(ctx->filepath, ctx->line_num, "Memory allocation failed!");
        }
        
        // Safe convertions
        uint32_t serial_value = converter(serial, ctx->filepath, ctx->line_num, MAX_UINT);
        uint32_t refresh_value = converter(refresh, ctx->filepath, ctx->line_num, MAX_UINT); 
        uint32_t retry_value = converter(retry, ctx->filepath, ctx->line_num, MAX_UINT); 
        uint32_t expire_value = converter(expire, ctx->filepath, ctx->line_num, MAX_UINT); 
        uint32_t minimum_value = converter(minimum, ctx->filepath, ctx->line_num, MAX_SINT); 
        
        // Fill SOA record
        soa->mname = resolve_name(mname, ctx->current_origin);
        soa->rname = resolve_name(rname, ctx->current_origin);
        if (soa->mname == NULL || soa->rname == NULL) {
            free(soa->mname);
            free(soa->rname);
            free(soa);
            fail(ctx->filepath, ctx->line_num, "Cannot resolve SOA name!");
        }
        soa->serial = serial_value;
        soa->refresh = refresh_value;
        soa->retry = retry_value;
        soa->expire = expire_value;
        soa->minimum = minimum_value;
        
        //soa->ttl = effective_ttl;
        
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


void parse_a(ZoneParseContext *ctx, TrieNode *node, const char *resolved_owner, char **saveptr) {
    (void)ctx;
    (void)node;
    (void)resolved_owner;
    (void)saveptr;
}

void parse_aaaa(ZoneParseContext *ctx, TrieNode *node, const char *resolved_owner, char **saveptr) {
    (void)ctx;
    (void)node;
    (void)resolved_owner;
    (void)saveptr;
}

void parse_ns(ZoneParseContext *ctx, TrieNode *node, const char *resolved_owner, char **saveptr) {
    (void)ctx;
    (void)node;
    (void)resolved_owner;
    (void)saveptr;
}

void parse_mx(ZoneParseContext *ctx, TrieNode *node, const char *resolved_owner, char **saveptr) {
    (void)ctx;
    (void)node;
    (void)resolved_owner;
    (void)saveptr;
}

void parse_cname(ZoneParseContext *ctx, TrieNode *node, const char *resolved_owner, char **saveptr) {
    (void)ctx;
    (void)node;
    (void)resolved_owner;
    (void)saveptr;
}