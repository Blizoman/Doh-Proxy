/**
 * @file        zone_list.c
 * @brief       DNS zone file loading implementation
 * @author      Andrej Bližnák (xblizna00)
 * @date        25.10.2026
 * @details     Reads DNS zone files, processes $ORIGIN and $TTL
 *              directives, and delegates resource record parsing.
 */

#include "zone_list.h"

void load_zonelist(TrieNode *root, const char *filepath) {
    //-- Init Context and set filepath and root node
    ZoneParseContext ctx = {0};
    ctx.filepath = filepath;
    ctx.root = root;

    //- Get file for reading
    FILE* fptr = fopen(filepath, "r");
    if (fptr == NULL) {
        fail(filepath, 0, "Cannot open zone file!");
    }

    //- set buffer for 'getline()' 
    char *line = NULL;
    size_t size = 0;
    while(getline(&line, &size,  fptr) != -1) {
        ctx.line_num++;
        // Strip the line ending before tokenization
        line[strcspn(line, "\n\r")] = '\0'; 

        // Remove all following ';' sign
        char *errase = strchr(line, ';'); 
        if (errase != NULL) {
            *errase = '\0';
        }
        // Leading whitepsace detector
        bool has_owner_prefix = !isspace(line[0]) && line[0] != '\0';
        // Tokenize by \t 
        char *saveptr = NULL;
        char *token = strtok_r(line, " \t", &saveptr);
        if (token == NULL) {
            continue;
        }

        //-- $ORIGIN is optional, but may appear only once before records
        if (strcmp("$ORIGIN", token) == 0) { 
            if (ctx.seen_record) {
                fail(ctx.filepath, ctx.line_num, "$ORIGIN after first record!");
            }
            if (ctx.origin_known) {
                fail(ctx.filepath, ctx.line_num, "$ORIGIN specified twice!");
            }
            token = strtok_r(NULL, " \t", &saveptr);
            if (token == NULL) {
                fail(ctx.filepath, ctx.line_num, "$ORIGIN missing value!");
            }
            if (!has_trailing_dot(token)) {
                fail(ctx.filepath, ctx.line_num, "$ORIGIN must be absolute!");
            }
            if (!is_token_valid(token)) {
                fail(ctx.filepath, ctx.line_num, "Invalid origin!");
            }
            if (strtok_r(NULL, " \t", &saveptr) != NULL) {
                fail(ctx.filepath, ctx.line_num, "Too many $ORIGIN arguments!");
            }
            set_zone_origin(&ctx, token);
        }
        else if (strcmp("$TTL", token) == 0) { 
            token = strtok_r(NULL, " \t", &saveptr);
            if (token == NULL) {
                fail(filepath, ctx.line_num, "$TTL missing value!");
            }
            if (!is_decimal_number(token)) {
                fail(filepath, ctx.line_num, "Invalid TTL!");
            }
            // Exactly no tokens leading TTL
            if (strtok_r(NULL, " \t", &saveptr) != NULL) {
                fail(ctx.filepath, ctx.line_num, "Too many $TTL arguments!");
            }
            // Cast recast into uint32
            ctx.default_ttl = converter(token, ctx.filepath, ctx.line_num, MAX_SINT);
            ctx.has_default_ttl = true;
        }
        else{
            parse_zone_record(&ctx, token, has_owner_prefix, &saveptr);
        }
    }
    // Distinguish a read error from a normal end of file.
    if (ferror(fptr)) {
        free(ctx.last_owner);
        free(ctx.current_origin);
        free(ctx.origin_storage);
        free(line);
        fclose(fptr);
        fail(filepath, 0, "Cannot read zone file!");
    }

    if (!ctx.seen_soa) {
        fail(filepath, ctx.line_num, "Zone has no SOA record!");
    }

    free(ctx.last_owner);
    free(ctx.current_origin);
    free(ctx.origin_storage);
    free(line);
    fclose(fptr);
}
