#include "zone_list.h"

void load_zonelist(TrieNode *root, char *filepath) {
    ZoneParseContext ctx = {0};
    ctx.filepath = filepath;
    ctx.root = root;


    FILE* fptr = fopen(filepath, "r");
    if (fptr == NULL) {
        fprintf(stderr, "Error: Cannot open file %s !\n", ctx.filepath);
        exit(EX_CONFIG);
    }

    char *line = NULL;
    size_t size = 0;

    while(getline(&line, &size,  fptr) != -1) {
        ctx.line_num++;
        // remove \n\r from line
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

        // First must be $ORIGIN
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
            // Exactly no tokens leading ORIGIN
            if (strtok_r(NULL, " \t", &saveptr) != NULL) {
                fail(ctx.filepath, ctx.line_num, "Too many $ORIGIN arguments!");
            }
            // setter
            set_zone_origin(&ctx, token);
        }
        else if (strcmp("$TTL", token) == 0) { 
            token = strtok_r(NULL, " \t", &saveptr);
            if (token == NULL) {
                fail(filepath, ctx.line_num, "$TTL missing value!");
            }
            if (!is_ttl_format(token)) {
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

    if (!ctx.seen_soa) {
        fail(filepath, ctx.line_num, "Zone has no SOA record!");
    }

    free(ctx.last_owner);
    free(ctx.current_origin);
    free(ctx.origin_storage);
    free(line);
    fclose(fptr);
}
