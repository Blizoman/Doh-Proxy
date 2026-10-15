#include "zone_name.h"
#include "helpers.h"

void set_zone_origin(ZoneParseContext *ctx, const char *name) {
    if (ctx == NULL) { // TODO: dereferencia ctx nemozem volat filepath trz
        fprintf(stderr, "Internal error: NULL zone parser context\n");
        exit(EX_SOFTWARE);
    }
    if (name == NULL) {
        fail(ctx->filepath, ctx->line_num, "Given name is NULL!");
    }
    // If origin already exists
    if (ctx->origin_known) {
        fail(ctx->filepath, ctx->line_num, "Origin already initialized!");
    }
    // check for name if it is correct DNS name
    if(!is_token_valid(name)) {
        fail(ctx->filepath, ctx->line_num, "Invalid origin!");
    }
    if(!has_trailing_dot(name)) {
        fail(ctx->filepath, ctx->line_num, "Origin must be absolute!");
    }

    // copy of name
    ctx->current_origin = strdup(name);
    if(ctx->current_origin == NULL) {
        fail(ctx->filepath, ctx->line_num, "Allocation failed while setting zone origin!");
    }

    // Case IN-sensitive
    to_lowercase(ctx->current_origin);

    // second copy for manipulation
    ctx->origin_storage = strdup(ctx->current_origin);
    if(ctx->origin_storage == NULL) {
        fail(ctx->filepath, ctx->line_num, "Origin copy failed!");
    }

    // split domain by tokens and save the tokens inside labels
    ctx->origin_count = split_domain(ctx->origin_storage, ctx->origin_labels, 128);

    // Reverse before insertion into trie
    change_order(ctx->origin_count, ctx->origin_labels);

    ctx->origin_known = true;
}

char *resolve_name(char *name, char *origin) {
    if (name == NULL || origin == NULL) {
        return NULL;
    }

    // @ for origin
    if (strcmp(name, "@") == 0) {
        return strdup(origin);
    }

    // Make a lowercase copy of name
    char *lower_name = strdup(name);
    if (lower_name == NULL) {
        return NULL;
    }

    to_lowercase(lower_name);

    // dot trailing
    size_t name_len = strlen(lower_name);
    if (name_len > 0 && lower_name[name_len - 1] == '.') {
        return lower_name;
    }

    // Relative name + origin
    size_t origin_len = strlen(origin);
    char *result = malloc(name_len + 1 + origin_len + 1);
    if (result == NULL) {
        free(lower_name);
        return NULL;
    }

    strcpy(result, lower_name);
    strcat(result, ".");
    strcat(result, origin);

    free(lower_name);

    return result;
}

bool is_name_in_zone(char **name_labels, size_t name_count, char **origin_labels, size_t origin_count) {
    if (name_count < origin_count) {
        return false;
    }

    for (size_t i = 0; i < origin_count; i++) {
        if (strcmp(name_labels[i], origin_labels[i]) != 0) {
            return false;
        }
    }

    return true;
}