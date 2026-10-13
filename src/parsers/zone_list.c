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
        char *token = strtok(line, " \t");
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
            token = strtok(NULL, " \t");
            if (token == NULL) {
                fail(ctx.filepath, ctx.line_num, "$ORIGIN missing value!");
            }
            if (!has_trailing_dot(token)) {
                fail(ctx.filepath, ctx.line_num, "$ORIGIN must be absolute!");
            }
            if (!is_token_valid(token)) {
                fail(ctx.filepath, ctx.line_num, "Invalid origin!");
            }
            
            // Case IN-sensitive
            to_lowercase(token);

            // Token clone
            ctx.current_origin = strdup(token);

            // strip by dots
            ctx.origin_count = split_domain(token, ctx.origin_labels, 128);

            // Change order before trie insertion
            change_order(ctx.origin_count, ctx.origin_labels);

            ctx.origin_known = true;
        }
        else if (strcmp("$TTL", token) == 0) { 
            token = strtok(NULL, " \t");
            if (token == NULL) {
                fail(filepath, ctx.line_num, "$TTL missing value!");
            }
            if (!is_ttl_format(token)) {
                fail(filepath, ctx.line_num, "Invalid TTL!");
            }

            // Transform into num (unsigned long) and control its range
            // (before contained uint32 but aftercheck fo overflow was need so
            // I changed the value type into ULONG)
            unsigned long value = strtoul(token, NULL, 10);
            if (value > MAX_SINT) {
                fail(filepath, ctx.line_num, "TTL out of range!");
            }

            // Cast recast into uint32
            ctx.default_ttl = (uint32_t)value;
            ctx.has_default_ttl = true;
        }
        else{
            bool is_first_record = !ctx.seen_record;
            ctx.seen_record = true;

            char *owner;

            if (has_owner_prefix){
                owner = token;

                free(ctx.last_owner);
                ctx.last_owner = strdup(owner);
                token = strtok(NULL, " \t");
            }
            else {
                if (ctx.last_owner == NULL) {
                    fail(filepath, ctx.line_num, "First record without owner!");
                }
                owner = ctx.last_owner;
            }

            bool implicit_origin = false;

            if (!ctx.origin_known) {
                if (!is_first_record) {
                    fail(filepath, ctx.line_num, "Missing $ORIGIN!");
                }

                if (!has_trailing_dot(owner)) {
                    fail(filepath, ctx.line_num,
                        "First record without $ORIGIN must have absolute owner!");
                }

                if (!is_token_valid(owner)) {
                    fail(filepath, ctx.line_num, "Invalid origin!");
                }

                ctx.current_origin = strdup(owner);
                if (ctx.current_origin == NULL) {
                    fail(filepath, ctx.line_num, "Memory allocation failed!");
                }

                to_lowercase(ctx.current_origin);

                ctx.origin_count = split_domain(ctx.current_origin, ctx.origin_labels, 128);

                change_order(ctx.origin_count, ctx.origin_labels);

                ctx.origin_known = true;
                implicit_origin = true;
            }

            char *resolved_owner = resolve_name(owner, ctx.current_origin);

            if (resolved_owner == NULL) {
                fail(filepath, ctx.line_num, "Cannot resolve owner!");
            }

            char *owner_labels[128];

            size_t owner_count = split_domain(resolved_owner, owner_labels, 128);

            change_order(owner_count, owner_labels);

            if (!is_name_in_zone(owner_labels, owner_count, ctx.origin_labels, ctx.origin_count)) {
                free(resolved_owner);
                fail(filepath, ctx.line_num, "Owner is outside the zone!");
            }

            TrieNode *node = searchNode(root, owner_labels, owner_count);

            if (node == NULL) {
                node = insertNode(root, owner_labels, owner_count);
            }

            if (node == NULL) {
                fail(filepath, ctx.line_num, "Cannot create owner node!");
            }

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

                token = strtok(NULL, " \t");
            }

            if (type_token == NULL) {
                fail(filepath, ctx.line_num, "Line does not match record form!");
            }

            if (implicit_origin && strcasecmp(type_token, "SOA") != 0) {
                fail(filepath, ctx.line_num, "First record without $ORIGIN must be SOA!");
            }

            if (strcasecmp(type_token, "SOA") == 0) {
                if (ctx.seen_soa) {
                    fail(filepath, ctx.line_num, "More than one SOA record!");
                }

                if (strcmp(resolved_owner, ctx.current_origin) != 0) {
                    fail(filepath, ctx.line_num, "SOA owner is not the origin!");
                }

                char *mname = strtok(NULL, " \t");
                char *rname = strtok(NULL, " \t");
                char *serial = strtok(NULL, " \t");
                char *refresh = strtok(NULL, " \t");
                char *retry = strtok(NULL, " \t");
                char *expire = strtok(NULL, " \t");
                char *minimum = strtok(NULL, " \t");

                // All fields checker
                if (mname == NULL || rname == NULL || serial == NULL ||
                    refresh == NULL || retry == NULL || expire == NULL ||
                    minimum == NULL) {
                    fail(filepath, ctx.line_num, "Invalid SOA record!");
                }
                
                // Exactly 7 fields
                if (strtok(NULL, " \t") != NULL) {
                    fail(filepath, ctx.line_num, "Too many SOA fields!");
                }

                SOARecord *soa = malloc(sizeof(SOARecord));
                if (soa == NULL) {
                    fail(filepath, ctx.line_num, "Memory allocation failed!");
                }

                // Safe convertions
                uint32_t serial_value = converter(serial, filepath, ctx.line_num, MAX_UINT);
                uint32_t refresh_value = converter(refresh, filepath, ctx.line_num, MAX_UINT); 
                uint32_t retry_value = converter(retry, filepath, ctx.line_num, MAX_UINT); 
                uint32_t expire_value = converter(expire, filepath, ctx.line_num, MAX_UINT); 
                uint32_t minimum_value = converter(minimum, filepath, ctx.line_num, MAX_SINT); 
                
                // Fill SOA record
                soa->mname = resolve_name(mname, ctx.current_origin);
                soa->rname = resolve_name(rname, ctx.current_origin);
                if (soa->mname == NULL || soa->rname == NULL) {
                    free(soa->mname);
                    free(soa->rname);
                    free(soa);
                    fail(filepath, ctx.line_num, "Cannot resolve SOA name!");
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
                        fail(filepath, ctx.line_num, "Memory allocation failed!");
                    }
                }

                node->zone_data->soa = soa;
                node->zone_data->is_apex = true;

                ctx.seen_soa = true;

            }
            else if (strcasecmp(type_token, "NS") == 0) {
                // NS
            }
            else if (strcasecmp(type_token, "A") == 0) {
                // A
            }
            else if (strcasecmp(type_token, "AAAA") == 0) {
                // AAAA
            }
            else if (strcasecmp(type_token, "CNAME") == 0) {
                // CNAME
            }
            else if (strcasecmp(type_token, "MX") == 0) {
                // MX
            }
            else {
                fail(filepath, ctx.line_num, "Unknown record type!");
            }

            free(resolved_owner);
        }

    }

    if (!ctx.seen_soa) {
        fail(filepath, ctx.line_num, "Zone has no SOA record!");
    }

    free(ctx.last_owner);
    free(ctx.current_origin);
    free(line);
    fclose(fptr);
}

uint32_t converter(char *useme, char *filepath, size_t line_num, unsigned long max_value) {
    // Safe convertions
    char *endptr;
    unsigned long value = strtoul(useme, &endptr, 10);
    if (*endptr != '\0' || value > max_value) {
        fail(filepath, line_num, "Invalid SOA record!");
    }

    return (uint32_t)value;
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