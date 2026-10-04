#include "zonelist.h"

void load_zonelist(TrieNode *root, char *filepath) {
    FILE* fptr = fopen(filepath, "r");
    if (fptr == NULL) {
        fprintf(stderr, "Error: Cannot open file %s !\n", filepath);
        exit(EX_CONFIG);
    }

    char *origin_labels[128];
    char *current_origin = NULL;
    char *last_owner = NULL;
    size_t origin_count = 0;

    uint32_t default_ttl = 0;
    bool has_default_ttl = false;

    bool seen_record = false; // Origin allowed only before first record
    bool seen_soa = false;    // only 1 SOA record allowed
    bool origin_known = false;// Origin can be found trough owner of first record

    char *line = NULL;
    size_t line_num = 0;
    size_t size = 0;

    while(getline(&line, &size,  fptr) != -1) {
        line_num++;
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
            if (seen_record) {
                fail(filepath, line_num, "$ORIGIN after first record!");
            }
            if (origin_known) {
                fail(filepath, line_num, "$ORIGIN specified twice!");
            }
            token = strtok(NULL, " \t");
            if (token == NULL) {
                fail(filepath, line_num, "$ORIGIN missing value!");
            }
            if (!has_trailing_dot(token)) {
                fail(filepath, line_num, "$ORIGIN must be absolute!");
            }
            if (!is_token_valid(token)) {
                fail(filepath, line_num, "Invalid origin!");
            }
            
            // Case IN-sensitive
            to_lowercase(token);

            // Token clone
            current_origin = strdup(token);

            // strip by dots
            origin_count = split_domain(token, origin_labels, 128);

            // Change order before trie insertion
            change_order(origin_count, origin_labels);

            origin_known = true;
        }
        else if (strcmp("$TTL", token) == 0) { 
            token = strtok(NULL, " \t");
            if (token == NULL) {
                fail(filepath, line_num, "$TTL missing value!");
            }
            if (!is_ttl_format(token)) {
                fail(filepath, line_num, "Invalid TTL!");
            }

            // Transform into num (unsigned long) and control its range
            // (before contained uint32 but aftercheck fo overflow was need so
            // I changed the value type into ULONG)
            unsigned long value = strtoul(token, NULL, 10);
            if (value > MAX_SINT) {
                fail(filepath, line_num, "TTL out of range!");
            }

            // Cast recast into uint32
            default_ttl = (uint32_t)value;
            has_default_ttl = true;
        }
        else{
            seen_record = true;

            char *owner;

            if (has_owner_prefix){
                owner = token;

                free(last_owner);
                last_owner = strdup(owner);
                token = strtok(NULL, " \t");
            }
            else {
                if (last_owner == NULL) {
                    fail(filepath, line_num, "First record without owner!");
                }
                owner = last_owner;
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
                fail(filepath, line_num, "Line does not match record form !");
            }

            if (strcasecmp(type_token, "SOA") == 0) {
                char *mname = strtok(NULL, " \t");
                char *rname = strtok(NULL, " \t");
                char *serial = strtok(NULL, " \t");
                char *refresh = strtok(NULL, " \t");
                char *retry = strtok(NULL, " \t");
                char *expire = strtok(NULL, " \t");
                char *minimum = strtok(NULL, " \t");

                if (mname == NULL || rname == NULL || serial == NULL ||
                    refresh == NULL || retry == NULL || expire == NULL ||
                    minimum == NULL) {
                    fail(filepath, line_num, "Invalid SOA record!");
                }

                SOARecord *soa = malloc(sizeof(SOARecord));
                if (soa == NULL) {
                    // TODO: allocation failed
                }

                // Safe convertions
                uint32_t serial_value = converter(serial, filepath, line_num, MAX_UINT);
                uint32_t refresh_value = converter(refresh, filepath, line_num, MAX_UINT); 
                uint32_t retry_value = converter(retry, filepath, line_num, MAX_UINT); 
                uint32_t expire_value = converter(expire, filepath, line_num, MAX_UINT); 
                uint32_t minimum_value = converter(minimum, filepath, line_num, MAX_SINT); 
                
                // Fill SOA record
                soa->mname = resolve_name(mname,);
                soa->rname = resolve_name(rname,);
                soa->serial = serial_value;
                soa->refresh = refresh_value;
                soa->retry = retry_value;
                soa->expire = expire_value;
                soa->minimum = minimum_value;

                //soa->ttl = effective_ttl;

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
                fail(filepath, line_num, "Unknown record type!");
            }
        }

    }

    free(last_owner);
    free(current_origin);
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