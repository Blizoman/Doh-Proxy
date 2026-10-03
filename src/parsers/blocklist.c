#include "blocklist.h"

void load_blocklist(TrieNode *root, char *filepath) {
    FILE* fptr = fopen(filepath, "r");
    if (fptr == NULL) {
        fprintf(stderr, "Error: Cannot open file %s !\n", filepath);
        exit(EX_CONFIG);
    }

    char *line = NULL;
    size_t line_num = 0;
    size_t size = 0;

    while(getline(&line, &size,  fptr) != NULL) {
        line_num++;
        // remove \n\r from line
        line[strcspn(line, "\n\r")] = '\0'; 

        // Remove all following '#' sign
        char *errase = strchr(line, '#'); 
        if (errase != NULL) {
            *errase = '\0';
        }

        // Empty line jumps to next line
        if (line == NULL) {
            continue;
        }

        // Tokenize by \t 
        char *token = strtok(line, " \t");

        if (token == NULL) {
            continue;
        }

        // First Contains ':'
        if (is_ipv6(token)) { 
            token = strtok(NULL, " \t");
            if (token == NULL) {
                continue;
            }
        }

        while (token != NULL) {

            // Does not contains digits and dots only or is not a keyword
            if (!is_ipv4(token) && !is_local_hostname(token)) {
                
                // Invalid token format
                if (!is_token_valid(token)) {
                    fail(filepath, line_num,"Invalid domain name!" );
                }

                // Case IN-sensitive
                to_lowercase(token);
                
                // strip by dots
                char *labels[128];
                size_t count = split_domain(token, labels, 128);
    
                // Change order before trie insertion
                for (size_t idx = 0; idx < count / 2; idx++) {
                    char *temp = labels[idx];
                    labels[idx] = labels[count - 1 - idx];
                    labels[count - 1 - idx] = temp;
                }
    
                // Insert node
                TrieNode *inserted_node = insertNode(root, labels, count);
    
                if (inserted_node != NULL) {
                    inserted_node->is_blocked = true;
                }
            }
            
            token = strtok(NULL, " \t");
        }
        
    }

    free(line);
    fclose(fptr);

}

static size_t split_domain(char *domain, char *labels[], size_t max_labels) {
    size_t count = 0;
    char *start = domain;

    while (*start != '\0' && count < max_labels) {
        char *dot = strchr(start, '.');
        labels[count++] = start;

        if (dot == NULL) {
            break;
        }
        *dot = '\0';
        start = dot + 1;
    }

    return count;
}

static bool is_ipv6(char *token) {
    if (strchr(token, ':') != NULL) {
        return true;
    }
    return false;
}

static bool is_ipv4(char *token) {
    //Empty tokens
    if (token[0] == '\0') {
        return false;
    }

    for (size_t idx = 0; token[idx] != '\0'; idx++) {
        if (!isdigit(token[idx]) && token[idx] != '.') {
            return false;
        }
    }
    return true;
}

static bool is_local_hostname(char *token) {
    char *keywords[] = {
        "localhost",
        "localhost.localdomain",
        "local",
        "broadcasthost",
        "ip6-localhost",
        "ip6-loopback",
        "ip6-localnet",
        "ip6-mcastprefix",
        "ip6-allnodes",
        "ip6-allrouters",
        "ip6-allhosts"
    };

    size_t count = sizeof(keywords) / sizeof(keywords[0]);

    for (size_t i = 0; i < count; i++) {
        if (strcmp(token, keywords[i]) == 0) {
            return true;
        }
    }

    return false;
}

static bool is_token_valid(char *token) {
    size_t length = strlen(token);

    // Remove one trailing dot
    if (length > 0 && token[length - 1] == '.') {
        length--;
    }

    // Domain must be from interval 1-253 characters
    if (length == 0 || length > 253) {
        return false;
    }

    //Label control
    size_t label_count = 0;
    size_t label_length = 0;

    for (size_t i = 0; i < length; i++) {

        if (token[i] == '.') {
            // Empty label
            if (label_length == 0) {
                return false;
            }

            // Label is too long
            if (label_length > 63) {
                return false;
            }

            label_count++;
            label_length = 0;
            continue;
        }

        // Allowed signs as [A-Za-z0-9_-]
        if (!isalnum(token[i]) && token[i] != '_' && token[i] != '-') {
            return false;
        }

        label_length++;
    }

    // Check last label
    if (label_length == 0 || label_length > 63) {
        return false;
    }
    label_count++;

    // Domain has 1..127 labels
    if (label_count > 127) {
        return false;
    }

    return true;
}

static void to_lowercase(char *token) {
    for (size_t idx = 0; token[idx] != '\0'; idx++) {
        token[idx] = tolower(token[idx]);
    }
}

static void fail(char *filepath, size_t line_num, char *msg) {
    fprintf(stderr, "%s:%zu: %s\n", filepath, line_num, msg);
    exit(EX_CONFIG);
}