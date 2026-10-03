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
                    fail(filepath /* dalsie args*/);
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

size_t split_domain(char *domain, char *labels[], size_t max_labels) {
    size_t count = 0;
    char *start = domain;

    while (count < max_labels) {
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
    for (size_t idx = 0; token[idx] != '\0'; idx++) {
        if (!isdigit(token[idx] && token[idx] != '.')) {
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

static bool is_token_valid(char *token);

static void to_lowercase(char *token);

static void fail(char *filepath, size_t line_num, char *msg);