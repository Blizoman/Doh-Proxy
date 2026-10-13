#include "block_list.h"

void load_blocklist(TrieNode *root, char *filepath) {
    FILE* fptr = fopen(filepath, "r");
    if (fptr == NULL) {
        fprintf(stderr, "Error: Cannot open file %s !\n", filepath);
        exit(EX_CONFIG);
    }

    char *line = NULL;
    size_t line_num = 0;
    size_t size = 0;

    while(getline(&line, &size,  fptr) != -1) {
        line_num++;
        // remove \n\r from line
        line[strcspn(line, "\n\r")] = '\0'; 

        // Remove all following '#' sign
        char *errase = strchr(line, '#'); 
        if (errase != NULL) {
            *errase = '\0';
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
                change_order(count, labels);
    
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



bool is_ipv6(char *token) {
    if (strchr(token, ':') != NULL) {
        return true;
    }
    return false;
}

bool is_ipv4(char *token) {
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

bool is_local_hostname(char *token) {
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
