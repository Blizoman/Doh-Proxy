/**
 * @file        block_list.c
 * @brief       DNS blocklist file parsing implementation
 * @author      Andrej Bližnák (xblizna00)
 * @date        26.10.2026
 * @details     Loads domain blocklists, processes hosts(5)
 *              entries, validates domain names, and marks
 *              blocked names in the shared DNS trie.
 */
#include "block_list.h"

void load_blocklist(TrieNode *root, char *filepath) {
    //- Get file for reading
    FILE* fptr = fopen(filepath, "r");
    if (fptr == NULL) {
        fail(filepath, 0, "Cannot open blocklist file!");
    }

    //- set buffer for 'getline()' 
    char *line = NULL;
    size_t line_num = 0;
    size_t size = 0;

    while(getline(&line, &size,  fptr) != -1) {
        line_num++;
        //- Strip the line ending before tokenization
        line[strcspn(line, "\n\r")] = '\0'; 

        //- Remove all following '#' sign
        char *errase = strchr(line, '#'); 
        if (errase != NULL) {
            *errase = '\0';
        }

        //- Tokenize by whitespaces
        char *token = strtok(line, " \t\v\f\r\n");
        if (token == NULL) {
            continue;
        }

        // First Contains ':' (Contorl presence of ':')
        if (is_ipv6(token)) { 
            token = strtok(NULL, " \t\v\f\r\n");
            if (token == NULL) {
                continue;
            }
        }

        while (token != NULL) {
            // Case IN-sensitive
            to_lowercase(token);

            // Does not contains digits and dots only or is not a keyword
            if (!is_ipv4(token) && !is_local_hostname(token)) {
                // Invalid token format
                if (!is_token_valid(token)) {
                    fail(filepath, line_num,"Invalid domain name!" );
                }
                
                //- ex.: "asd.example.com" -> <| "ads" | "example" | "com" |>
                char *labels[128];
                size_t count = split_domain(token, labels, 128);
    
                //- Change order before trie insertion
                change_order(count, labels);
    
                //- Insert node
                TrieNode *inserted_node = insertNode(root, labels, count);
    
                if (inserted_node != NULL) {
                    inserted_node->is_blocked = true;
                }
            }
            token = strtok(NULL, " \t\v\f\r\n");
        }
        
    }
    if (ferror(fptr)) {
        free(line);
        fclose(fptr);
        fail(filepath, 0, "Cannot read blocklist file!");
    }

    free(line);
    fclose(fptr);
}
//============================================================

bool is_ipv6(char *token) {
    if (strchr(token, ':') != NULL) {
        return true;
    }
    return false;
}
//============================================================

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
//============================================================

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
