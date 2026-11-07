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

/**
 * @brief Free all 'testing' blocklist keys.
 */
static void keylist_free(KeyList *list) {
    for (size_t i = 0; i < list->count; i++) {
        free(list->items[i]);
    }

    free(list->items);
    list->items = NULL;
    list->count = 0;
    list->capacity = 0;
}
//============================================================

/**
 * @brief Append a copy of a key to the temporary list.
 */
static void keylist_add(KeyList *list, const char *key) {
    if (list->count == list->capacity) {
        size_t new_capacity;
        //- First call
        if (list->capacity == 0) {
            new_capacity = INITIAL_KEY_CAPACITY;
        }
        //- Otherwise geometric grow (128->256->512->etc..)
        else {
            new_capacity = list->capacity * 2;
        }

        if (new_capacity < list->capacity || new_capacity > SIZE_MAX / sizeof(*list->items)) {
            fprintf(stderr, "Allocation failed!\n");
            exit(EX_OSERR);
        }
        //- Resize
        char **new_items = realloc(list->items, new_capacity * sizeof(*list->items));
        if (new_items == NULL) {
            fprintf(stderr, "Allocation failed!\n");
            exit(EX_OSERR);
        }
        list->items = new_items;
        list->capacity = new_capacity;
    }

    char *copy = strdup(key);
    if (copy == NULL) {
        fprintf(stderr, "Allocation failed!\n");
        exit(EX_OSERR);
    }
    list->items[list->count++] = copy;
}
//============================================================

/**
 * @brief Build a sorting key from reversed DNS labels.
 * @param labels DNS labels in reversed order.
 * @param count Number of labels.
 * @param out Output buffer for the sorting key.
 * @param capacity Total capacity of output buffer.
 */
static void make_key(char **labels, size_t count, char *out, size_t capacity) {
    size_t pos = 0;

    for (size_t i = 0; i < count; i++) {
        size_t len = strlen(labels[i]);
        size_t separator;
        //- First label without leading dot, other with |com.example.ads|
        if (i > 0){ 
            separator = 1;
        }
        else {
            separator = 0;
        }
        //- Contorl of sizing of dot2buf, label2buf, '\0'2buf 
        if (pos > capacity || separator > capacity - pos || len >= capacity - pos - separator) {
            fprintf(stderr, "Invalid blocklist key length!\n");
            exit(EX_SOFTWARE);
        }

        if (separator) {
            out[pos++] = '.';
        }
        memcpy(out + pos, labels[i], len);
        pos += len;
    }
    out[pos] = '\0';
}
//============================================================

/**
 * @brief Compare two blocklist sorting keys.
 * @param a Pointer to the first char* array element
 * @param b Pointer to the second char* array element.
 */
static int compare_keys(const void *a, const void *b) {
    const char *const *key_a = a;
    const char *const *key_b = b;

    return strcmp(*key_a, *key_b);
}
//============================================================

/**
 * @brief Insert validated blocklist names in sorted order using qsort.
 */
static void insert_sorted(TrieNode *root, KeyList *list) {
    //- BASE - COUNT - ELEMENT_SIZE - COMPARATOR
    qsort(list->items, list->count, sizeof(*list->items), compare_keys);

    for (size_t i = 0; i < list->count; i++) {
        char *labels[DNS_LABEL_CAPACITY];

        size_t count = split_domain(list->items[i], labels, DNS_LABEL_CAPACITY);

        // Labels are already reversed in the sorting key
        TrieNode *node = insertNode(root, labels, count);

        if (node == NULL) {
            fprintf(stderr, "Cannot insert blocked domain!\n");
            exit(EX_OSERR);
        }
        node->is_blocked = true;
    }
}
//============================================================

void load_blocklist(TrieNode *root, char *filepath) {
    //- Get file for reading
    FILE* fptr = fopen(filepath, "r");
    if (fptr == NULL) {
        fail(filepath, 0, "Cannot open blocklist file!");
    }

    //- set buffer for 'getline()' 
    KeyList keys = {0};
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
        char *token = strtok(line, BLOCKLIST_WHITESPACE);
        if (token == NULL) {
            continue;
        }

        // First Contains ':' (Contorl presence of ':')
        if (is_ipv6(token)) { 
            token = strtok(NULL, BLOCKLIST_WHITESPACE);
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
                char *labels[DNS_LABEL_CAPACITY];
                size_t count = split_domain(token, labels, DNS_LABEL_CAPACITY);
    
                //- Change order before trie insertion
                change_order(count, labels);
                //- create and save sorting key
                char key[256];
                make_key(labels, count, key, sizeof(key));

                keylist_add(&keys, key);
            }
            token = strtok(NULL, BLOCKLIST_WHITESPACE);
        }
        
    }
    if (ferror(fptr)) {
        keylist_free(&keys);
        free(line);
        fclose(fptr);
        fail(filepath, 0, "Cannot read blocklist file!");
    }

    insert_sorted(root, &keys);
    keylist_free(&keys);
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
