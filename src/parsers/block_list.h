/**
 * @brief Load and validate a DNS blocklist file.
 *
 * Parses domain names and hosts(5)-style entries, ignores
 * address tokens and predefined local hostnames, and marks
 * matching trie nodes as blocked.
 *
 * @param root Root of the shared DNS trie.
 * @param filepath Path to the blocklist file.
 * @note Terminates with EX_CONFIG on invalid input.
 */
#ifndef BLOCKLIST_H
#define BLOCKLIST_H
//============================================================
#include <stdbool.h>
#include <stdio.h>
#include <stdlib.h>
#include <sysexits.h>
#include <string.h>
#include <ctype.h>
//============================================================
#include "trie.h"
#include "helpers.h"
//============================================================
#define INITIAL_KEY_CAPACITY 128
#define DNS_LABEL_CAPACITY 128
#define BLOCKLIST_WHITESPACE " \t\v\f\r\n"
//============================================================
typedef struct {    // |0| com.example.ads |1| net.tracker |...
    char **items;   // Dynamically allocated arr of sorted keys
    size_t count;   // Used capacity of items
    size_t capacity;// Capacity of items 
} KeyList;
//============================================================
/**
 * @brief Load and validate a DNS blocklist file.
 *
 * Reads domain entries and hosts(5)-style lines, skips address
 * tokens and predefined local hostnames, and marks matching
 * nodes as blocked in the shared trie.
 *
 * @param root Root of the shared DNS trie.
 * @param filepath Path to the blocklist file.
 * @note Terminates with EX_CONFIG on invalid input.
 */
void load_blocklist(TrieNode *root, char *filepath);
//============================================================
/**
 * @brief Check whether a token contains a colon.
 * @param token Token to inspect.
 * @return True if a colon is present.
 */
bool is_ipv6(char *token);
//============================================================
/**
 * @brief Check whether a token contains only digits and dots.
 * @param token Token to inspect.
 * @return True if the token is nonempty and contains only digits and dots.
 */
bool is_ipv4(char *token);
//============================================================
/**
 * @brief Check whether a token is a predefined hosts(5) header name.
 * @param token Lowercase hostname to inspect.
 * @return True if the hostname should be ignored.
 */
bool is_local_hostname(char *token);

#endif