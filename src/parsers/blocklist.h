#ifndef BLOCKLIST_H
#define BLOCKLIST_H

#include <stdbool.h>
#include <stdio.h>
#include <stdlib.h>
#include <sysexits.h>
#include <string.h>
#include <ctype.h>

#include "trie.h"

void load_blocklist(TrieNode *root, char *filepath);

static size_t split_domain(char *domain, char *labels[], size_t max_labels);

static bool is_ipv6(char *token);

static bool is_ipv4(char *token);

static bool is_local_hostname(char *token);

static bool is_token_valid(char *token);

static void to_lowercase(char *token);

static void fail(char *filepath, size_t line_num, char *msg);

#endif