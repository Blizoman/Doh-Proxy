#ifndef BLOCKLIST_H
#define BLOCKLIST_H

#include <stdbool.h>
#include <stdio.h>
#include <stdlib.h>
#include <sysexits.h>
#include <string.h>
#include <ctype.h>

#include "trie.h"
#include "helpers.h"

void load_blocklist(TrieNode *root, char *filepath);

bool is_ipv6(char *token);

bool is_ipv4(char *token);

bool is_local_hostname(char *token);

#endif