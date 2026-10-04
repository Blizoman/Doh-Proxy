#ifndef ZONELIST_H
#define ZONELIST_H

#include <stdio.h>
#include <stdlib.h>
#include <sysexits.h>
#include <string.h>
#include <strings.h>


#include "trie.h"
#include "helpers.h"

#define MAX_SINT 2147483647
#define MAX_UINT 4294967295

void load_zonelist(TrieNode *root, char *filepath);

uint32_t converter(char *useme, char *filepath, size_t line_num, unsigned long max_value);

#endif