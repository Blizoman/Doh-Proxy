#ifndef ZONE_LIST_H
#define ZONE_LIST_H

#include <stdio.h>
#include <stdlib.h>
#include <sysexits.h>
#include <string.h>
#include <strings.h>


#include "trie.h"
#include "helpers.h"
#include "zone_context.h"
#include "zone_name.h"

#define MAX_SINT 2147483647
#define MAX_UINT 4294967295

void load_zonelist(TrieNode *root, char *filepath);

uint32_t converter(char *useme, char *filepath, size_t line_num, unsigned long max_value);

char *resolve_name(char *name, char *origin);

bool is_name_in_zone(char **name_labels, size_t name_count, char **origin_labels, size_t origin_count);

#endif