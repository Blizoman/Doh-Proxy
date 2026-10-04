#ifndef ZONELIST_H
#define ZONELIST_H

#include <stdio.h>
#include <stdlib.h>
#include <sysexits.h>
#include <string.h>
#include <strings.h>
#include <ctype.h.h>


#include "trie.h"
#include "helpers.h"

#define MAX_TTL 2147483647

void load_zonelist(TrieNode *root, char *filepath);



#endif