#ifndef ZONELIST_H
#define ZONELIST_H

#include <stdio.h>
#include <stdlib.h>
#include <sysexits.h>
#include <string.h>

#include "trie.h"

void load_zonelist(TrieNode *root, char *filepath);

#endif ZONELIST_H