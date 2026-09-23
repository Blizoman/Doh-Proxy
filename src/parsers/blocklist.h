#ifndef BLOCKLIST_H
#define BLOCKLIST_H

#include <stdio.h>
#include <stdlib.h>
#include <sysexits.h>
#include <string.h>

#include "trie.h"

void load_blocklist(TrieNode *root, char *filepath);

#endif BLOCKLIST_H