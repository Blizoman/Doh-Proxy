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
#include "zone_record.h"



void load_zonelist(TrieNode *root, char *filepath);


#endif