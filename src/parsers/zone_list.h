/**
 * @file        zone_list.h
 * @brief       DNS zone file loading interface
 * @author      Andrej Bližnák (xblizna00)
 * @date        25.10.2026
 * @details     Declares the interface for loading and validating
 *              DNS zone files and storing their records in a trie.
 */
#ifndef ZONE_LIST_H
#define ZONE_LIST_H
//============================================================
#include <stdio.h>
#include <stdlib.h>
#include <sysexits.h>
#include <string.h>
#include <strings.h>
//============================================================
#include "trie.h"
#include "helpers.h"
#include "zone_context.h"
#include "zone_name.h"
#include "zone_record.h"
//============================================================
/**
 * @brief Load and validate a DNS zone file.
 *
 * Processes zone directives and resource records, storing
 * the resulting data in the shared DNS trie.
 *
 * @param root Root of the DNS trie.
 * @param filepath Path to the zone file.
 * @note Terminates the process with EX_CONFIG on invalid input.
 */
void load_zonelist(TrieNode *root, const char *filepath);

#endif