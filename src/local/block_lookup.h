/**
 * @file        block_lookup.h
 * @brief       DNS blocklist lookup interface
 * @author      Andrej Bližnák (xblizna00)
 * @date        26.10.2026
 * @details     Declares the interface for checking whether
 *              a DNS question matches a blocked domain.
 */
#ifndef BLOCK_LOOKUP_H
#define BLOCK_LOOKUP_H
//============================================================
#include "dns_parsing.h"
#include "trie.h"
#include "helpers.h"
#include "dns_name.h"
//============================================================
#define DNS_LABEL_CAPACITY 128
#define DNS_STORAGE_CAPACITY 256
//============================================================
/**
 * @brief Check whether a DNS question matches a blocklist entry.
 *
 * Traverses the shared trie using reversed DNS labels.
 * A match occurs when the queried name equals a blocked entry
 * or lies below it on a DNS label boundary.
 *
 * @param root Root of the shared DNS trie.
 * @param question Parsed DNS question to check.
 * @return True if the name is blocked, false otherwise.
 */
bool block_lookup(TrieNode *root, const DNSQuestion *question);

#endif