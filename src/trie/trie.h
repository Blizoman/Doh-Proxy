/**
 * @file        trie.h
 * @brief       Shared DNS trie data structures and interface
 * @author      Andrej Bližnák (xblizna00)
 * @date        26.10.2026
 * @details     Defines a DNS label trie shared by local zones
 *              and blocklists, including resource record storage
 *              and functions for insertion, lookup, and cleanup.
 */
#ifndef TRIE_H
#define TRIE_H
//============================================================
#include <stdio.h>
#include <stdbool.h>
#include <stdlib.h>
#include <sysexits.h>
#include <string.h>
#include <stdint.h>
//============================================================
// uint32_t for the size of 0..4294967295
/**
 * @brief Stores the SOA resource record of a DNS zone.
 *
 * Contains the zone owner, authoritative server, responsible
 * mailbox, SOA timers, minimum TTL, and record TTL.
 */
typedef struct {
    char *owner;     // @ - Full zone apex name (ex.: home.lan.)
    char *mname;     // Primary  NS, (ex.: ns1.home.lan.) 
    char *rname;     // Admin mailbox, (ex.: admin.home.lan.) 
    uint32_t serial; // Zone version, (ex.: 2026091401) 
    uint32_t refresh;// refresh interval, (ex.: 7200 s)
    uint32_t retry;  // retry interval after failed refresh
    uint32_t expire; // time until secondary zone considers expired
    uint32_t minimum;// negative ttl limit (TTLN = min(SOAttl,SOAmin))
    uint32_t ttl;    // SOA record TTL, (ex.: 3600s)
} SOARecord;
//============================================================
/**
 * @brief Stores multiple records of the same DNS type.
 *
 * Used for A, AAAA, and NS records, which share one TTL
 * within an RRset.
 */
typedef struct {
    char **names; // |0| 192.168.1.2 |1| 192.168.1.6
    size_t count; // number of owner records
    uint32_t ttl; // General TTL for one RR set
} NameRecords;
//============================================================
/**
 * @brief Stores a CNAME (alias) and its TTL.
 */
typedef struct {
    char *name;
    uint32_t ttl;
} CNAMERecord;
//============================================================
/**
 * @brief Stores an MX record preference (num) and mail address
 */
typedef struct {
    uint16_t preference;
    char *exchange;
} MXRecord;
//============================================================
/**
 * @brief Stores DNS zone records associated with a trie node.
 *
 * Track zone apexes, unsupported record ownership, and
 * supported DNS resource record sets.
 */
typedef struct {
    bool is_apex; // starting point of zone, helpful when searching for a longest apex
    bool has_unsupported_rr; // registered but unsupported type (eg.: PTR,..)
    //** SOA   **//
    SOARecord *soa;
    //** A | AAAA | NS **//
    NameRecords ns;
    NameRecords a;
    NameRecords aaaa;
    //** CNAME **//
    CNAMERecord *cname;
    //**  MX   **//
    MXRecord *mx;
    size_t mx_count;
    uint32_t mx_ttl;
} ZoneData;
//============================================================
/**
 * @brief Represents one DNS label in the shared trie.
 *
 * Child nodes are stored in sorted alphabetical order 
 * to support binary search. Nodes may contain blocklist
 * flag, zone records, or both.
 */
typedef struct TrieNode {
    char *label;        // One single element of of domain
    bool is_blocked;    // if current node represents blocked domain
    ZoneData *zone_data;// ptr for filled struct (TTL, ip,...)
    struct TrieNode **children; // lower level of nodes
    size_t count;       // actual number of children
    size_t capacity;    // allocated capacity of list
} TrieNode;
//============================================================
/**
 * @brief Allocate and initialize empty trie node.
 *
 * Uses calloc() to initialize the node fields to zero/NULL.
 *
 * @return Pointer to the new allocated node.
 * @note Terminates with EX_OSERR on allocation failure.
 */
TrieNode* createNode();
//============================================================
/**
 * @brief Find a child label using binary search.
 *
 * Searches the sorted child array and returns
 * matching index or the position for insertion.
 *
 * @param node Parent trie node.
 * @param found Output flag indicating a match.
 * @return Index of the matching child or insertion position.
 */
size_t find_child_index(TrieNode *node, char *label_to_find, bool *found);
//============================================================
/**
 * @brief Insert a DNS name into the shared trie.
 *
 * Traverses reversed DNS labels, reusing existing nodes
 * and creating missing ones. Child arrays remain sorted
 * alphabetically to support binary search.
 *
 * @param root Root of the shared DNS trie.
 * @param labels DNS labels in reverse order.
 * @return Pointer to the terminal node of the inserted name.
 * @note Terminates with EX_OSERR on allocation failure.
 */
TrieNode* insertNode(TrieNode *root, char **labels, size_t label_count);
//============================================================
/**
 * @brief Search for an existing DNS name in the trie.
 *
 * Traverses reversed DNS labels using binary search
 * without creating new nodes.
 *
 * @param root Root of the shared DNS trie.
 * @param labels DNS labels in reverse order.
 * @return Pointer to the terminal node, or NULL if missing.
 */
TrieNode* searchNode(TrieNode *root, char **labels, size_t label_count);
//============================================================
/**
 * @brief Recursively free a trie subtree and its DNS data.
 *
 * Releases child nodes, labels, child arrays, and all
 * allocated zone resource records.
 *
 * @param node Root of the subtree to free, or NULL.
 */
void freeNode(TrieNode *node);

#endif