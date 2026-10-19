#ifndef TRIE_H
#define TRIE_H

#include <stdio.h>
#include <stdbool.h>
#include <stdlib.h>
#include <sysexits.h>
#include <string.h>
#include <stdint.h>

// uint32_t for the size of 0..4294967295
typedef struct {
    char *owner; // Full zone apex name (ex.: home.lan.)
    char *mname; 
    char *rname;
    uint32_t serial;
    uint32_t refresh;
    uint32_t retry;
    uint32_t expire;
    uint32_t minimum;
    uint32_t ttl;
} SOARecord;

typedef struct {
    char **names;
    size_t count;
    uint32_t ttl;
} NameRecords;

typedef struct {
    char *name;
    uint32_t ttl;
} CNAMERecord;

typedef struct {
    uint16_t preference;
    char *exchange;
} MXRecord;

typedef struct {
    bool is_apex;
    bool has_unsupported_rr;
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

typedef struct TrieNode {
    char *label;        // One single element of of domain
    bool is_blocked;    
    ZoneData *zone_data; // ptr for filled struct (TTL, ip,...)
    struct TrieNode **children; // lower level of nodes
    size_t count;       // actual number of children
    size_t capacity;    // actual capacity of list
} TrieNode;

TrieNode* createNode();

size_t find_child_index(TrieNode *node, char *label_to_find, bool *found);

TrieNode* insertNode(TrieNode *root, char **labels, size_t label_count);

TrieNode* searchNode(TrieNode *root, char **labels, size_t label_count);

void freeNode(TrieNode *node);

#endif