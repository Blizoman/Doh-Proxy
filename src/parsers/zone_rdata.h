/**
 * @file        zone_rdata.h
 * @brief       DNS zone RDATA parsing interface
 * @author      Andrej Bližnák (xblizna00)
 * @date        26.10.2026
 * @details     Declares parsers for the six mandatory DNS
 *              resource record types supported by the proxy.
 */
#ifndef ZONE_RDATA_H
#define ZONE_RDATA_H
//============================================================
#include <arpa/inet.h>
//============================================================
#include "zone_context.h"
#include "zone_list.h"
#include "zone_name.h"
#include "helpers.h"
//============================================================
/**
 * @brief Parse and store the SOA record of a DNS zone.
 *
 * Validates the seven SOA RDATA fields, checks that the
 * record belongs to the zone apex, and prevents duplicate
 * SOA records and duplicate zone apexes.
 *
 * @param ctx Current zone parsing context.
 * @param node Trie node of the zone apex.
 * @param resolved_owner Absolute SOA owner name.
 * @param saveptr Tokenizer state positioned before RDATA.
 * @param ttl Validated SOA record TTL.
 * @note Terminates the process on invalid SOA data.
 */
void parse_soa(ZoneParseContext *ctx, TrieNode *node, 
               const char *resolved_owner, char **saveptr, uint32_t ttl);
//============================================================
/**
 * @brief Parse and store an IPv4 address record.
 * @param ctx Current zone parsing context.
 * @param node Trie node of the record owner.
 * @param ttl Validated record TTL.
 * @param saveptr Tokenizer state positioned before RDATA.
 * @note Rejects invalid IPv4 addresses and conflicting RRset TTLs.
 */
void parse_a(ZoneParseContext *ctx, TrieNode *node, uint32_t ttl, char **saveptr);
//============================================================
/**
 * @brief Parse and store an IPv6 address record.
 * @param ctx Current zone parsing context.
 * @param node Trie node of the record owner.
 * @param ttl Validated record TTL.
 * @param saveptr Tokenizer state positioned before RDATA.
 * @note Rejects invalid IPv6 addresses and conflicting RRset TTLs.
 */
void parse_aaaa(ZoneParseContext *ctx, TrieNode *node, uint32_t ttl, char **saveptr);
//============================================================
/**
 * @brief Parse and store an NS resource record.
 * @param ctx Current zone parsing context.
 * @param node Trie node of the record owner.
 * @param ttl Validated record TTL.
 * @param saveptr Tokenizer state positioned before RDATA.
 * @note Resolves relative names and enforces a common RRset TTL.
 */
void parse_ns(ZoneParseContext *ctx, TrieNode *node, uint32_t ttl, char **saveptr);
//============================================================
/**
 * @brief Parse and store an MX resource record.
 * @param ctx Current zone parsing context.
 * @param node Trie node of the record owner.
 * @param ttl Validated record TTL.
 * @param saveptr Tokenizer state positioned before RDATA.
 * @note Validates the 16-bit preference and resolves the exchange name.
 */
void parse_mx(ZoneParseContext *ctx, TrieNode *node, uint32_t ttl, char **saveptr);
//============================================================
/**
 * @brief Parse and store a CNAME resource record.
 *
 * Resolves the alias target to an absolute DNS name and
 * ensures that the owner has no other resource records.
 *
 * @param ctx Current zone parsing context.
 * @param node Trie node of the record owner.
 * @param ttl Validated record TTL.
 * @param saveptr Tokenizer state positioned before RDATA.
 * @note Rejects duplicate CNAME records and coexistence
 *       with any other resource record type.
 */
void parse_cname(ZoneParseContext *ctx, TrieNode *node, uint32_t ttl, char **saveptr);
//============================================================

#endif