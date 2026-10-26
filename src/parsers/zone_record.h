/**
 * @file        zone_record.h
 * @brief       DNS zone resource record parsing interface
 * @author      Andrej Bližnák (xblizna00)
 * @date        26.10.2026
 * @details     Declares the interface for parsing DNS zone records,
 *              resolving record owners, validating record headers,
 *              and storing resource records in the zone trie.
 */
#ifndef ZONE_RECORD_H
#define ZONE_RECORD_H

#include <strings.h>
//============================================================
#include "zone_context.h"
#include "zone_rdata.h"
#include "zone_list.h"
#include "zone_name.h"
#include "helpers.h"
//============================================================
/**
 * @brief Parse and store a DNS zone resource record.
 *
 * Resolves the record owner, validates its zone membership,
 * determines the effective TTL and record type, and dispatches
 * the RDATA to the corresponding parser.
 *
 * @param ctx Current zone parsing context.
 * @param token First token of the record line.
 * @param has_owner_prefix Whether an explicit owner is present.
 * @param saveptr Tokenizer state for the current line.
 * @note Terminates the process with EX_CONFIG on invalid records.
 */
void parse_zone_record(ZoneParseContext *ctx, char *token, 
                       bool has_owner_prefix, char** saveptr);
//============================================================

#endif