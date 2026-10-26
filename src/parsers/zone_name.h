/**
 * @file        zone_name.h
 * @brief       DNS zone name handling interface
 * @author      Andrej Bližnák (xblizna00)
 * @date        25.10.2026
 * @details     Declares functions for initializing zone origins,
 *              resolving relative names, and checking zone membership.
 */
#ifndef ZONE_NAME_H
#define ZONE_NAME_H
//============================================================
#include "zone_context.h"
//============================================================
/**
 * @brief Initialize the origin of a DNS zone.
 * @param ctx Zone parsing context to initialize.
 * @param name Absolute DNS name used as the zone origin.
 * @note Terminates the process on invalid input or allocation failure.
 */
void set_zone_origin(ZoneParseContext *ctx, const char *name);
//============================================================
/**
 * @brief Resolve a DNS name against the current zone origin.
 * @param name Relative or absolute DNS name, or "@".
 * @param origin Absolute zone origin.
 * @return Newly allocated absolute lowercase name, or NULL on failure.
 * @note The caller owns the returned string and must eventually free it.
 */
char *resolve_name(char *name, char *origin);
//============================================================
/**
 * @brief Check whether a DNS name belongs to a zone.
 * @param name_labels Reversed DNS name labels.
 * @param name_count Number of name labels.
 * @param origin_labels Reversed zone origin labels.
 * @param origin_count Number of origin labels.
 * @return True if the name is the apex or a descendant of the zone.
 * @note Labels must already be normalized to lowercase.
 */
bool is_name_in_zone(char **name_labels, size_t name_count, 
                     char **origin_labels, size_t origin_count);
//============================================================

#endif