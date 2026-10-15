#ifndef ZONE_NAME_H
#define ZONE_NAME_H

#include "zone_context.h"

void set_zone_origin(ZoneParseContext *ctx, const char *name);

bool is_name_in_zone(char **name_labels, size_t name_count, char **origin_labels, size_t origin_count);

char *resolve_name(char *name, char *origin);
#endif