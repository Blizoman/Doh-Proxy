#ifndef ZONE_RECORD_H
#define ZONE_RECORD_H

#include "zone_context.h"

void parse_zone_record(ZoneParseContext *ctx, char *token, bool has_owner_prefix);


#endif