#ifndef ZONE_RECORD_H
#define ZONE_RECORD_H

#include <strings.h>

#include "zone_context.h"
#include "zone_rdata.h"
#include "zone_list.h"
#include "zone_name.h"
#include "helpers.h"

void parse_zone_record(ZoneParseContext *ctx, char *token, bool has_owner_prefix, char** saveptr);


#endif