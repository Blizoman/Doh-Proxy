#ifndef MESSAGE_H
#define MESSAGE_H

#include "server.h"

bool handle_message(ServerContext *ctx, ReplyTarget *target, const uint8_t *request, 
                    size_t request_len);

#endif