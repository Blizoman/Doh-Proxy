/**
 * @file        message.h
 * @brief       DNS message handling interface
 * @author      Andrej Bližnák (xblizna00)
 * @date        9.11.2026
 */
#ifndef MESSAGE_H
#define MESSAGE_H
//============================================================
#include "server.h"
//============================================================
/**
 * @brief Handle one received DNS message.
 *
 * Processes the query and sends a response or
 * start forwarding or logs a dropped message.
 *
 * @param ctx Server context.
 * @param target Client reply destination.
 * @param request Received DNS message.
 * @param request_len Message length.
 * @return False for dropped messages, true otherwise.
 */
bool handle_message(ServerContext *ctx, ReplyTarget *target, const uint8_t *request, 
                    size_t request_len);

#endif