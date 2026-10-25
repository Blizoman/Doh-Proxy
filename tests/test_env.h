/* AI-ASSISTED: test helper drafted with an AI assistant. */

/**
 * @file test_env.h
 * @brief A tiny in-process proxy environment for unit tests: zone files and a blocklist are written
 *        from C strings, loaded the same way as at start-up, and queries go through process_message().
 *
 * Keeping the zone text inside the test makes the scenario and its expectation readable together.
 * Only VALID input may be loaded this way: a zone error calls exit() (see test_e2e_zone_errors.c).
 */
#ifndef TEST_ENV_H
#define TEST_ENV_H

#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <unistd.h>

#include "block_list.h"
#include "process.h"
#include "server.h"
#include "test_dns_view.h"
#include "test_util.h"
#include "zone_list.h"

typedef struct {
    ServerContext ctx;
    uint8_t request[1024];
    uint8_t response[65535];
    TvView view;                /**< the last READY response, parsed */
    ProcessResult last;
} TzEnv;

/** Write @p text to a temporary file; the path is stored in @p path (size >= 64). */
static inline bool tz_write_temp(const char *text, char *path) {
    strcpy(path, "/tmp/isa_test_XXXXXX");
    int fd = mkstemp(path);
    if (fd < 0) {
        return false;
    }
    size_t len = strlen(text);
    bool ok = write(fd, text, len) == (ssize_t)len;
    close(fd);
    return ok;
}

/**
 * Create the environment. @p zones are the texts of zone files (loaded in the given order),
 * @p blocklist is the text of one blocklist or NULL.
 */
static inline void tz_init(TzEnv *e, const char *const *zones, size_t zone_count, const char *blocklist) {
    char path[64];

    memset(e, 0, sizeof(*e));
    e->ctx.zone_root = createNode();
    e->ctx.block_root = createNode();
    for (size_t i = 0; i < zone_count; i++) {
        tz_write_temp(zones[i], path);
        load_zonelist(e->ctx.zone_root, path);
        unlink(path);
    }
    if (blocklist != NULL) {
        tz_write_temp(blocklist, path);
        load_blocklist(e->ctx.block_root, path);
        unlink(path);
    }
}

/** Convenience: one zone, no blocklist. */
static inline void tz_init1(TzEnv *e, const char *zone) {
    tz_init(e, &zone, 1, NULL);
}

static inline void tz_free(TzEnv *e) {
    freeNode(e->ctx.zone_root);
    freeNode(e->ctx.block_root);
}

/** Query name/type; if the proxy answers itself, the response is parsed into e->view. */
static inline ProcessResult tz_ask(TzEnv *e, const char *name, uint16_t qtype) {
    size_t len = tu_query(e->request, name, qtype);

    e->last = process_message(&e->ctx, e->request, len, e->response, sizeof(e->response));
    if (e->last.status == PROCESS_READY) {
        tv_parse(e->response, e->last.response_len, &e->view);
    }
    return e->last;
}

/** TTL of the first answer record of the given type, or -1 if there is none. */
static inline long tz_answer_ttl(const TzEnv *e, uint16_t type) {
    for (size_t i = 0; i < e->view.an_count; i++) {
        if (e->view.an[i].type == type) {
            return (long)e->view.an[i].ttl;
        }
    }
    return -1;
}

#endif
