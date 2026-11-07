/* AI-ASSISTED: test helper drafted with an AI assistant. */

/**
 * @file e2e_common.h
 * @brief Helpers for end-to-end tests: they start the real ./isa-dnsproxy as a
 *        child process, capture its stdout (query log) and stderr, and talk to it
 *        over UDP/TCP.
 *
 * The tests wait for EVENTS (a line on stderr, the process exit), never for a fixed time.
 */
#ifndef E2E_COMMON_H
#define E2E_COMMON_H

#include <stdbool.h>
#include <stddef.h>
#include <stdint.h>
#include <sys/types.h>

#define E2E_TEXT_MAX 32768

typedef struct {
    pid_t pid;
    int out_fd;                 /**< read end of the child's stdout (query log) */
    int err_fd;                 /**< read end of the child's stderr */
    char out[E2E_TEXT_MAX];     /**< everything the proxy wrote to stdout so far */
    char err[E2E_TEXT_MAX];     /**< everything the proxy wrote to stderr so far */
    size_t out_len;
    size_t err_len;
    bool exited;
    int exit_code;              /**< exit status, or -signal if killed by a signal */
} E2EProxy;

/** Write @p text into a new temporary file; its path (at least 64 bytes) is stored in @p path. */
bool e2e_write_temp(const char *text, char *path);

/** Find a port that is free for both UDP and TCP on 127.0.0.1 (0 on failure). */
int e2e_free_port(void);

/**
 * Start any program (e.g. build/mock_upstream) the same way; stdout and stderr are captured.
 * @param path executable, @param args NULL-terminated list WITHOUT argv[0].
 */
bool e2e_spawn(E2EProxy *proxy, const char *path, const char *const args[]);

/**
 * Start ./isa-dnsproxy with the given arguments (NULL-terminated list, without argv[0]).
 * @return true if the process was created.
 */
bool e2e_proxy_start(E2EProxy *proxy, const char *const args[]);

/** Wait until @p needle appears in stderr or stdout. @return false on timeout or early exit. */
bool e2e_wait_for_text(E2EProxy *proxy, const char *needle, int timeout_ms);

/** Wait until stdout holds at least @p lines complete lines. @return false on timeout or early exit. */
bool e2e_wait_for_lines(E2EProxy *proxy, int lines, int timeout_ms);

/** Wait until the proxy exits on its own. @return false on timeout; *exit_code as in E2EProxy. */
bool e2e_wait_exit(E2EProxy *proxy, int timeout_ms, int *exit_code);

/** Send SIGTERM (SIGKILL after 3 s), collect the remaining output, close the pipes. */
void e2e_proxy_stop(E2EProxy *proxy);

/** Send one UDP datagram to 127.0.0.1:port and wait for the answer. @return its length, -1 on timeout. */
ssize_t e2e_udp_query(int port, const uint8_t *request, size_t request_len,
                      uint8_t *response, size_t capacity, int timeout_ms);

/** Send one length-prefixed TCP message and read one answer. @return its length, -1 on error/timeout. */
ssize_t e2e_tcp_query(int port, const uint8_t *request, size_t request_len,
                      uint8_t *response, size_t capacity, int timeout_ms);

#endif
