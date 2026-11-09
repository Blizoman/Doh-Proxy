/**
 * @file        signals.h
 * @brief       Server signal handling interface
 * @author      Andrej Bližnák (xblizna00)
 * @date        9.11.2026
 * @details     Declares the shutdown flag and signal
 *              handler initialization function.
 */
#ifndef SIGNALS_H
#define SIGNALS_H
//============================================================
#define _POSIX_C_SOURCE 200809L // intellisens problem 
//============================================================
#include <signal.h>
#include <string.h>
//============================================================
extern volatile sig_atomic_t stop_requested;
//============================================================
/**
 * @brief Install server signal handlers.
 *
 * Handles SIGINT and SIGTERM for graceful shutdown
 * and ignores SIGPIPE from disconnected clients.
 *
 * @return 0 on success, -1 on failure.
 */
int install_signal_handlers(void);

#endif