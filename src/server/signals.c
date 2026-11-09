/**
 * @file        signals.c
 * @brief       Server signal handling implementation
 * @author      Andrej Bližnák (xblizna00)
 * @date        9.11.2026
 * @details     Handles termination signals and ignores SIGPIPE
 *              to prevent unexpected server termination.
 */
#include "signals.h" // stolen from IPK - Reliable data protocol (project) :d 

volatile sig_atomic_t stop_requested = 0;
//============================================================

void handle_signal(int signum) {
    (void)signum;
    stop_requested = 1;
}
//============================================================

int install_signal_handlers(void) {
    struct sigaction action;
    memset(&action, 0, sizeof(action));
    action.sa_handler = handle_signal;

    struct sigaction ignore = {0};
    ignore.sa_handler = SIG_IGN;
    sigemptyset(&ignore.sa_mask);

    if (sigemptyset(&action.sa_mask) != 0) {
        return -1;
    }

    if (sigaction(SIGINT, &action, NULL) != 0) {
        return -1;
    }

    if (sigaction(SIGTERM, &action, NULL) != 0) {
        return -1;
    }

    if (sigaction(SIGPIPE, &ignore, NULL) != 0) {
        return -1;
    }

    return 0;
}