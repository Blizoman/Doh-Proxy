#ifndef SIGNALS_H
#define SIGNALS_H

#define _POSIX_C_SOURCE 200809L // intellisens problem 

#include <signal.h>
#include <string.h>

extern volatile sig_atomic_t stop_requested;

int install_signal_handlers(void);

#endif