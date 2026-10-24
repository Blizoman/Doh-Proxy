#ifndef IO_H
#define IO_H

#include <stddef.h>
#include <stdint.h>
#include <sys/types.h>
#include <errno.h>
#include <unistd.h>
#include <time.h>



typedef enum {
    READ_DONE,
    READ_AGAIN,
    READ_EOF,
    READ_ERROR
} ReadResult;

ReadResult read_fill(int fd, uint8_t *buffer, size_t wanted, size_t *received);

uint64_t monotonic_time_ms(void);

#endif