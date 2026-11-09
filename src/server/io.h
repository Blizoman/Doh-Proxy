/**
 * @file        io.h
 * @brief       Non-blocking I/O helper interface
 * @author      Andrej Bližnák (xblizna00)
 * @date        9.11.2026
 * @details     Defines read results and helper functions
 *              for reading data and measuring elapsed time.
 */
#ifndef IO_H
#define IO_H
//============================================================
#include <stddef.h>
#include <stdint.h>
#include <sys/types.h>
#include <errno.h>
#include <unistd.h>
#include <time.h>
//============================================================
typedef enum {
    READ_DONE, //- All requested bytes received
    READ_AGAIN,//- Wait for another epoll event
    READ_EOF,  //- Other side closed the connection
    READ_ERROR //- Read failed
} ReadResult;
//============================================================
/**
 * @brief Read a fixed number of bytes from a descriptor.
 *
 * @param fd File descriptor to read from.
 * @param buffer Destination buffer.
 * @param wanted Total number of bytes required.
 * @param received Number of bytes already received.
 * @return Read status indicating completion or failure.
 */
ReadResult read_fill(int fd, uint8_t *buffer, size_t wanted, size_t *received);
//============================================================
/**
 * @brief Get monotonic time in milliseconds.
 *
 * Uses CLOCK_MONOTONIC to measure elapsed time
 *
 * @return Monotonic time in mili-seconds or 0 on error.
 */
uint64_t monotonic_time_ms(void);

#endif