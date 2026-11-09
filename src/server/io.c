/**
 * @file        io.c
 * @brief       Non-blocking I/O helper implementation
 * @author      Andrej Bližnák (xblizna00)
 * @date        9.11.2026
 * @details     Provides read by blocks handling and
 *              monotonic time measurement.
 */
#include "io.h"

ReadResult read_fill(int fd, uint8_t *buffer, size_t wanted, size_t *received) {
    //- Input validation
    if (buffer == NULL || received == NULL || *received > wanted) {
        return READ_ERROR;
    }
    //- Still wants to read ?
    while (*received < wanted) {
        //- Buff + received = last position, wanted - received = remaining bytes to read
        ssize_t bytes_read = read(fd, buffer + *received, wanted - *received);
        
        //- Add-up read bytes and continue 
        if (bytes_read > 0) {
            *received += (size_t)bytes_read;
            continue;
        }
        //- Other side closed the conneciton
        else if (bytes_read == 0) {
            return READ_EOF;
        }
        //- Interrupted by signal -> try again
        else if (bytes_read == -1 && errno == EINTR) {
            continue;
        }
        //- No data, return to epoll
        else if (bytes_read == -1 && errno == EAGAIN) {
            return READ_AGAIN;
        }
        else {
            return READ_ERROR;
        }
    }
    return READ_DONE;
}
//============================================================

uint64_t monotonic_time_ms(void) { // reused from IPK project
    struct timespec ts;
    if (clock_gettime(CLOCK_MONOTONIC, &ts) != 0) {
        return 0;
    }
    //- Seconds to mili-seconds and nano-seconds to mili-seconds
    return (uint64_t)ts.tv_sec * 1000ULL + (uint64_t)ts.tv_nsec / 1000000ULL;
}