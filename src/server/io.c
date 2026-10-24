#include "io.h"

ReadResult read_fill(int fd, uint8_t *buffer, size_t wanted, size_t *received) {
    if (buffer == NULL || received == NULL || *received > wanted) {
        return READ_ERROR;
    }

    while (*received < wanted) {
        ssize_t bytes_read = read(fd, buffer + *received, wanted - *received);

        if (bytes_read > 0) {
            *received += (size_t)bytes_read;
            continue;
        }
        else if (bytes_read == 0) {
            return READ_EOF;
        }
        else if (bytes_read == -1 && errno == EINTR) {
            continue;
        }
        else if (bytes_read == -1 && errno == EAGAIN) {
            return READ_AGAIN;
        }
        else {
            return READ_ERROR;
        }
    }
    return READ_DONE;
}

uint64_t monotonic_time_ms(void) { // reused from IPK project
    struct timespec ts;
    if (clock_gettime(CLOCK_MONOTONIC, &ts) != 0) {
        return 0;
    }

    return (uint64_t)ts.tv_sec * 1000ULL + (uint64_t)ts.tv_nsec / 1000000ULL;
}