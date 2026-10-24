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