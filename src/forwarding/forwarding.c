#include "forwarding.h"

static void forward_child_run(const Config *config, const uint8_t *request, size_t request_len, int write_fd) {

    uint8_t response[65535];
    size_t response_len = 0;

    bool call = doh_query(config, request, request_len, response, sizeof(response), &response_len);

    if (!call) {
        close(write_fd);
        _exit(1);
    }

    uint8_t header[2];
    header[0] = (uint8_t)(response_len >> 8);
    header[1] = (uint8_t)(response_len & 0xFF);

    if (write(write_fd, header, 2) < 0) {
        _exit(1);
    }

    if (write(write_fd, response, response_len) < 0){
        _exit(1);
    }
                                            //TODO: tu bude treba cyklus lebo moze sa stat ze write response nezapise 
                                            // celu response_len naraz
    // TODO 5: Close write_fd and exit child
    close(write_fd);
    _exit(0);
}

int tester(void) {
    int pipefd[2];
    
    if (pipe(pipefd) == -1) {
        perror("pipe");
        return;
    }

    pid_t pid = fork();
    if (pid == -1) {
        perror("fork");
        close(pipefd[0]);
        close(pipefd[1]);
        return;
    }

    if (pid == 0) {
        // TODO: child

        close(pipefd[0]);
        const char *message = "Hello from child!";
        size_t length = strlen(message);

        ssize_t written = write(pipefd[1], message, length);

        if (written < 0) {
            _exit(1);
        }

        close(pipefd[1]);
        _exit(0);

    }
    else {
        // TODO: parent

        close(pipefd[1]);
        char buffer[64];

        ssize_t received = read(pipefd[0], buffer, sizeof(buffer) - 1);

        if (received > 0) {
            buffer[received] = '\0';
            printf("Parent received: %s\n", buffer);
        }

        close(pipefd[0]);
        waitpid(pid, NULL, 0);
    }
}