/* AI-ASSISTED: test helper drafted with an AI assistant. */

#define _GNU_SOURCE
#include "e2e_common.h"

#include <arpa/inet.h>
#include <errno.h>
#include <fcntl.h>
#include <poll.h>
#include <signal.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/socket.h>
#include <sys/wait.h>
#include <time.h>
#include <unistd.h>

#define MAX_TRACKED 64

static pid_t tracked[MAX_TRACKED];
static bool cleanup_registered = false;

static long now_ms(void) {
    struct timespec ts;
    clock_gettime(CLOCK_MONOTONIC, &ts);
    return (long)ts.tv_sec * 1000 + ts.tv_nsec / 1000000;
}

/* Safety net: a test that fails early must not leave a proxy running. */
static void kill_leftovers(void) {
    for (int i = 0; i < MAX_TRACKED; i++) {
        if (tracked[i] > 0) {
            kill(tracked[i], SIGKILL);
            waitpid(tracked[i], NULL, 0);
            tracked[i] = 0;
        }
    }
}

static void track(pid_t pid, bool add) {
    if (add && !cleanup_registered) {
        atexit(kill_leftovers);
        cleanup_registered = true;
    }
    for (int i = 0; i < MAX_TRACKED; i++) {
        if (add && tracked[i] == 0) {
            tracked[i] = pid;
            return;
        }
        if (!add && tracked[i] == pid) {
            tracked[i] = 0;
            return;
        }
    }
}

bool e2e_write_temp(const char *text, char *path) {
    strcpy(path, "/tmp/isa_e2e_XXXXXX");
    int fd = mkstemp(path);
    if (fd < 0) {
        return false;
    }
    size_t len = strlen(text);
    bool ok = write(fd, text, len) == (ssize_t)len;
    close(fd);
    return ok;
}

int e2e_free_port(void) {
    for (int attempt = 0; attempt < 50; attempt++) {
        int udp = socket(AF_INET, SOCK_DGRAM, 0);
        struct sockaddr_in addr = {.sin_family = AF_INET, .sin_addr.s_addr = htonl(INADDR_LOOPBACK)};
        socklen_t len = sizeof(addr);

        if (udp < 0 || bind(udp, (struct sockaddr *)&addr, sizeof(addr)) != 0 ||
            getsockname(udp, (struct sockaddr *)&addr, &len) != 0) {
            if (udp >= 0) {
                close(udp);
            }
            continue;
        }
        int port = ntohs(addr.sin_port);
        close(udp);

        /* the same port must also be free for TCP */
        int tcp = socket(AF_INET, SOCK_STREAM, 0);
        addr.sin_port = htons((uint16_t)port);
        int ok = tcp >= 0 && bind(tcp, (struct sockaddr *)&addr, sizeof(addr)) == 0;
        if (tcp >= 0) {
            close(tcp);
        }
        if (ok) {
            return port;
        }
    }
    return 0;
}

static void set_nonblocking(int fd) {
    fcntl(fd, F_SETFL, fcntl(fd, F_GETFL, 0) | O_NONBLOCK);
}

bool e2e_proxy_start(E2EProxy *proxy, const char *const args[]) {
    return e2e_spawn(proxy, "./isa-dnsproxy", args);
}

bool e2e_spawn(E2EProxy *proxy, const char *path, const char *const args[]) {
    memset(proxy, 0, sizeof(*proxy));
    proxy->out_fd = proxy->err_fd = -1;

    int out_pipe[2], err_pipe[2];
    if (pipe(out_pipe) != 0 || pipe(err_pipe) != 0) {
        return false;
    }

    const char *argv[64] = {path};
    size_t argc = 1;
    for (size_t i = 0; args[i] != NULL && argc < 62; i++) {
        argv[argc++] = args[i];
    }
    argv[argc] = NULL;

    pid_t pid = fork();
    if (pid < 0) {
        return false;
    }
    if (pid == 0) {
        dup2(out_pipe[1], STDOUT_FILENO);
        dup2(err_pipe[1], STDERR_FILENO);
        close(out_pipe[0]); close(out_pipe[1]);
        close(err_pipe[0]); close(err_pipe[1]);
        execv(path, (char *const *)argv);
        _exit(127);
    }

    close(out_pipe[1]);
    close(err_pipe[1]);
    proxy->pid = pid;
    proxy->out_fd = out_pipe[0];
    proxy->err_fd = err_pipe[0];
    set_nonblocking(proxy->out_fd);
    set_nonblocking(proxy->err_fd);
    track(pid, true);
    return true;
}

/* Read whatever is available on one pipe into its buffer. */
static void drain(int fd, char *buf, size_t *len) {
    if (fd < 0) {
        return;
    }
    for (;;) {
        ssize_t n = read(fd, buf + *len, E2E_TEXT_MAX - 1 - *len);
        if (n <= 0) {
            break;
        }
        *len += (size_t)n;
        buf[*len] = '\0';
    }
}

/* Wait up to timeout_ms for output on either pipe and collect it. */
static void pump(E2EProxy *proxy, int timeout_ms) {
    struct pollfd fds[2] = {{.fd = proxy->out_fd, .events = POLLIN},
                            {.fd = proxy->err_fd, .events = POLLIN}};
    poll(fds, 2, timeout_ms);
    drain(proxy->out_fd, proxy->out, &proxy->out_len);
    drain(proxy->err_fd, proxy->err, &proxy->err_len);
}

static void reap_if_exited(E2EProxy *proxy) {
    if (proxy->exited) {
        return;
    }
    int status;
    if (waitpid(proxy->pid, &status, WNOHANG) == proxy->pid) {
        proxy->exited = true;
        proxy->exit_code = WIFEXITED(status) ? WEXITSTATUS(status) : -WTERMSIG(status);
        track(proxy->pid, false);
    }
}

bool e2e_wait_for_text(E2EProxy *proxy, const char *needle, int timeout_ms) {
    long deadline = now_ms() + timeout_ms;

    do {
        pump(proxy, 50);
        if (strstr(proxy->err, needle) != NULL || strstr(proxy->out, needle) != NULL) {
            return true;
        }
        reap_if_exited(proxy);
        if (proxy->exited) {
            pump(proxy, 0);
            return strstr(proxy->err, needle) != NULL || strstr(proxy->out, needle) != NULL;
        }
    } while (now_ms() < deadline);
    return false;
}

bool e2e_wait_for_lines(E2EProxy *proxy, int lines, int timeout_ms) {
    long deadline = now_ms() + timeout_ms;

    do {
        pump(proxy, 50);
        int count = 0;
        for (size_t i = 0; i < proxy->out_len; i++) {
            count += proxy->out[i] == '\n';
        }
        if (count >= lines) {
            return true;
        }
        reap_if_exited(proxy);
        if (proxy->exited) {
            return false;
        }
    } while (now_ms() < deadline);
    return false;
}

bool e2e_wait_exit(E2EProxy *proxy, int timeout_ms, int *exit_code) {
    long deadline = now_ms() + timeout_ms;

    do {
        pump(proxy, 50);
        reap_if_exited(proxy);
        if (proxy->exited) {
            pump(proxy, 0);
            if (exit_code != NULL) {
                *exit_code = proxy->exit_code;
            }
            return true;
        }
    } while (now_ms() < deadline);
    return false;
}

void e2e_proxy_stop(E2EProxy *proxy) {
    if (proxy->pid > 0 && !proxy->exited) {
        kill(proxy->pid, SIGTERM);
        if (!e2e_wait_exit(proxy, 3000, NULL)) {
            kill(proxy->pid, SIGKILL);
            e2e_wait_exit(proxy, 1000, NULL);
        }
    }
    pump(proxy, 0);
    if (proxy->out_fd >= 0) {
        close(proxy->out_fd);
        proxy->out_fd = -1;
    }
    if (proxy->err_fd >= 0) {
        close(proxy->err_fd);
        proxy->err_fd = -1;
    }
}

ssize_t e2e_udp_query(int port, const uint8_t *request, size_t request_len,
                      uint8_t *response, size_t capacity, int timeout_ms) {
    int fd = socket(AF_INET, SOCK_DGRAM, 0);
    struct sockaddr_in addr = {.sin_family = AF_INET, .sin_port = htons((uint16_t)port),
                               .sin_addr.s_addr = htonl(INADDR_LOOPBACK)};
    ssize_t n = -1;

    if (fd >= 0 && sendto(fd, request, request_len, 0, (struct sockaddr *)&addr, sizeof(addr)) >= 0) {
        struct pollfd pfd = {.fd = fd, .events = POLLIN};
        if (poll(&pfd, 1, timeout_ms) > 0) {
            n = recv(fd, response, capacity, 0);
        }
    }
    if (fd >= 0) {
        close(fd);
    }
    return n;
}

static bool read_exact(int fd, uint8_t *buf, size_t want, int timeout_ms) {
    size_t got = 0;
    long deadline = now_ms() + timeout_ms;

    while (got < want) {
        long left = deadline - now_ms();
        struct pollfd pfd = {.fd = fd, .events = POLLIN};
        if (left <= 0 || poll(&pfd, 1, (int)left) <= 0) {
            return false;
        }
        ssize_t n = read(fd, buf + got, want - got);
        if (n <= 0) {
            return false;
        }
        got += (size_t)n;
    }
    return true;
}

ssize_t e2e_tcp_query(int port, const uint8_t *request, size_t request_len,
                      uint8_t *response, size_t capacity, int timeout_ms) {
    int fd = socket(AF_INET, SOCK_STREAM, 0);
    struct sockaddr_in addr = {.sin_family = AF_INET, .sin_port = htons((uint16_t)port),
                               .sin_addr.s_addr = htonl(INADDR_LOOPBACK)};
    ssize_t result = -1;

    if (fd < 0 || connect(fd, (struct sockaddr *)&addr, sizeof(addr)) != 0) {
        goto done;
    }
    uint8_t frame[2 + 65535];
    frame[0] = (uint8_t)(request_len >> 8);
    frame[1] = (uint8_t)(request_len & 0xFF);
    memcpy(frame + 2, request, request_len);
    if (write(fd, frame, request_len + 2) != (ssize_t)(request_len + 2)) {
        goto done;
    }
    uint8_t header[2];
    if (!read_exact(fd, header, 2, timeout_ms)) {
        goto done;
    }
    size_t len = (size_t)((header[0] << 8) | header[1]);
    if (len <= capacity && read_exact(fd, response, len, timeout_ms)) {
        result = (ssize_t)len;
    }
done:
    if (fd >= 0) {
        close(fd);
    }
    return result;
}
