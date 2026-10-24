#include "forwarding.h"


Forwarder *forward_create(const Config *config, int epoll_fd, size_t max_pending) {
    if (epoll_fd < 0 || max_pending == 0 || config == NULL) {
        return NULL;
    }

    Forwarder *forwarder = calloc(1, sizeof(Forwarder));
    if (forwarder == NULL) {
        return NULL;
    }

    PendingRequest *requests = calloc(max_pending, sizeof(PendingRequest));
    if (requests == NULL) {
        free(forwarder);
        return NULL;
    }

    forwarder->config = config;
    forwarder->epoll_fd = epoll_fd;
    forwarder->max_pending = max_pending;
    forwarder->pending = requests;
    forwarder->count = 0;

    fprintf(stderr, "max outstanding upstream requests: %zu\n", max_pending);

    return forwarder;
}

static PendingRequest *forward_find_slot(Forwarder *forwarder) {
    PendingRequest *slot = NULL;
    for (size_t idx = 0; idx < forwarder->max_pending; idx++) {
        if (!forwarder->pending[idx].active) {
            slot = &forwarder->pending[idx];
            break;
        }
    }
    return slot;
}

static bool forward_register_pipe(Forwarder *forwarder, PendingRequest *slot) {
    int flags = fcntl(slot->pipe_fd, F_GETFL, 0);
    if (flags == -1) {
        
        return false;
    }
    if (fcntl(slot->pipe_fd, F_SETFL, flags | O_NONBLOCK) == -1) {
        return false;
    }
    slot->tag.kind = TAG_FORWARD;

    struct epoll_event event = {
        .events = EPOLLIN | EPOLLHUP | EPOLLERR,
        .data.ptr = &slot->tag
    };
    if (epoll_ctl(forwarder->epoll_fd, EPOLL_CTL_ADD, slot->pipe_fd, &event) == -1) {
        perror("epoll_ctl");
        return false;
    }
    return true;
}

static bool write_all(int write_fd, uint8_t *response, size_t response_len) {
    size_t written = 0;

    while (written != response_len) {
        ssize_t cur_load = write(write_fd, response + written, response_len - written);
        
        if (cur_load > 0) {
            written += cur_load;
        }
        else if (cur_load == -1 && errno == EINTR) { // SIGNAL interrupotion
            continue;
        }
        else {
            return false;
        }
    }

    return true;
}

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
    // Header load
    if (!write_all(write_fd, header, sizeof(header))) {
        close(write_fd);
        _exit(1);
    }
    // Response load
    if (!write_all(write_fd, response, response_len)){
        close(write_fd);
        _exit(1);
    }
                                        
    close(write_fd);
    _exit(0);
}

bool forwarder_start(Forwarder *forwarder, const uint8_t *request, size_t request_len, const ReplyTarget *target) {
    if (forwarder == NULL || request == NULL || target == NULL) {
        return false;
    }
    if (forwarder->max_pending <= forwarder->count) {
        return false;
    }
    if (request_len < 12 || request_len > 65535) {
        return false;
    }

    PendingRequest *slot = forward_find_slot(forwarder);
    if (slot == NULL) {
        return false;
    }
    // when slot is re-used, need to be empty
    slot->header_got = 0; 
    slot->response = NULL;
    slot->response_len = 0;
    slot->received = 0;

    slot->request = malloc(request_len);
    if (slot->request == NULL) {
        return false;
    }
    slot->request_len = request_len;
    memcpy(slot->request, request, request_len);

    int pipefd[2];
    if (pipe(pipefd) == -1){
        perror("pipe");
        free(slot->request);
        slot->request = NULL;
        return false;
    }

    pid_t pid = fork();

    if (pid == -1) {
        perror("fork");
        close(pipefd[0]);
        close(pipefd[1]);
        free(slot->request);
        slot->request = NULL;
        return false;
    }
    else if (pid == 0) {
        for (int fd = 3; fd < 1024; fd++) {
            if (fd != pipefd[1]) {
                close(fd);
            }
        }
        signal(SIGINT, SIG_DFL);
        signal(SIGTERM, SIG_DFL);

        forward_child_run(forwarder->config, slot->request, slot->request_len, pipefd[1]);
        _exit(1);
    }
    else {
        close(pipefd[1]);
        slot->pid = pid;
        slot->pipe_fd = pipefd[0];
        slot->target = *target;

        if (!forward_register_pipe(forwarder, slot)) {
            close(slot->pipe_fd);
            kill(pid, SIGKILL);

            while (waitpid(pid, NULL, 0) == -1 && errno == EINTR) {
                // Retry interrupted wait
            }

            free(slot->request);
            slot->request = NULL;

            return false;
        }
        
    }
    slot->active = true;
    forwarder->count++;
    return true;
}



static void forward_finish(Forwarder *forwarder, PendingRequest *slot, bool success) {
    epoll_ctl(forwarder->epoll_fd, EPOLL_CTL_DEL, slot->pipe_fd, NULL);
    close(slot->pipe_fd);
    slot->pipe_fd = -1;
    
    // Send DNS response 
    if (!success) { // Build and send SERVFAIL
        dns_send_servfail(&slot->target, slot->request, slot->request_len);
    }
    else {          // Send DoH response
        reply_send(&slot->target, slot->response, slot->response_len);
        DNSQuery query;
        if (dns_validate_query(slot->request, slot->request_len, &query) == DNS_VALID) {
            log_message(&slot->target, &query, VERDICT_FORWARDED, slot->response[3] & 0x0F);
        }
    }

    kill(slot->pid, SIGKILL);

    while (waitpid(slot->pid, NULL, 0) == -1 && errno == EINTR) {
        // Retry interrupted wait
    }
    slot->pid = 0;

    free(slot->request);
    free(slot->response);

    slot->request = NULL;
    slot->response = NULL;
    slot->active = false;
    forwarder->count--;
}

void forwarder_on_event(Forwarder *forwarder, EpollTag *tag, uint32_t events) {
    if (forwarder == NULL || tag == NULL || events == 0) {
        return; //TODO: err
    }

    PendingRequest *slot = (PendingRequest *)tag;
    if (!slot->active) {
        return;
    }

    while (slot->header_got < sizeof(slot->header)){
        ssize_t cur_load = read(slot->pipe_fd, slot->header + slot->header_got, sizeof(slot->header) - slot->header_got);
        if (cur_load > 0){
            slot->header_got+=(size_t)cur_load;
        }
        else if(cur_load == -1 && errno == EINTR) {
            continue;
        }
        else if(cur_load == -1 && errno == EAGAIN) {
            return;
        }
        else {
            forward_finish(forwarder, slot, false);
            return;
        }
    }

    if (slot->response == NULL) {
        slot->response_len = ((size_t)slot->header[0] << 8 | slot->header[1]);
        
        if (slot->response_len < 12) {
            forward_finish(forwarder, slot, false);
            return;
        }
        slot->response = malloc(slot->response_len);
        if (slot->response == NULL) {
            forward_finish(forwarder, slot, false);
            return; 
        }
    }

    while (slot->received < slot->response_len) {
        ssize_t cur_load = read(slot->pipe_fd, slot->response + slot->received, slot->response_len - slot->received);
        if (cur_load > 0){
            slot->received += (size_t)cur_load;
        }
        else if(cur_load == -1 && errno == EINTR) {
            continue;
        }
        else if(cur_load == -1 && errno == EAGAIN) {
            return;
        }
        else {
            forward_finish(forwarder, slot, false);
            return;
        }
    }
    forward_finish(forwarder, slot, true);
}

// TODO: timeouts ? 
//int forwarder_timeout_ms(Forwarder *forwarder);

//void forwarder_expire(Forwarder *forwarder);

void forwarder_shutdown(Forwarder *forwarder) {
    if (forwarder != NULL) {
        for (size_t idx = 0; idx < forwarder->max_pending; idx++) {
            PendingRequest *slot = &forwarder->pending[idx];
    
            if (slot->active) {
                forward_finish(forwarder, slot, false);
            }
        }  
    }
}

void forwarder_destroy(Forwarder *forwarder) {
    if (forwarder != NULL) {
        forwarder_shutdown(forwarder);
        free(forwarder->pending);
        free(forwarder);
    }
}
