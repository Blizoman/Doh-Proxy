/**
 * @file        forwarding.c
 * @brief       Asynchronous DNS forwarding implementation
 * @author      Andrej Bližnák (xblizna00)
 * @date        8.11.2026
 * @details     Manages concurrent DoH requests using child
 *              processes, pipes and epoll.
 */
#include "forwarding.h"

Forwarder *forward_create(const Config *config, int epoll_fd, size_t max_pending) {
    //- Input valdiation
    if (epoll_fd < 0 || max_pending == 0 || config == NULL) {
        return NULL;
    }
    //- Initialize Forwarded (calloc sets all to 0)
    Forwarder *forwarder = calloc(1, sizeof(Forwarder));
    if (forwarder == NULL) {
        return NULL;
    }
    //- Initialize Slots (by default, all slots are inactive)
    PendingRequest *requests = calloc(max_pending, sizeof(PendingRequest));
    if (requests == NULL) {
        free(forwarder);
        return NULL;
    }
    //- Save configuration, epoll descriptor,...
    forwarder->config = config;
    forwarder->epoll_fd = epoll_fd;
    forwarder->max_pending = max_pending;
    forwarder->pending = requests;
    forwarder->count = 0;

    fprintf(stderr, "max outstanding upstream requests: %zu\n", max_pending);

    return forwarder;
}
//============================================================
/**
 * @brief Find an available slot for an upstream request.
 *
 * Searches the pending request array for an inactive slot.
 *
 * @param forwarder Forwarder context.
 * @return Pointer to a free slot, or NULL if none exists.
 */
static PendingRequest *forward_find_slot(Forwarder *forwarder) {
    //- Find the first inactive pending request slot
    PendingRequest *slot = NULL;
    for (size_t idx = 0; idx < forwarder->max_pending; idx++) {
        if (!forwarder->pending[idx].active) {
            slot = &forwarder->pending[idx];
            break;
        }
    }
    return slot;
}
//============================================================
/**
 * @brief Register a child pipe with the epoll instance.
 *
 * Sets the pipe to non-blocking mode and monitors
 * incoming data, hangups and errors.
 *
 * @param forwarder Forwarder context.
 * @param slot Pending request containing the pipe.
 * @return True on success, false on failure.
 */
static bool forward_register_pipe(Forwarder *forwarder, PendingRequest *slot) {
    //- Gets actual flags of fd
    int flags = fcntl(slot->pipe_fd, F_GETFL, 0);
    if (flags == -1) {
        return false;
    }

    //- Adds nonblock - so parent wont be blocked by one child
    if (fcntl(slot->pipe_fd, F_SETFL, flags | O_NONBLOCK) == -1) {
        return false;
    }
    slot->tag.kind = TAG_FORWARD; //- To forward tag

    //- Set epoll events -> 
    //- (|EPOLLIN=read pipe data|) (|EPOLLHUP=other side is closed|) (|EPOLLERR=err|)
    struct epoll_event event = {
        .events = EPOLLIN | EPOLLHUP | EPOLLERR,
        .data.ptr = &slot->tag
    };

    //- Addd reading-end of pipe to epoll
    if (epoll_ctl(forwarder->epoll_fd, EPOLL_CTL_ADD, slot->pipe_fd, &event) == -1) {
        perror("epoll_ctl");
        return false;
    }
    return true;
}
//============================================================
/**
 * @brief Write all requested bytes to a file descriptor.
 *
 * Handles partial writes and retries interrupted writes.
 *
 * @param write_fd Destination file descriptor.
 * @param response Data to write.
 * @param response_len Number of bytes to write.
 * @return True if all bytes were written, false otherwise.
 */
static bool write_all(int write_fd, uint8_t *response, size_t response_len) {
    //- Child2Parent
    size_t written = 0;

    while (written != response_len) {
        //- Already written bytes
        ssize_t cur_load = write(write_fd, response + written, response_len - written);
        //- Write can write-out 400B in 4sequences, each by 100B (example values)
        if (cur_load > 0) {
            written += cur_load;
        }
        //- SIGNAL interrupotion -> repeat the write-out
        else if (cur_load == -1 && errno == EINTR) { 
            continue;
        }
        else {
            return false;
        }
    }
    return true;
}
//============================================================
/**
 * @brief Execute a DoH request in a child process.
 *
 * Sends the DNS query upstream and writes the response
 * length and data to the parent through a pipe.
 * Terminates the child process after completion.
 *
 * @param config Proxy configuration.
 * @param request Original DNS query.
 * @param request_len Query length.
 * @param write_fd Pipe descriptor used for writing.
 */
static void forward_child_run(const Config *config, const uint8_t *request, size_t request_len, int write_fd) {
    //- Buffer for DNS response
    uint8_t response[65535];
    size_t response_len = 0;

    //- Created blocking DoH request, if fails ->  close pipe and exit... otherwise create 2B header
    bool call = doh_query(config, request, request_len, response, sizeof(response), &response_len);
    if (!call) {
        close(write_fd);
        _exit(1);
    }
    //- 2B header
    uint8_t header[2];                    
    header[0] = (uint8_t)(response_len >> 8);  //- Upper 8 bits
    header[1] = (uint8_t)(response_len & 0xFF);//- Lower 8 bits

    //- Header load
    if (!write_all(write_fd, header, sizeof(header))) {
        close(write_fd);
        _exit(1);
    }
    //- Response load
    if (!write_all(write_fd, response, response_len)){
        close(write_fd);
        _exit(1);
    }
                                        
    close(write_fd);
    _exit(0);
}
//============================================================

bool forwarder_start(Forwarder *forwarder, const uint8_t *request, size_t request_len, const ReplyTarget *target) {
    //- Input validation
    if (forwarder == NULL || request == NULL || target == NULL) {
        return false;
    }
    if (forwarder->max_pending <= forwarder->count) {
        return false;
    }
    if (request_len < 12 || request_len > 65535) {
        return false;
    }

    //- Find awailable slot (not active)
    PendingRequest *slot = forward_find_slot(forwarder);
    if (slot == NULL) {
        return false;
    }
    //- Reset reused slot state
    slot->header_got = 0; 
    slot->response = NULL;
    slot->response_len = 0;
    slot->received = 0;

    //- Keep a private copy of the original DNS request
    slot->request = malloc(request_len);
    if (slot->request == NULL) {
        return false;
    }
    slot->request_len = request_len;
    memcpy(slot->request, request, request_len);

    //-*-*-*-*-*-*-*-*-*-*-*-*-*-*-*-*-*-*-*-*-*-*-*-*-*-*-*-*-*
    //- Create a pipe for child-to-parent DNS response transfer
    int pipefd[2];
    if (pipe(pipefd) == -1){
        perror("pipe");
        free(slot->request);
        slot->request = NULL;
        return false;
    }
    //- Create child process
    pid_t pid = fork();

    //- (|PID = -1|=>FAIL) (|PID = 0|=>CHILD) (|PID > 0|=>PARENT)
    //- FORK FAILED (1)
    if (pid == -1) {
        perror("fork");
        close(pipefd[0]);
        close(pipefd[1]);
        free(slot->request);
        slot->request = NULL;
        return false;
    }
    //- CHILD BRANCH (2)
    else if (pid == 0) {
        //- Child close file descriptors except the write pipe
        for (int fd = 3; fd < 1024; fd++) {
            if (fd != pipefd[1]) {
                close(fd);
            }
        }
        //- Restore default termination signal handler
        signal(SIGINT, SIG_DFL);
        signal(SIGTERM, SIG_DFL);
        //- Do DoH and Write-out to pipe
        forward_child_run(forwarder->config, slot->request, slot->request_len, pipefd[1]);
        _exit(1);
    }
    //- PARENT BRANCH (3)
    else {
        //- Parent needs to read -> close write-out end of the pipe
        close(pipefd[1]);
        slot->pid = pid;   //- PID of child, so latter it can be picked-up by waitpid()
        slot->pipe_fd = pipefd[0]; //- read-out end of the pipe
        slot->target = *target;    //- copy of a response target

        //- Register the read pipe with epoll for asynchronous completion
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
    //- After succesful request set-up
    slot->active = true; 
    forwarder->count++;
    return true;
}
//============================================================
/**
 * @brief Complete a pending upstream request.
 *
 * Sends the upstream response or SERVFAIL to the client,
 * logs the result and releases the child process
 * and allocated request resources.
 *
 * @param forwarder Forwarder context.
 * @param slot Pending request to finish.
 * @param success Whether the upstream request succeeded.
 */
static void forward_finish(Forwarder *forwarder, PendingRequest *slot, bool success) {
    //- Remove completed request pipe from epoll and close it
    epoll_ctl(forwarder->epoll_fd, EPOLL_CTL_DEL, slot->pipe_fd, NULL);
    close(slot->pipe_fd);
    slot->pipe_fd = -1;
    
    //- Send upstream response or SERVFAIL and log the result
    if (!success) { //- Build and send SERVFAIL
        dns_send_servfail(&slot->target, slot->request, slot->request_len);
    }
    else {          //- Send DoH response
        reply_send(&slot->target, slot->response, slot->response_len);
        DNSQuery query;
        if (dns_validate_query(slot->request, slot->request_len, &query) == DNS_VALID) {
            log_message(&slot->target, &query, VERDICT_FORWARDED, slot->response[3] & 0x0F);
        }
    }

    //- Send a kill-signal to child
    kill(slot->pid, SIGKILL);
    //- Wait for child end, no zombie process
    while (waitpid(slot->pid, NULL, 0) == -1 && errno == EINTR) {
        //- Retry interrupted wait by signal
    }
    slot->pid = 0;

    //- free slot and prepare it for antoher new request
    free(slot->request);
    free(slot->response);

    slot->request = NULL;
    slot->response = NULL;
    slot->active = false;
    forwarder->count--;
}
//============================================================

void forwarder_on_event(Forwarder *forwarder, EpollTag *tag, uint32_t events) {
    //- Validate input
    if (forwarder == NULL || tag == NULL || events == 0) {
        return;
    }

    //- Use a current tag as slot 
    PendingRequest *slot = (PendingRequest *)tag;
    if (!slot->active) {
        return;
    }

    //- Load 2B HEADER
    ReadResult result = read_fill(slot->pipe_fd, slot->header, sizeof(slot->header), &slot->header_got);
    //- Not-completed, wait for antoher epoll event
    if (result == READ_AGAIN) { 
        return;
    }
    //- Completed, both 2Bytes obtained
    if (result != READ_DONE) {
        forward_finish(forwarder, slot, false);
        return;
    }

    //- Build DNS repsonse length using 2Bytes
    if (slot->response == NULL) {
        slot->response_len = ((size_t)slot->header[0] << 8 | slot->header[1]);
        
        //- Response has to be atleast 12B long
        if (slot->response_len < 12) {
            forward_finish(forwarder, slot, false);
            return;
        }
        //- Create exact size buffer
        slot->response = malloc(slot->response_len);
        if (slot->response == NULL) {
            forward_finish(forwarder, slot, false);
            return; 
        }
    }

    //- Load DNS response
    ReadResult body_result = read_fill(slot->pipe_fd, slot->response, slot->response_len, &slot->received);
    //- Not-completed, wait for antoher epoll event
    if (body_result == READ_AGAIN) {
        return;
    }
    //- Completed, all bytes obtained
    if (body_result != READ_DONE) {
        forward_finish(forwarder, slot, false);
        return;
    }
    forward_finish(forwarder, slot, true);
}
//============================================================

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
//============================================================

void forwarder_destroy(Forwarder *forwarder) {
    if (forwarder != NULL) {
        forwarder_shutdown(forwarder);
        free(forwarder->pending);
        free(forwarder);
    }
}
