#include "sockets.h"

ServerSockets initSockets(char *address, int port) {
    char str_port[20];
    snprintf(str_port, sizeof(str_port), "%d", port);

    ServerSockets sock_file;
    sock_file.counter = 0;

    struct addrinfo hints, *result, *rider;
    memset(&hints, 0, sizeof(hints));

    hints.ai_family = AF_UNSPEC;
    hints.ai_socktype = 0;
    hints.ai_flags = AI_PASSIVE;

    int ret = getaddrinfo(address, str_port, &hints, &result);
    if (ret != 0) {
        fprintf(stderr, "Error: Address resolve failed!\n");
        exit(EX_NOHOST);
    }

    int my_socket;

    for (rider = result;  rider != NULL; rider = rider->ai_next) {
        my_socket = socket(rider->ai_family, rider->ai_socktype, rider->ai_protocol);

        if (my_socket >= 0) {

            if (rider->ai_socktype == SOCK_STREAM) {
                int optval = 1;
                setsockopt(my_socket, SOL_SOCKET, SO_REUSEADDR, &optval, sizeof(optval));
            }

            if (bind(my_socket, rider->ai_addr, rider->ai_addrlen) == 0) {

                if (rider->ai_socktype == SOCK_STREAM) {
                    listen(my_socket, 128);
                }

                sock_file.arr[sock_file.counter] = my_socket;
                sock_file.counter++;
            }
            else{
                close(my_socket);
            }
        }
    }
    freeaddrinfo(result);

    return sock_file;
}

