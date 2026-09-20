#ifndef CONFIG_H
#define CONFIG_H

#include <stdio.h>
#include <stdbool.h>

typedef struct {
    char *url;                       // -u TODO: osetrit iba https:// alebo http://
    int port;                        // -p up to 2^16 = 65536 TODO: iba od 1po2^16
    char *address;                   // -a address -> TODO: check by inet_pton()
    int timeout;                     // -w TIMEOUT (def 3s) TODO: from 1 to 3600s
    bool insecure;                   // --insecure 
    char **zone_files;               // -z TODO:
    size_t zone_count;               // counter (every++ realloc zone_files)
    char **blocklists;               // -b TODO:
    size_t blocklists_count;         // same as zone_count 
} Config;

#endif