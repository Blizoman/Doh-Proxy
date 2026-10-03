#ifndef CONFIG_H
#define CONFIG_H

#include <stdio.h>
#include <stdbool.h>

typedef struct {
    char *url;                       // -u 
    long port;                        // -p up to 2^16 = 65536, (def 53) 
    char *address;                   // -a address
    long timeout;                     // -w TIMEOUT (def 3s) 
    bool insecure;                   // --insecure 
    char **zone_files;               // -z TODO:
    size_t zone_count;               // counter (every++ realloc zone_files)
    char **blocklists;               // -b TODO:
    size_t block_count;              // same as zone_count 
} Config;

#endif