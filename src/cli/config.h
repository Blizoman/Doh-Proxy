/**
 * @file        config.h
 * @brief       DNS proxy configuration definitions
 * @author      Andrej Bližnák (xblizna00)
 * @date        26.10.2026
 * @details     Defines configuration values obtained from CLI
 *              arguments, including upstream settings, listener
 *              parameters, zone files, and blocklists.
 */
#ifndef CONFIG_H
#define CONFIG_H
//============================================================
#include <stdio.h>
#include <stdbool.h>
//============================================================
typedef struct {
    char *url;           // -u 
    long port;           // -p up to 2^16 = 65536, (def 53) 
    char *address;       // -a address
    long timeout;        // -w Upstream timeout in seconds, (default: 3)
    bool insecure;       // --insecure 
    char **zone_files;   // -z 
    size_t zone_count;   // counter (every++ realloc zone_files)
    char **blocklists;   // -b
    size_t block_count;  // same as zone_count 
} Config;

#endif