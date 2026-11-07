/**
 * @file        validator.c
 * @brief       DNS proxy CLI configuration validation
 * @author      Andrej Bližnák (xblizna00)
 * @date        26.10.2026
 * @details     Validates port and timeout ranges, listener
 *              IP address syntax, and upstream URL scheme.
 */
#include "validator.h"

void validator(Config config) {
    //- PORT value validation
    if (config.port < 1 || config.port > 65535) {
      fprintf(stderr, "Error: Given PORT number is in un-allowed range!\n");
      exit(EX_USAGE);
    }
    //- TIMEOUT value validation
    if (config.timeout <= 0 || config.timeout > 3600) {
      fprintf(stderr, "Error: Unallowed TIMEOUT value!\n");
      exit(EX_USAGE);
    }
    //- IPv4 / IPv6 validation
    if (config.address != NULL) {
        struct in_addr ipv4_buf;
        struct in6_addr ipv6_buf;

        if (inet_pton(AF_INET, config.address, &ipv4_buf) == 0 && 
            inet_pton(AF_INET6, config.address, &ipv6_buf) == 0) {
                fprintf(stderr, "Error: Address does not match specified format!\n");
                exit(EX_USAGE);
        }
    }
    //- URL value validation
    if (config.url == NULL) {
        fprintf(stderr, "Error: No URL was given!\n");
        exit(EX_USAGE);
    }
    //- URL prefix valdiation (HTTP and HTTPS)
    if ((strncmp(config.url, "https://", 8) != 0) &&
        (strncmp(config.url, "http://", 7) != 0)) {
            fprintf(stderr, "Error: URL does not match specified format!\n");
            exit(EX_USAGE);
    }
}
