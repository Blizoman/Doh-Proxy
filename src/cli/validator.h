/**
 * @file        validator.h
 * @brief       CLI configuration validation interface
 * @author      Andrej Bližnák (xblizna00)
 * @date        26.10.2026
 * @details     Declares validation of parsed DNS proxy
 *              configuration values.
 */
#ifndef VALIDATOR_H
#define VALIDATOR_H
//============================================================
#include <arpa/inet.h>
#include <string.h>
#include <sysexits.h>
#include <stdlib.h>
//============================================================
#include "config.h"
//============================================================
/**
 * @brief Validate parsed DNS proxy configuration.
 *
 * Checks numeric ranges, IP address format, and URL scheme.
 *
 * @param config Configuration to validate.
 * @note Terminates with EX_USAGE on invalid values.
 */
void validator(Config config);

#endif