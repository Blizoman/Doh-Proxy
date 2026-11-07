/**
 * @file        parser.h
 * @brief       Command-line argument parsing interface
 * @author      Andrej Bližnák (xblizna00)
 * @date        26.10.2026
 * @details     Declares configuration parsing and numeric
 *              argument conversion functions.
 */
#ifndef PARSER_H
#define PARSER_H
//============================================================
#include <getopt.h>
#include <sysexits.h>
#include <errno.h>
#include <stdlib.h>
//============================================================
#include "config.h"
#include "help.h"
//============================================================
/**
 * @brief Parse CLI arguments into a configuration structure.
 * @param argc Number of command-line arguments.
 * @param argv Argument array.
 * @return Configuration containing parsed options
 * @note Terminates with EX_USAGE on invalid arguments.
 */
Config parser(int argc, char *argv[]);
//============================================================
/**
 * @brief Parse a decimal CLI argument into a long integer.
 *
 * Uses strtol() and rejects overflow, missing digits,
 * and trailing non-numeric characters.
 *
 * @param str_value String containing the numeric argument.
 * @param arg_name CLI option name used in error messages.
 * @return Parsed long integer.
 * @note Terminates with EX_USAGE on invalid input.
 */
long parse_number(char *str_value, char *arg_name);

#endif