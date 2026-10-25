/**
 * @file        helpers.h
 * @brief       Utility functions for DNS zone parsing
 * @author      Andrej Bližnák (xblizna00)
 * @date        25.10.2026
 * @details     Declares helpers for DNS name validation,
 *              label manipulation, numeric conversion,
 *              and zone parser error reporting.
 */
#ifndef HELPERS_H
#define HELPERS_H
//============================================================
#include <stdbool.h>
#include <stddef.h>
#include <stdio.h>
#include <sysexits.h>
#include <ctype.h>
#include <string.h> 
#include <stdlib.h>
#include <stdint.h>
#include <errno.h>
//============================================================
#define MAX_DNS_NAME_LENGTH 253 // lenght without trailing dot
#define MAX_DNS_LABEL_LENGTH 63
#define MAX_DNS_LABELS 127
//============================================================
/**
 * @brief Convert a string to lowercase in place.
 * @param str Null-terminated string.
 */
void to_lowercase(char *str);
//============================================================
/**
 * @brief Report a zone parsing error and terminate the process.
 * @param filepath Path to the source file.
 * @param line_num Line where the error occurred.
 * @param msg Error description.
 * @note Terminates the process with EX_CONFIG.
 */
void fail(const char *filepath, size_t line_num, char *msg);
//============================================================
/**
 * @brief Split a DNS name into labels.
 * @param domain Mutable DNS name - dots are replaced by null bytes.
 * @param labels Output array of pointers into domain.
 * @param max_labels Capacity of the labels array.
 * @return Number of labels stored.
 * @note The labels are not separately allocated.
 */
size_t split_domain(char *domain, char *labels[], size_t max_labels);
//============================================================
/**
 * @brief Validate the syntax and length of a DNS name.
 * @param token Null-terminated name to validate.
 * @return True if the name is valid, false otherwise.
 */
bool is_token_valid(const char *token);
//============================================================
/**
 * @brief Check whether a DNS name ends with a dot.
 * @param token Null-terminated DNS name.
 * @return True if the final character is a dot.
 */
bool has_trailing_dot(const char *token);
//============================================================
/**
 * @brief Reverse the order of DNS label pointers.
 * @param count Number of labels.
 * @param labels Array of label pointers to reverse.
 */
void change_order(size_t count, char *labels[]);
//============================================================
/**
 * @brief Check whether a string contains only decimal digits.
 * @param token Null-terminated string.
 * @return True for a nonempty sequence of decimal digits.
 */
bool is_decimal_number(const char *token);
//============================================================
/**
 * @brief Convert a decimal string to a bounded unsigned integer.
 * @param useme String containing the numeric value.
 * @param filepath Source file used for error reporting.
 * @param line_num Source line used for error reporting.
 * @param max_value Maximum permitted value.
 * @return Validated integer value.
 * @note Terminates the process with EX_CONFIG on invalid input.
 */
uint32_t converter(const char *useme, const char *filepath, 
                   size_t line_num, unsigned long max_value);
//============================================================

#endif