#ifndef HELPERS_H
#define HELPERS_H

#include <stdbool.h>
#include <stddef.h>
#include <stdio.h>
#include <sysexits.h>
#include <ctype.h>
#include <string.h> 
#include <stdlib.h>
#include <stdint.h>
#include <errno.h> //stdtoul errno control


void to_lowercase(char *str);

void fail(const char *filepath, size_t line_num, char *msg);

size_t split_domain(char *domain, char *labels[], size_t max_labels);

bool is_token_valid(const char *token);

bool has_trailing_dot(const char *token);

void change_order(size_t count, char *labels[]);

bool is_ttl_format(char *token);

uint32_t converter(const char *useme, const char *filepath, size_t line_num, unsigned long max_value);

#endif