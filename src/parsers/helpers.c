#include "helpers.h"


void to_lowercase(char *token) {
    for (size_t idx = 0; token[idx] != '\0'; idx++) {
        token[idx] = tolower((unsigned char)token[idx]);
    }
}

void fail(const char *filepath, size_t line_num, char *msg) {
    fprintf(stderr, "%s:%zu: %s\n", filepath, line_num, msg);
    exit(EX_CONFIG);
}

size_t split_domain(char *domain, char *labels[], size_t max_labels) {
    size_t count = 0;
    char *start = domain;

    while (*start != '\0' && count < max_labels) {
        char *dot = strchr(start, '.');
        labels[count++] = start;

        if (dot == NULL) {
            break;
        }
        *dot = '\0';
        start = dot + 1;
    }

    return count;
}

bool is_token_valid(const char *token) {
    size_t length = strlen(token);

    // Remove one trailing dot
    if (length > 0 && token[length - 1] == '.') {
        length--;
    }

    // Domain must be from interval 1-253 characters
    if (length == 0 || length > 253) {
        return false;
    }

    //Label control
    size_t label_count = 0;
    size_t label_length = 0;

    for (size_t i = 0; i < length; i++) {

        if (token[i] == '.') {
            // Empty label
            if (label_length == 0) {
                return false;
            }

            // Label is too long
            if (label_length > 63) {
                return false;
            }

            label_count++;
            label_length = 0;
            continue;
        }

        // Allowed signs as [A-Za-z0-9_-]
        if (!isalnum(token[i]) && token[i] != '_' && token[i] != '-') {
            return false;
        }

        label_length++;
    }

    // Check last label
    if (label_length == 0 || label_length > 63) {
        return false;
    }
    label_count++;

    // Domain has 1..127 labels
    if (label_count > 127) {
        return false;
    }

    return true;
}


bool has_trailing_dot(const char *token) {
    size_t length = strlen(token);
    if (length > 0 && token[length - 1] == '.') {
        return true;
    }
    return false;
}

void change_order(size_t count, char *labels[]) {
    for (size_t idx = 0; idx < count / 2; idx++) {
        char *temp = labels[idx];
        labels[idx] = labels[count - 1 - idx];
        labels[count - 1 - idx] = temp;
    }
}

bool is_ttl_format(char *token) {
    if (token[0] == '\0') {
        return false;
    }

    for (size_t idx = 0; token[idx] != '\0'; idx++) {
        if (!isdigit(token[idx])) {
            return false;
        }
    }
    return true;
}

uint32_t converter(const char *useme, const char *filepath, size_t line_num, unsigned long max_value) {
    if (useme == NULL || !is_ttl_format((char *)useme)) {
        fail(filepath, line_num, "Invalid numeric value!");
    }
    
    // Safe convertions
    char *endptr;
    errno = 0;
    unsigned long value = strtoul(useme, &endptr, 10);
    
    // Errno for strtoul convertion
    if (errno == ERANGE || *endptr != '\0' || value > max_value) {
        fail(filepath, line_num, "Numeric value out of range!");
    }

    return (uint32_t)value;
}