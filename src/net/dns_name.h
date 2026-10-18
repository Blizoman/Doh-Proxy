#ifndef DNS_NAME_H
#define DNS_NAME_H

#include "dns_parsing.h"
#include "helpers.h"

bool question_to_labels(const DNSQuestion *question, char *storage, size_t capacity,
                        char **labels, size_t max_labels, size_t *count);

#endif