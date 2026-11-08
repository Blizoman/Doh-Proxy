/**
 * @file        dns_name.h
 * @brief       DNS name conversion interface
 * @author      Andrej Bližnák (xblizna00)
 * @date        8.11.2026
 * @details     Declares conversion of DNS question names
 *              into labels for trie lookup.
 */
#ifndef DNS_NAME_H
#define DNS_NAME_H
//============================================================
#include "dns_parsing.h"
#include "helpers.h"
//============================================================
/**
 * @brief Convert DNS QNAME into reversed labels for trie lookup.
 *
 * @param question Parsed DNS question.
 * @param storage Buffer for decoded labels.
 * @param capacity Size of storage.
 * @param labels Array of label pointers.
 * @param max_labels Maximum number of labels.
 * @param count Number of decoded labels.
 * @return True on success, false otherwise.
 */
bool question_to_labels(const DNSQuestion *question, char *storage, size_t capacity,
                        char **labels, size_t max_labels, size_t *count);

#endif