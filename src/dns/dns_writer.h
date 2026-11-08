/**
 * @file        dns_writer.h
 * @brief       DNS message writing interface
 * @author      Andrej Bližnák (xblizna00)
 * @date        8.11.2026
 * @details     Defines the DNS writer structure and functions
 *              for writing DNS names and resource records.
 */
#ifndef DNS_WRITER_H
#define DNS_WRITER_H
//============================================================
#include <arpa/inet.h>
#include <string.h>
#include <stdbool.h>
#include <stdint.h>
//============================================================
typedef struct {
    uint8_t *buf;   // Response buffer
    size_t cap;     // Buffer capacity
    size_t off;     // Current write offset

    uint16_t an;    // Answer count
    uint16_t ns;    // Authority count
    uint16_t ar;    // Additional count

    bool failed;    // Sticky error -> buff full
} DNSWriter;
//============================================================
/**
 * @brief Initialize DNS response writer.
 * @param w Writer structure.
 * @param buffer Output buffer.
 * @param capacity Buffer capacity.
 */
void w_init(DNSWriter *w, uint8_t *buffer, size_t capacity);
//============================================================
/**
 * @brief Write raw bytes to the DNS buffer.
 * @param w DNS writer.
 * @param data Bytes to write.
 * @param length Number of bytes.
 */
void w_bytes(DNSWriter *w, const void *data, size_t length);
//============================================================
/**
 * @brief Write a 16-bit value in network byte order.
 */
void w_u16(DNSWriter *w, uint16_t value);
//============================================================
/**
 * @brief Write a 32-bit value in network byte order.
 */
void w_u32(DNSWriter *w, uint32_t value);
//============================================================
/**
 * @brief Encode a domain name into DNS wire format.
 */
void w_name(DNSWriter *w, const char *name);
//============================================================
/**
 * @brief Write RR owner from wire format or text.
 */
void w_owner(DNSWriter *w, const uint8_t *wire, size_t len, const char *text);
//============================================================
/**
 * @brief Write RR header and reserve RDLENGTH.
 * @return Offset of the reserved RDLENGTH field.
 */
size_t w_rr_begin(DNSWriter *w, uint16_t type, uint32_t ttl);
//============================================================
/**
 * @brief Finish an RR and increment its section count.
 */
void rr_commit(DNSWriter *w, size_t len_pos, uint16_t *count);

#endif