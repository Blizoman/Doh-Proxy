/* AI-ASSISTED: test cases and scaffolding drafted with an AI assistant. */

/**
 * @file test_reply.c
 * @brief Unit tests of reply_send() over UDP: the size limit and truncation (TC).
 *
 * A real UDP socket pair on the loopback interface is used, so the datagram that
 * the client would receive is inspected byte by byte.
 */
#include <arpa/inet.h>
#include <sys/socket.h>
#include <sys/time.h>
#include <unistd.h>

#include "greatest.h"
#include "test_util.h"
#include "reply.h"

#define TC_BIT 0x0200

static int sender = -1;
static int receiver = -1;
static ReplyTarget target;

/* Create two UDP sockets on 127.0.0.1: reply_send() writes to one, the test reads the other. */
static void setup(void *unused) {
    (void)unused;
    struct sockaddr_in addr = {.sin_family = AF_INET, .sin_addr.s_addr = htonl(INADDR_LOOPBACK)};
    socklen_t addr_len = sizeof(addr);

    receiver = socket(AF_INET, SOCK_DGRAM, 0);
    sender = socket(AF_INET, SOCK_DGRAM, 0);
    bind(receiver, (struct sockaddr *)&addr, sizeof(addr));
    getsockname(receiver, (struct sockaddr *)&addr, &addr_len);

    struct timeval timeout = {.tv_sec = 1};
    setsockopt(receiver, SOL_SOCKET, SO_RCVTIMEO, &timeout, sizeof(timeout));

    memset(&target, 0, sizeof(target));
    target.kind = REPLY_UDP;
    target.fd = sender;
    memcpy(&target.client, &addr, sizeof(addr));
    target.client_len = sizeof(addr);
    target.udp_limit = 512;
}

static void teardown(void *unused) {
    (void)unused;
    close(sender);
    close(receiver);
}

/* A fake "response" of the given size: header (QR, AA, RD, RA, NXDOMAIN, 3 answers) + the question of
 * example.com A + filler. Only the header and the question matter to the truncation. */
static size_t fake_response(uint8_t *buf, size_t total) {
    size_t qlen = tu_query(buf, "example.com", 1);

    tu_put16(buf, 0xABCD);
    tu_put16(buf + 2, 0x8000 | 0x0400 | 0x0100 | 0x0080 | 3);
    tu_put16(buf + 6, 3);
    memset(buf + qlen, 0xEE, total - qlen);
    return total;
}

/* Receive the datagram that reply_send() produced. */
static ssize_t receive(uint8_t *buf, size_t cap) {
    return recv(receiver, buf, cap, 0);
}

static uint8_t out[4096];
static uint8_t datagram[4096];

/* A response that fits the limit is sent unchanged. */
TEST response_within_limit_is_sent_unchanged(void) {
    size_t len = fake_response(out, 300);
    ASSERT(reply_send(&target, out, len));

    ASSERT_EQ_FMT((ssize_t)300, receive(datagram, sizeof(datagram)), "%zd");
    ASSERT_EQ_FMT(0, memcmp(out, datagram, 300), "%d");
    PASS();
}

/* A response of exactly the limit is not truncated, one octet more is. */
TEST limit_is_inclusive(void) {
    ASSERT(reply_send(&target, out, fake_response(out, 512)));
    ASSERT_EQ_FMT((ssize_t)512, receive(datagram, sizeof(datagram)), "%zd");
    ASSERT_FALSE(tu_get16(datagram + 2) & TC_BIT);

    ASSERT(reply_send(&target, out, fake_response(out, 513)));
    ssize_t n = receive(datagram, sizeof(datagram));
    ASSERT(n > 0 && n < 513);
    ASSERT(tu_get16(datagram + 2) & TC_BIT);
    PASS();
}

/* Without OPT the limit is 512: the result is header + question, TC = 1, no records, no OPT. */
TEST oversized_response_is_replaced_by_tc_header_and_question(void) {
    size_t qlen = tu_query(datagram, "example.com", 1);       /* header (12) + question */
    size_t len = fake_response(out, 700);

    ASSERT(reply_send(&target, out, len));
    ASSERT_EQ_FMT((ssize_t)qlen, receive(datagram, sizeof(datagram)), "%zd");

    ASSERT(tu_get16(datagram + 2) & TC_BIT);                     /* TC = 1 */
    ASSERT_EQ_FMT((uint16_t)0, tu_get16(datagram + 6), "%u");    /* ANCOUNT */
    ASSERT_EQ_FMT((uint16_t)0, tu_get16(datagram + 8), "%u");    /* NSCOUNT */
    ASSERT_EQ_FMT((uint16_t)0, tu_get16(datagram + 10), "%u");   /* ARCOUNT */
    PASS();
}

/* Cutting the packet is not allowed: ID, flags, RCODE and the question stay as they were. */
TEST truncation_keeps_id_flags_rcode_and_question(void) {
    size_t len = fake_response(out, 700);
    size_t qlen = 12 + 13 + 4;

    ASSERT(reply_send(&target, out, len));
    ASSERT(receive(datagram, sizeof(datagram)) > 0);

    ASSERT_EQ_FMT((uint16_t)0xABCD, tu_get16(datagram), "%u");                      /* ID */
    ASSERT_EQ_FMT((uint16_t)(tu_get16(out + 2) | TC_BIT), tu_get16(datagram + 2), "%u");
    ASSERT_EQ_FMT(3, datagram[3] & 0x0F, "%d");                                      /* RCODE */
    ASSERT_EQ_FMT(0, memcmp(out + 12, datagram + 12, qlen - 12), "%d");              /* question */
    PASS();
}

/* With OPT the limit is the advertised size, and a bare OPT is appended (ARCOUNT = 1). */
TEST truncation_with_opt_appends_bare_opt(void) {
    target.has_opt = true;
    target.udp_limit = 1232;
    size_t len = fake_response(out, 1300);
    size_t qlen = 12 + 13 + 4;

    ASSERT(reply_send(&target, out, len));
    ASSERT_EQ_FMT((ssize_t)(qlen + 11), receive(datagram, sizeof(datagram)), "%zd");

    ASSERT(tu_get16(datagram + 2) & TC_BIT);
    ASSERT_EQ_FMT((uint16_t)0, tu_get16(datagram + 6), "%u");
    ASSERT_EQ_FMT((uint16_t)1, tu_get16(datagram + 10), "%u");
    const uint8_t *opt = datagram + qlen;
    ASSERT_EQ_FMT(0, opt[0], "%d");                              /* root owner */
    ASSERT_EQ_FMT(41, tu_get16(opt + 1), "%d");                  /* TYPE OPT */
    ASSERT_EQ_FMT(1232, tu_get16(opt + 3), "%d");                /* payload size */
    ASSERT_EQ_FMT(0, tu_get16(opt + 9), "%d");                   /* RDLENGTH 0: no options */
    PASS();
}

/* With OPT the cap is 1232 octets: exactly 1232 is sent whole, one more is truncated. */
TEST limit_with_opt_is_1232(void) {
    target.has_opt = true;
    target.udp_limit = 1232;

    ASSERT(reply_send(&target, out, fake_response(out, 1232)));
    ASSERT_EQ_FMT((ssize_t)1232, receive(datagram, sizeof(datagram)), "%zd");
    ASSERT_FALSE(tu_get16(datagram + 2) & TC_BIT);

    ASSERT(reply_send(&target, out, fake_response(out, 1233)));
    ASSERT(receive(datagram, sizeof(datagram)) < 1232);
    ASSERT(tu_get16(datagram + 2) & TC_BIT);
    PASS();
}

SUITE(reply_udp) {
    SET_SETUP(setup, NULL);
    SET_TEARDOWN(teardown, NULL);
    RUN_TEST(response_within_limit_is_sent_unchanged);
    RUN_TEST(limit_is_inclusive);
    RUN_TEST(oversized_response_is_replaced_by_tc_header_and_question);
    RUN_TEST(truncation_keeps_id_flags_rcode_and_question);
    RUN_TEST(truncation_with_opt_appends_bare_opt);
    RUN_TEST(limit_with_opt_is_1232);
}

GREATEST_MAIN_DEFS();

int main(int argc, char **argv) {
    GREATEST_MAIN_BEGIN();
    RUN_SUITE(reply_udp);
    GREATEST_MAIN_END();
}
