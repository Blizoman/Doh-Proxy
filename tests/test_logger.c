/* AI-ASSISTED: test cases and scaffolding drafted with an AI assistant. */

/**
 * @file test_logger.c
 * @brief Unit tests of the query log line (assignment.md, "Query log").
 *
 * log_message() writes to standard output, so the tests temporarily redirect
 * file descriptor 1 to a pipe and read the line back.
 */
#include <arpa/inet.h>
#include <regex.h>
#include <stdio.h>
#include <unistd.h>

#include "greatest.h"
#include "test_util.h"
#include "logger.h"

/* The validation expression of assignment.md, converted to POSIX ERE. */
static const char *LOG_REGEX =
    "^[0-9]{4}-[0-9]{2}-[0-9]{2}T[0-9]{2}:[0-9]{2}:[0-9]{2}(Z|[+-][0-9]{2}:[0-9]{2}) "
    "(([0-9]{1,3}\\.){3}[0-9]{1,3}|\\[[0-9a-f:]+\\]):[0-9]{1,5} "
    "(-|\\.|(([^[:space:]A-Z\\\\.;()@$\"]|\\\\[0-9]{3}|\\\\[.;()@$\"\\\\])+\\.)+) "
    "(-|[A-Z][A-Z0-9-]*|TYPE[0-9]+) (local|blocked|forwarded|invalid|dropped) (-|[A-Z]+|RCODE[0-9]+)$";

static char line[2048];

/** Call log_message() and capture what it wrote to stdout (without the final newline). */
static void capture(const ReplyTarget *target, const DNSQuery *query, Verdict verdict, int rcode) {
    int fds[2];
    fflush(stdout);
    int saved = dup(STDOUT_FILENO);
    if (pipe(fds) != 0 || saved < 0) {
        line[0] = '\0';
        return;
    }
    dup2(fds[1], STDOUT_FILENO);
    close(fds[1]);

    log_message(target, query, verdict, rcode);

    dup2(saved, STDOUT_FILENO);
    close(saved);
    ssize_t n = read(fds[0], line, sizeof(line) - 1);
    close(fds[0]);
    line[n > 0 ? n : 0] = '\0';
}

static ReplyTarget client_v4(const char *ip, uint16_t port) {
    ReplyTarget t;
    struct sockaddr_in a = {.sin_family = AF_INET, .sin_port = htons(port)};
    memset(&t, 0, sizeof(t));
    inet_pton(AF_INET, ip, &a.sin_addr);
    memcpy(&t.client, &a, sizeof(a));
    t.client_len = sizeof(a);
    return t;
}

static ReplyTarget client_v6(const char *ip, uint16_t port) {
    ReplyTarget t;
    struct sockaddr_in6 a = {.sin6_family = AF_INET6, .sin6_port = htons(port)};
    memset(&t, 0, sizeof(t));
    inet_pton(AF_INET6, ip, &a.sin6_addr);
    memcpy(&t.client, &a, sizeof(a));
    t.client_len = sizeof(a);
    return t;
}

/* Parse a dotted query so that the logger gets a real DNSQuery. */
static DNSQuery parsed(const char *name, uint16_t qtype) {
    uint8_t buf[512];
    DNSQuery q;
    dns_validate_query(buf, tu_query(buf, name, qtype), &q);
    return q;
}

/* Parse a query whose name is given in wire format (to log unusual octets). */
static DNSQuery parsed_wire(const uint8_t *wire, size_t wire_len) {
    uint8_t buf[512];
    DNSQuery q;
    size_t len = tu_query_wire(buf, 1, TU_FLAG_RD, wire, wire_len, 1, 1);
    dns_validate_query(buf, len, &q);
    return q;
}

/* The text after the timestamp and client: "<qname> <qtype> <verdict> <rcode>". */
static const char *fields_after_client(void) {
    const char *p = strchr(line, ' ');          /* after timestamp */
    p = strchr(p + 1, ' ');                     /* after client */
    return p + 1;
}

/* ---- format --------------------------------------------------------------- */

/* Each verdict yields one line that passes the assignment's validation regex. */
TEST every_verdict_matches_the_assignment_regex(void) {
    regex_t re;
    ASSERT_EQ(0, regcomp(&re, LOG_REGEX, REG_EXTENDED | REG_NOSUB));

    ReplyTarget t = client_v4("127.0.0.1", 50417);
    DNSQuery q = parsed("www.example.com", 1);
    Verdict verdicts[] = {VERDICT_LOCAL, VERDICT_BLOCKED, VERDICT_FORWARDED, VERDICT_INVALID, VERDICT_DROPPED};

    for (size_t i = 0; i < sizeof(verdicts) / sizeof(verdicts[0]); i++) {
        capture(&t, &q, verdicts[i], 0);
        size_t len = strlen(line);
        ASSERT(len > 0 && line[len - 1] == '\n');
        line[len - 1] = '\0';
        ASSERT_EQ_FMT(0, regexec(&re, line, 0, NULL, 0), "%d");
        ASSERT_EQ(NULL, strchr(line, '\n'));                 /* exactly one line */
    }
    regfree(&re);
    PASS();
}

/* Six fields: timestamp (UTC, 'Z'), client, name, type, verdict, rcode. */
TEST line_has_expected_fields(void) {
    ReplyTarget t = client_v4("192.168.1.10", 53412);
    DNSQuery q = parsed("Media.Home.LAN", 1);
    capture(&t, &q, VERDICT_LOCAL, 0);

    ASSERT_EQ(0, strncmp(line + 19, "Z 192.168.1.10:53412 media.home.lan. A local NOERROR\n", 33));
    PASS();
}

/* ---- client address ------------------------------------------------------- */

TEST ipv6_client_is_in_brackets(void) {
    ReplyTarget t = client_v6("fd00::10", 53412);
    DNSQuery q = parsed("example.com", 1);
    capture(&t, &q, VERDICT_FORWARDED, 0);
    ASSERT_NEQ(NULL, strstr(line, " [fd00::10]:53412 "));
    PASS();
}

/* An IPv4-mapped address from a dual-stack socket is printed as plain IPv4. */
TEST ipv4_mapped_client_is_printed_as_ipv4(void) {
    ReplyTarget t = client_v6("::ffff:10.1.2.3", 4000);
    DNSQuery q = parsed("example.com", 1);
    capture(&t, &q, VERDICT_FORWARDED, 0);
    ASSERT_NEQ(NULL, strstr(line, " 10.1.2.3:4000 "));
    PASS();
}

/* ---- qname ---------------------------------------------------------------- */

TEST qname_is_lowercase_with_trailing_dot(void) {
    ReplyTarget t = client_v4("127.0.0.1", 1);
    DNSQuery q = parsed("WWW.Example.COM", 28);
    capture(&t, &q, VERDICT_FORWARDED, 0);
    ASSERT_EQ_FMT(0, strncmp(fields_after_client(), "www.example.com. AAAA forwarded NOERROR\n", 40), "%d");
    PASS();
}

TEST root_name_is_a_single_dot(void) {
    ReplyTarget t = client_v4("127.0.0.1", 1);
    DNSQuery q = parsed("", 2);
    capture(&t, &q, VERDICT_FORWARDED, 0);
    ASSERT_EQ_FMT(0, strncmp(fields_after_client(), ". NS forwarded", 14), "%d");
    PASS();
}

/* Special characters inside a label are escaped as in zone files: \c or \DDD. */
TEST qname_special_octets_are_escaped(void) {
    ReplyTarget t = client_v4("127.0.0.1", 1);
    /* label "a.b;" (dot and semicolon), label with 0x01, 0x20 and 'Q', label with a NUL octet */
    const uint8_t wire[] = {4, 'a', '.', 'b', ';',  3, 0x01, ' ', 'Q',  2, 'x', 0x00,  0};
    DNSQuery q = parsed_wire(wire, sizeof(wire));
    ASSERT(q.question_parsed);
    capture(&t, &q, VERDICT_FORWARDED, 0);
    ASSERT_EQ_FMT(0, strncmp(fields_after_client(), "a\\.b\\;.\\001\\032q.x\\000. A forwarded", 33), "%d");

    regex_t re;
    ASSERT_EQ(0, regcomp(&re, LOG_REGEX, REG_EXTENDED | REG_NOSUB));
    line[strlen(line) - 1] = '\0';
    ASSERT_EQ_FMT(0, regexec(&re, line, 0, NULL, 0), "%d");
    regfree(&re);
    PASS();
}

/* ---- qtype and rcode ------------------------------------------------------ */

TEST qtype_and_rcode_names(void) {
    ReplyTarget t = client_v4("127.0.0.1", 1);
    DNSQuery q = parsed("example.com", 65);
    capture(&t, &q, VERDICT_BLOCKED, 3);
    ASSERT_EQ_FMT(0, strncmp(fields_after_client(), "example.com. HTTPS blocked NXDOMAIN\n", 36), "%d");

    q = parsed("example.com", 255);
    capture(&t, &q, VERDICT_FORWARDED, 2);
    ASSERT_EQ_FMT(0, strncmp(fields_after_client(), "example.com. ANY forwarded SERVFAIL\n", 36), "%d");
    PASS();
}

/* Unknown QTYPE and RCODE use the RFC 3597 style numeric forms. */
TEST unknown_qtype_and_rcode_use_numeric_names(void) {
    ReplyTarget t = client_v4("127.0.0.1", 1);
    DNSQuery q = parsed("example.com", 999);
    capture(&t, &q, VERDICT_FORWARDED, 12);                        /* 12 is unassigned (11 is DSOTYPENI) */
    ASSERT_EQ_FMT(0, strncmp(fields_after_client(), "example.com. TYPE999 forwarded RCODE12\n", 39), "%d");
    PASS();
}

/* IANA "Resource Record (RR) TYPEs" registry, named types (as of 2026-10-16). Value 255 is `*` in the
 * registry; the assignment (and dig) write it as ANY. */
static const struct { uint16_t value; const char *name; } IANA_TYPES[] = {
    {1, "A"}, {2, "NS"}, {3, "MD"}, {4, "MF"}, {5, "CNAME"}, {6, "SOA"}, {7, "MB"}, {8, "MG"},
    {9, "MR"}, {10, "NULL"}, {11, "WKS"}, {12, "PTR"}, {13, "HINFO"}, {14, "MINFO"}, {15, "MX"},
    {16, "TXT"}, {17, "RP"}, {18, "AFSDB"}, {19, "X25"}, {20, "ISDN"}, {21, "RT"}, {22, "NSAP"},
    {23, "NSAP-PTR"}, {24, "SIG"}, {25, "KEY"}, {26, "PX"}, {27, "GPOS"}, {28, "AAAA"}, {29, "LOC"},
    {30, "NXT"}, {31, "EID"}, {32, "NIMLOC"}, {33, "SRV"}, {34, "ATMA"}, {35, "NAPTR"}, {36, "KX"},
    {37, "CERT"}, {38, "A6"}, {39, "DNAME"}, {40, "SINK"}, {41, "OPT"}, {42, "APL"}, {43, "DS"},
    {44, "SSHFP"}, {45, "IPSECKEY"}, {46, "RRSIG"}, {47, "NSEC"}, {48, "DNSKEY"}, {49, "DHCID"},
    {50, "NSEC3"}, {51, "NSEC3PARAM"}, {52, "TLSA"}, {53, "SMIMEA"}, {54, "DELEGPARAM"},
    {55, "HIP"}, {56, "NINFO"}, {57, "RKEY"}, {58, "TALINK"}, {59, "CDS"}, {60, "CDNSKEY"},
    {61, "OPENPGPKEY"}, {62, "CSYNC"}, {63, "ZONEMD"}, {64, "SVCB"}, {65, "HTTPS"}, {66, "DSYNC"},
    {67, "HHIT"}, {68, "BRID"}, {69, "UNECE"}, {70, "ISO"}, {99, "SPF"}, {100, "UINFO"},
    {101, "UID"}, {102, "GID"}, {103, "UNSPEC"}, {104, "NID"}, {105, "L32"}, {106, "L64"},
    {107, "LP"}, {108, "EUI48"}, {109, "EUI64"}, {128, "NXNAME"}, {249, "TKEY"}, {250, "TSIG"},
    {251, "IXFR"}, {252, "AXFR"}, {253, "MAILB"}, {254, "MAILA"}, {255, "ANY"}, {256, "URI"},
    {257, "CAA"}, {258, "AVC"}, {259, "DOA"}, {260, "AMTRELAY"}, {261, "RESINFO"}, {262, "WALLET"},
    {263, "CLA"}, {264, "IPN"}, {32768, "TA"}, {32769, "DLV"}, {61440, "DELEG"},
};

/* Every registered QTYPE is logged with its IANA mnemonic, never as TYPE<n> (assignment.md, "Query log"). */
TEST every_registered_qtype_is_logged_with_its_mnemonic(void) {
    ReplyTarget t = client_v4("127.0.0.1", 1);
    char expected[96];

    for (size_t i = 0; i < sizeof(IANA_TYPES) / sizeof(IANA_TYPES[0]); i++) {
        DNSQuery q = parsed("example.com", IANA_TYPES[i].value);
        capture(&t, &q, VERDICT_FORWARDED, 0);
        snprintf(expected, sizeof(expected), "example.com. %s forwarded NOERROR\n", IANA_TYPES[i].name);
        if (strncmp(fields_after_client(), expected, strlen(expected)) != 0) {
            FAILm(IANA_TYPES[i].name);
        }
    }
    PASS();
}

/* The 4-bit RCODE is logged with its IANA mnemonic (0..11 are assigned, 12..15 are not). */
TEST every_assigned_rcode_is_logged_with_its_mnemonic(void) {
    static const char *const names[] = {
        "NOERROR", "FORMERR", "SERVFAIL", "NXDOMAIN", "NOTIMP", "REFUSED", "YXDOMAIN", "YXRRSET",
        "NXRRSET", "NOTAUTH", "NOTZONE", "DSOTYPENI", "RCODE12", "RCODE13", "RCODE14", "RCODE15",
    };
    ReplyTarget t = client_v4("127.0.0.1", 1);
    char expected[96];

    for (int rcode = 0; rcode < 16; rcode++) {
        DNSQuery q = parsed("example.com", 1);
        capture(&t, &q, VERDICT_FORWARDED, rcode);
        snprintf(expected, sizeof(expected), "example.com. A forwarded %s\n", names[rcode]);
        if (strncmp(fields_after_client(), expected, strlen(expected)) != 0) {
            FAILm(names[rcode]);
        }
    }
    PASS();
}

/* ---- dropped and invalid -------------------------------------------------- */

/* A dropped message has no question and no RCODE: "- - dropped -". */
TEST dropped_message_logs_dashes(void) {
    ReplyTarget t = client_v4("127.0.0.1", 1);
    uint8_t shortmsg[5] = {0};
    DNSQuery q;
    dns_validate_query(shortmsg, sizeof(shortmsg), &q);

    capture(&t, &q, VERDICT_DROPPED, -1);
    ASSERT_EQ_FMT(0, strncmp(fields_after_client(), "- - dropped -\n", 14), "%d");
    PASS();
}

/* An invalid message whose question did not parse also logs "-" for name and type. */
TEST invalid_message_without_question_logs_dashes(void) {
    ReplyTarget t = client_v4("127.0.0.1", 1);
    uint8_t buf[512];
    DNSQuery q;
    size_t len = tu_query(buf, "example.com", 1);
    tu_put16(buf + 4, 2);                                    /* QDCOUNT 2: FORMERR before parsing */
    dns_validate_query(buf, len, &q);

    capture(&t, &q, VERDICT_INVALID, 1);
    ASSERT_EQ_FMT(0, strncmp(fields_after_client(), "- - invalid FORMERR\n", 20), "%d");
    PASS();
}

SUITE(log_line) {
    RUN_TEST(every_verdict_matches_the_assignment_regex);
    RUN_TEST(line_has_expected_fields);
    RUN_TEST(ipv6_client_is_in_brackets);
    RUN_TEST(ipv4_mapped_client_is_printed_as_ipv4);
    RUN_TEST(qname_is_lowercase_with_trailing_dot);
    RUN_TEST(root_name_is_a_single_dot);
    RUN_TEST(qname_special_octets_are_escaped);
    RUN_TEST(qtype_and_rcode_names);
    RUN_TEST(every_registered_qtype_is_logged_with_its_mnemonic);
    RUN_TEST(every_assigned_rcode_is_logged_with_its_mnemonic);
    RUN_TEST(unknown_qtype_and_rcode_use_numeric_names);
    RUN_TEST(dropped_message_logs_dashes);
    RUN_TEST(invalid_message_without_question_logs_dashes);
}

GREATEST_MAIN_DEFS();

int main(int argc, char **argv) {
    GREATEST_MAIN_BEGIN();
    RUN_SUITE(log_line);
    GREATEST_MAIN_END();
}
