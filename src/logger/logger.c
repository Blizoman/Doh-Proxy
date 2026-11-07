/**
 * @file        logger.c
 * @brief       DNS query log formatting
 * @author      Andrej Bližnák (xblizna00)
 * @date        7.11.2026
 * @details     Formats timestamps, client addresses, DNS names,
 *              query types, verdicts, and response codes into
 *              the required six-field query log format.
 */
#include "logger.h"

static const NameEntry QTYPES[] = {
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

/**
 * @brief Maps assigned DNS response codes to IANA mnemonics.
 *
 * Converting numeric RCODE values into readable
 * names (ex.: |0| -> NOERROR, |3| -> NXDOMAIN, |12| -> RCODE12)
 *
 * Unassigned values are formatted as RCODE<number>.
 */
static const NameEntry RCODES[] = {
    {0, "NOERROR"}, 
    {1, "FORMERR"}, 
    {2, "SERVFAIL"}, 
    {3, "NXDOMAIN"},
    {4, "NOTIMP"}, 
    {5, "REFUSED"}, 
    {6, "YXDOMAIN"},
    {7,  "YXRRSET"},
    {8,  "NXRRSET"},
    {9,  "NOTAUTH"},
    {10, "NOTZONE"},
    {11, "DSOTYPENI"}
};

/**
 * @brief Convert a client socket address into log format.
 *
 * Supports IPv4 and IPv6 addresses, including IPv4-mapped
 * IPv6 addresses. IPv6 addresses are enclosed in brackets.
 *
 * @param addr Client socket address.
 * @param out Output buffer.
 * @param capacity Size of the output buffer.
 * @return True on success, false on failure.
 */
static bool format_sockaddr(struct sockaddr_storage *addr, char *out, size_t capacity) {
    //- Validate input ptrs and output buffer capacity
    if (addr == NULL || out == NULL || capacity == 0) {
        return false;
    }
    int written = 0;
    //- IPv4: converts binary address and port to "192.168.1.10:53000"
    if (addr->ss_family == AF_INET) {
        //- Convert address into IPv4 struct
        char ip4[INET_ADDRSTRLEN];
        struct sockaddr_in *addr4 = (struct sockaddr_in *)addr;
        if (inet_ntop(AF_INET, &addr4->sin_addr, ip4, sizeof(ip4)) == NULL) {
            perror("inet_ntop");
            return false;
        }
        //- binary address -> text 
        uint16_t port4 = ntohs(addr4->sin_port);
        written = snprintf(out, capacity, "%s:%u", ip4, (unsigned)port4);
    }
    //- IPv6
    else if (addr->ss_family == AF_INET6) {
        struct sockaddr_in6 *addr6 = (struct sockaddr_in6 *)addr;
        uint16_t port6 = ntohs(addr6->sin6_port);

        //- IPv4-mapped IPv6: normalize "::ffff:192.168.1.10" to IPv4
        if (IN6_IS_ADDR_V4MAPPED(&addr6->sin6_addr)) {
            struct in_addr ipv4;
            memcpy(&ipv4, &addr6->sin6_addr.s6_addr[12], sizeof(ipv4));

            char ip4[INET_ADDRSTRLEN];
            if (inet_ntop(AF_INET, &ipv4, ip4, sizeof(ip4)) == NULL) {
                return false;
            }
            written = snprintf(out, capacity, "%s:%u", ip4, (unsigned)port6);
        }
        //- Native IPv6: mask address in brackets, then append port
        else {
            char ip6[INET6_ADDRSTRLEN];
            if (inet_ntop(AF_INET6, &addr6->sin6_addr, ip6, sizeof(ip6)) == NULL) {
                return false;
            }
            written = snprintf(out, capacity, "[%s]:%u", ip6, (unsigned)port6);
        }
    }
    else {
        return false;
    }

    //- Reject formatting errors and truncated output
    if (written < 0 || (size_t)written >= capacity) {
        return false;
    }
    return true;
}

/**
 * @brief Convert a parsed DNS QNAME into escaped log text.
 *
 * Reads DNS length-prefixed labels, converts ASCII letters
 * to lowercase, and escapes special or non-printable bytes
 * according to the required DNS presentation format.
 *
 * @param question Parsed DNS question.
 * @param out Output buffer for the formatted name.
 * @param capacity Output buffer capacity.
 * @return True on success, false if formatting fails.
 */
static bool format_qname(const DNSQuestion *question, char *out, size_t capacity) {
    if (question == NULL || out == NULL || capacity == 0) {
        return false;
    }
    size_t idx = 0;     //- Actual possition in DNS wire-format
    size_t position = 0;//- Actual possition in output text buffer

    while (idx < question->name_length && question->name[idx] != 0) {
        //- Read the length byte of each DNS label
        size_t length = question->name[idx++];

        for (size_t kdx = 0; kdx < length; kdx++) {
            unsigned char cur = question->name[idx++];
            //- Normalize ASCII letters to lowercase for consistent logging
            //- (|WWW.Example.COM| -> |www.example.com|)
            if (cur >= 'A' && cur <= 'Z') {
                cur += 'a' - 'A';
            }
            if (position + 5 > capacity) {
                return false;
            }
            //- Escape non-printable bytes using 3 digit decimal notation
            if (cur < 0x21 || cur > 0x7E) {
                position += (size_t)snprintf(out + position, capacity - position, "\\%03u", (unsigned)cur);
            }
            //- Escape DNS presentation special characters with a backslash
            else if (strchr(".;()@$\"\\", cur) != NULL) {
                out[position++] = '\\';
                out[position++] = (char)cur;
            }
            else {
                out[position++] = (char)cur;
            }
        }
        out[position++] = '.';
    }
    //- Append the label separator or represent the DNS root as "."
    if (position == 0) {
        out[position++] = '.';
    }
    out[position] = '\0';
    return true;
}

/**
 * @brief Look up a numeric DNS value in a mnemonic table.
 *
 * Returns the registered name when available, otherwise
 * constructs a numeric fallback such as TYPE65000 or RCODE12.
 *
 * @param table Array of numeric-to-text mappings.
 * @param count Number of table entries.
 * @param value Numeric DNS value to find.
 * @param prefix Prefix used for unknown values.
 * @param buf Output buffer for the fallback name.
 * @param capacity Size of the fallback buffer.
 * @return Pointer to a known mnemonic or the fallback buffer.
 */
static const char *lookup_name(const NameEntry *table, size_t count, int value, const char *prefix, char *buf, size_t capacity) {
    //- Returnss the IANA mnemonic if the numeric value is registered
    for (size_t idx = 0; idx < count; idx++) {
        if (table[idx].value == value) {
            return table[idx].name;
        }
    }
    //- Generates a numeric fallback for unassigned value
    snprintf(buf, capacity, "%s%d", prefix, value);
    return buf;
}

/**
 * @brief Convert an internal DNS verdict to its log representation.
 *
 * @param verdict Final classification of a DNS message.
 * @return Lowercase verdict name required by the assignment.
 */
static const char *verdict_name(Verdict verdict) {
    if (verdict == VERDICT_LOCAL) {
        return "local";
    }
    else if (verdict == VERDICT_BLOCKED) {
        return "blocked";
    }
    else if (verdict == VERDICT_FORWARDED) {
        return "forwarded";
    }
    else if (verdict == VERDICT_INVALID) {
        return "invalid";
    }
    else {
        return "dropped";
    }
}

/**
 * @brief Write a structured DNS message log entry to stdout.
 *
 * Formates the timestamp, client address, QNAME, QTYPE,
 * verdict, and RCODE into the required six-field format
 * <timestamp> <client> <qname> <qtype> <verdict> <rcode>
 *
 * @param target Client transport and address information.
 * @param query Parsed DNS query, or NULL if unavailable.
 * @param verdict Final message classification.
 * @param rcode DNS response code, or negative for dropped messages.
 */
void log_message(const ReplyTarget *target, const DNSQuery *query, Verdict verdict, int rcode) {
    char time_text[32];
    time_t now = time(NULL);
    struct tm utc;

    //- Generate an UTC timestamp with second precision
    gmtime_r(&now, &utc);
    strftime(time_text, sizeof(time_text), "%Y-%m-%dT%H:%M:%SZ", &utc);

    //- Format client IP address and source port
    char client[64] = "-";
    format_sockaddr((struct sockaddr_storage*)&target->client, client, sizeof(client));

    //- Use "-" when the DNS question was not successfully parsed
    char qname[1100] = "-";
    char qtype_buf[16] = "-";
    const char *qtype = "-";
    if (query != NULL && query->question_parsed) {
        if (!format_qname(&query->question, qname, sizeof(qname))) {
            strcpy(qname, "-");
        }
        qtype = lookup_name(QTYPES, sizeof(QTYPES) / sizeof(QTYPES[0]), 
                            query->question.qtype, "TYPE", qtype_buf, sizeof(qtype_buf));
    }

    //- Resolve the response code or keep "-" for dropped messages
    char rcode_buf[16] = "-";
    const char *rcode_text = "-";
    if (rcode >= 0) {
        rcode_text = lookup_name(RCODES, sizeof(RCODES) / sizeof(RCODES[0]),
                                 rcode, "RCODE", rcode_buf, sizeof(rcode_buf));
    }

    //- Build exactly six space-separated log fields
    char line[1300];
    int len = snprintf(line, sizeof(line), "%s %s %s %s %s %s\n",
                       time_text, client, qname, qtype, verdict_name(verdict), rcode_text);

    //- Emit the complete log line using a single write() call
    if (len > 0 && (size_t)len < sizeof(line)) {
        ssize_t ignored = write(STDOUT_FILENO, line, (size_t)len);
        (void)ignored;
    }
}