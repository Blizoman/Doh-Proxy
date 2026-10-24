#include "logger.h"

static const NameEntry QTYPES[] = {
    {1, "A"}, 
    {2, "NS"}, 
    {5, "CNAME"}, 
    {6, "SOA"}, 
    {12, "PTR"}, 
    {15, "MX"},
    {16, "TXT"}, 
    {28, "AAAA"}, 
    {33, "SRV"}, 
    {65, "HTTPS"}, 
    {251, "IXFR"},
    {252, "AXFR"}, 
    {255, "ANY"}
};

static const NameEntry RCODES[] = {
    {0, "NOERROR"}, 
    {1, "FORMERR"}, 
    {2, "SERVFAIL"}, 
    {3, "NXDOMAIN"},
    {4, "NOTIMP"}, 
    {5, "REFUSED"}, 
    {6, "YXDOMAIN"}
};

static bool format_sockaddr(struct sockaddr_storage *addr, char *out, size_t capacity) {
    if (addr == NULL || out == NULL || capacity == 0) {
        return false;
    }
    int written = 0;
    if (addr->ss_family == AF_INET) {
        char ip4[INET_ADDRSTRLEN];
        struct sockaddr_in *addr4 = (struct sockaddr_in *)addr;
        if (inet_ntop(AF_INET, &addr4->sin_addr, ip4, sizeof(ip4)) == NULL) {
            perror("inet_ntop");
            return false;
        }
        uint16_t port4 = ntohs(addr4->sin_port);
        written = snprintf(out, capacity, "%s:%u", ip4, (unsigned)port4);
    }
    else if (addr->ss_family == AF_INET6) {
        struct sockaddr_in6 *addr6 = (struct sockaddr_in6 *)addr;
        uint16_t port6 = ntohs(addr6->sin6_port);

        if (IN6_IS_ADDR_V4MAPPED(&addr6->sin6_addr)) {
            struct in_addr ipv4;
            memcpy(&ipv4, &addr6->sin6_addr.s6_addr[12], sizeof(ipv4));

            char ip4[INET_ADDRSTRLEN];
            if (inet_ntop(AF_INET, &ipv4, ip4, sizeof(ip4)) == NULL) {
                return false;
            }
            written = snprintf(out, capacity, "%s:%u", ip4, (unsigned)port6);
        }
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
    
    if (written < 0 || (size_t)written >= capacity) {
        return false;
    }
    return true;
}

// Formate DNS name from wire format
static bool format_qname(const DNSQuestion *question, char *out, size_t capacity) {
    if (question == NULL || out == NULL || capacity == 0) {
        return false;
    }
    size_t idx = 0;
    size_t position = 0;

    while (idx < question->name_length && question->name[idx] != 0) {
        size_t length = question->name[idx++];
        for (size_t kdx = 0; kdx < length; kdx++) {
            unsigned char cur = question->name[idx++];
            if (cur >= 'A' && cur <= 'Z') {
                cur += 'a' - 'A';
            }
            if (position + 5 > capacity) {
                return false;
            }
            if (cur < 0x21 || cur > 0x7E) {
                position += (size_t)snprintf(out + position, capacity - position, "\\%03u", (unsigned)cur);
            }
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

    if (position == 0) {
        out[position++] = '.';
    }
    out[position] = '\0';
    return true;
}

static const char *lookup_name(const NameEntry *table, size_t count, int value, const char *prefix, char *buf, size_t capacity) {
    for (size_t idx = 0; idx < count; idx++) {
        if (table[idx].value == value) {
            return table[idx].name;
        }
    }
    snprintf(buf, capacity, "%s%d", prefix, value);
    return buf;
}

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

void log_message(const ReplyTarget *target, const DNSQuery *query, Verdict verdict, int rcode) {
    char time_text[32];
    time_t now = time(NULL);
    struct tm utc;

    gmtime_r(&now, &utc);
    strftime(time_text, sizeof(time_text), "%Y-%m-%dT%H:%M:%SZ", &utc);

    char client[64] = "-";
    format_sockaddr((struct sockaddr_storage*)&target->client, client, sizeof(client));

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

    char rcode_buf[16] = "-";
    const char *rcode_text = "-";
    if (rcode >= 0) {
        rcode_text = lookup_name(RCODES, sizeof(RCODES) / sizeof(RCODES[0]),
                                 rcode, "RCODE", rcode_buf, sizeof(rcode_buf));
    }

    char line[1300];
    int len = snprintf(line, sizeof(line), "%s %s %s %s %s %s\n",
                       time_text, client, qname, qtype, verdict_name(verdict), rcode_text);
    if (len > 0 && (size_t)len < sizeof(line)) {
        ssize_t ignored = write(STDOUT_FILENO, line, (size_t)len);
        (void)ignored;
    }
}