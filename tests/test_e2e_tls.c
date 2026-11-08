/* AI-ASSISTED: test cases drafted with an AI assistant. */

/**
 * @file test_e2e_tls.c
 * @brief TLS to the upstream (assignment.md, "Forwarding"): "The upstream certificate chain and hostname MUST
 *        be verified against SSL_CERT_FILE when set, otherwise the system trust store, unless --insecure is
 *        given", and a failed handshake is answered SERVFAIL.
 *
 * build/mock_upstream serves HTTPS with a self-signed certificate that these tests create with the
 * `openssl` command (available in the `isa` devShell). Each certificate acts as its own CA:
 *   good.pem   names 127.0.0.1 and localhost     other.pem   names only other.example and 10.9.8.7
 * The proxy's trust is chosen with SSL_CERT_FILE, which is set in this process before the proxy is started.
 * Whether the upstream saw a request (a `REQ` line) tells apart "verified" from "refused".
 */
#include <stdlib.h>

#include "e2e_dns.h"

#define T_A 1
#define RCODE_OF(buf) ((buf)[3] & 0x0F)

static char dir[64];
static char good_cert[96], good_key[96], other_cert[96], other_key[96];
static bool certificates_ready;

static bool make_certificate(const char *cert, const char *key, const char *san) {
    char cmd[640];
    snprintf(cmd, sizeof(cmd),
             "openssl req -x509 -newkey ec -pkeyopt ec_paramgen_curve:prime256v1 -nodes -keyout %s -out %s "
             "-days 2 -subj /CN=isa-test -addext subjectAltName=%s >/dev/null 2>&1", key, cert, san);
    return system(cmd) == 0;
}

static void prepare_certificates(void) {
    strcpy(dir, "/tmp/isa_tls_XXXXXX");
    if (mkdtemp(dir) == NULL) return;
    snprintf(good_cert, sizeof(good_cert), "%s/good.pem", dir);
    snprintf(good_key, sizeof(good_key), "%s/good.key", dir);
    snprintf(other_cert, sizeof(other_cert), "%s/other.pem", dir);
    snprintf(other_key, sizeof(other_key), "%s/other.key", dir);
    certificates_ready = make_certificate(good_cert, good_key, "IP:127.0.0.1,DNS:localhost") &&
                         make_certificate(other_cert, other_key, "DNS:other.example,IP:10.9.8.7");
}

static void remove_certificates(void) {
    char cmd[128];
    if (dir[0] != '\0') {
        snprintf(cmd, sizeof(cmd), "rm -rf %s", dir);
        if (system(cmd) != 0) { /* nothing to do */ }
    }
}

/**
 * Run one forwarded query against the HTTPS mock that presents @p presented, with the proxy trusting
 * @p trusted (NULL = SSL_CERT_FILE unset: the system trust store) and the URL host @p host.
 * @return the RCODE the client got (-1 if the setup or the query failed); *reached tells whether the
 *         upstream received the request.
 */
static int run_case(const char *presented, const char *presented_key, const char *trusted, const char *host,
                    bool insecure, bool *reached, long *took) {
    E2EProxy mock, proxy;
    char url[96], mock_port[16], proxy_port[16];
    uint8_t request[512], response[1024];
    size_t len = 0;
    int result = -1;

    if (trusted != NULL) {
        setenv("SSL_CERT_FILE", trusted, 1);
    } else {
        unsetenv("SSL_CERT_FILE");
    }
    int up = e2e_free_port();
    snprintf(mock_port, sizeof(mock_port), "%d", up);
    snprintf(url, sizeof(url), "https://%s:%d/dns-query", host, up);
    snprintf(proxy_port, sizeof(proxy_port), "%d", e2e_free_port());

    const char *mock_args[] = {mock_port, "0", presented, presented_key, NULL};
    const char *args[] = {"-u", url, "-p", proxy_port, "-w", "5", insecure ? "--insecure" : NULL, NULL};
    if (e2e_spawn(&mock, "build/mock_upstream", mock_args) && e2e_wait_for_text(&mock, "mock ready", 5000) &&
        e2e_proxy_start(&proxy, args)) {
        if (e2e_wait_for_text(&proxy, "listening on", 5000)) {
            ssize_t n = ed_ask(atoi(proxy_port), false, "tls.test", T_A, 1, request, &len, response,
                               sizeof(response), 8000, took);
            if (n >= 12) {
                result = RCODE_OF(response);
            }
        }
        e2e_proxy_stop(&proxy);
    }
    e2e_proxy_stop(&mock);
    *reached = ed_count_lines(mock.out, "REQ ") > 0;
    return result;
}

#define SKIP_WITHOUT_CERTIFICATES() \
    do { if (!certificates_ready) SKIPm("the `openssl` command could not create test certificates"); } while (0)

/* A certificate that is trusted through SSL_CERT_FILE and names the host: the query reaches the upstream and
 * is answered. Also with the host written as a name (localhost). */
TEST trusted_certificate_via_ssl_cert_file_is_accepted(void) {
    bool reached = false;
    long took = 0;

    SKIP_WITHOUT_CERTIFICATES();
    ASSERT_EQ_FMT(0, run_case(good_cert, good_key, good_cert, "127.0.0.1", false, &reached, &took), "%d");
    ASSERT(reached);
    ASSERT_EQ_FMT(0, run_case(good_cert, good_key, good_cert, "localhost", false, &reached, &took), "%d");
    ASSERT(reached);
    PASS();
}

/* "The upstream certificate chain ... MUST be verified": a certificate that the configured CA file does not
 * trust is refused; the upstream sees no request and the client gets SERVFAIL, at once. */
TEST untrusted_certificate_is_refused_with_servfail(void) {
    bool reached = true;
    long took = 0;

    SKIP_WITHOUT_CERTIFICATES();
    ASSERT_EQ_FMT(2, run_case(good_cert, good_key, other_cert, "127.0.0.1", false, &reached, &took), "%d");
    ASSERT_FALSE(reached);
    ASSERT(took < 3000);
    PASS();
}

/* "against SSL_CERT_FILE when set, otherwise the system trust store": without SSL_CERT_FILE the self-signed
 * test certificate is not trusted, so it is refused. */
TEST without_ssl_cert_file_the_system_store_is_used(void) {
    bool reached = true;
    long took = 0;

    SKIP_WITHOUT_CERTIFICATES();
    ASSERT_EQ_FMT(2, run_case(good_cert, good_key, NULL, "127.0.0.1", false, &reached, &took), "%d");
    ASSERT_FALSE(reached);
    PASS();
}

/* "... and hostname MUST be verified": a certificate that is trusted but does not name the host (it names
 * other.example and 10.9.8.7) is refused. */
TEST certificate_for_another_host_is_refused(void) {
    bool reached = true;
    long took = 0;

    SKIP_WITHOUT_CERTIFICATES();
    ASSERT_EQ_FMT(2, run_case(other_cert, other_key, other_cert, "127.0.0.1", false, &reached, &took), "%d");
    ASSERT_FALSE(reached);
    ASSERT_EQ_FMT(2, run_case(other_cert, other_key, other_cert, "localhost", false, &reached, &took), "%d");
    ASSERT_FALSE(reached);
    PASS();
}

/* "--insecure: disable TLS certificate and hostname verification": the same untrusted certificate and the
 * certificate for another host are accepted. */
TEST insecure_accepts_untrusted_and_mismatched_certificates(void) {
    bool reached = false;
    long took = 0;

    SKIP_WITHOUT_CERTIFICATES();
    ASSERT_EQ_FMT(0, run_case(good_cert, good_key, other_cert, "127.0.0.1", true, &reached, &took), "%d");   /* untrusted */
    ASSERT(reached);
    reached = false;
    ASSERT_EQ_FMT(0, run_case(other_cert, other_key, other_cert, "127.0.0.1", true, &reached, &took), "%d"); /* wrong host */
    ASSERT(reached);
    reached = false;
    ASSERT_EQ_FMT(0, run_case(good_cert, good_key, NULL, "127.0.0.1", true, &reached, &took), "%d");         /* no CA file */
    ASSERT(reached);
    PASS();
}

SUITE(tls) {
    RUN_TEST(trusted_certificate_via_ssl_cert_file_is_accepted);
    RUN_TEST(untrusted_certificate_is_refused_with_servfail);
    RUN_TEST(without_ssl_cert_file_the_system_store_is_used);
    RUN_TEST(certificate_for_another_host_is_refused);
    RUN_TEST(insecure_accepts_untrusted_and_mismatched_certificates);
}

GREATEST_MAIN_DEFS();

int main(int argc, char **argv) {
    GREATEST_MAIN_BEGIN();
    prepare_certificates();
    RUN_SUITE(tls);
    remove_certificates();
    GREATEST_MAIN_END();
}
