/**
 * @file        doh.c
 * @brief       DNS over HTTPS client implementation
 * @author      Andrej Bližnák (xblizna00)
 * @date        8.11.2026
 * @details     Sends DNS queries over HTTP(S) using libcurl
 *              and validates upstream DNS responses.
 */
#include "doh.h"

/** @brief Store received HTTP response bytes in the buffer. */
static size_t doh_write_callback(char *ptr, size_t size, size_t nmemb, void *userdata) {
    DohBuffer *buffer = userdata;
    //- integer overflow protection
    if (size != 0 && nmemb > SIZE_MAX/size) {
        return 0;
    }
    //- Number of bytes, taht libcurl sends
    size_t total = size * nmemb;
    //- Capacity control -> new resposne must be storable inside buffer
    if (buffer->length > buffer->capacity) {
        return 0;
    }
    if (total > buffer->capacity - buffer->length) {
        return 0;
    }
    //- Add new bytes right behind the existing ones
    memcpy(buffer->data + buffer->length, ptr, total);
    buffer->length += total;

    return total;
}
//============================================================
/** @brief Configure the libcurl DoH request. */
static bool doh_setup(DohContext *ctx, const Config *config, const uint8_t *request, size_t request_len) {
    //- HTTP request (DoH resolver address, method=POST, DNS message in binary, exact size of binary body)
    if (curl_easy_setopt(ctx->curl, CURLOPT_URL, config->url) != CURLE_OK ||
        curl_easy_setopt(ctx->curl, CURLOPT_POST, 1L) != CURLE_OK ||
        curl_easy_setopt(ctx->curl, CURLOPT_POSTFIELDS, request) != CURLE_OK ||
        curl_easy_setopt(ctx->curl, CURLOPT_POSTFIELDSIZE_LARGE,(curl_off_t)request_len) != CURLE_OK) {
        return false;
    }

    //- Response callback (When a response comes, call doh_write_callback with a buffer)
    if (curl_easy_setopt(ctx->curl, CURLOPT_WRITEFUNCTION, doh_write_callback) != CURLE_OK ||
        curl_easy_setopt(ctx->curl, CURLOPT_WRITEDATA, &ctx->buffer) != CURLE_OK) {
        return false;
    }

    //- HTTP headers
    //- Sending Binary DNS message
    struct curl_slist *tmp = curl_slist_append(ctx->headers, "Content-Type: application/dns-message");
    if (tmp == NULL) {
        return false;
    }
    ctx->headers = tmp;
    //- Receiving Binary DNS message inside response
    tmp = curl_slist_append(ctx->headers, "Accept: application/dns-message");
    if (tmp == NULL) {
        return false;
    }
    ctx->headers = tmp;

    //- Timeout by '-w' CLI arg, verify TLS certificate and server name, and followers
    if (curl_easy_setopt(ctx->curl, CURLOPT_HTTPHEADER, ctx->headers) != CURLE_OK ||
        curl_easy_setopt(ctx->curl, CURLOPT_TIMEOUT, config->timeout) != CURLE_OK ||
        curl_easy_setopt(ctx->curl, CURLOPT_SSL_VERIFYPEER, config->insecure ? 0L : 1L) != CURLE_OK ||
        curl_easy_setopt(ctx->curl, CURLOPT_SSL_VERIFYHOST, config->insecure ? 0L : 2L) != CURLE_OK ||
        curl_easy_setopt(ctx->curl, CURLOPT_FOLLOWLOCATION, 0L) != CURLE_OK) {
        return false;
    }

    //- Custom CA certificate
    const char *ca_file = getenv("SSL_CERT_FILE");
    if (!config->insecure && ca_file != NULL && ca_file[0] != '\0') {
        if (curl_easy_setopt(ctx->curl, CURLOPT_CAINFO, ca_file) != CURLE_OK) {
            return false;
        }
    }

    return true;
}
//============================================================
/** @brief Perform HTTP request and check for a 2xx response. */
static bool doh_perform(CURL *curl) {
    //- Perform HTTP request and accept only successful 2xx responses
    CURLcode result = curl_easy_perform(curl);

    long http_status = 0;
    if (result == CURLE_OK) {
        result = curl_easy_getinfo(curl, CURLINFO_RESPONSE_CODE, &http_status);
    }

    return (result == CURLE_OK && http_status >= 200 && http_status < 300);
}
//============================================================
/**
 * @brief Forward a DNS query to the DoH upstream.
 *
 * @param config Proxy configuration.
 * @param request Original DNS query.
 * @param request_len Query length.
 * @param response Output buffer.
 * @param capacity Response buffer capacity.
 * @param response_len Output response length.
 * @return True on success, false on failure.
 */
bool doh_query(const Config *config, const uint8_t *request, size_t request_len, uint8_t *response,
               size_t capacity, size_t *response_len) {
    //- Parameters validation
    if (config == NULL || request == NULL || response == NULL) {
        return false;
    }

    if (response_len == NULL || request_len < 12 || request_len > 65535) {
        return false;
    }

    if (config->url == NULL || capacity < 12 || config->timeout < 1) {
        return false;
    }
    *response_len = 0;

    //- Question we expect to find in the upstream answer
    DNSQuestion question;
    size_t question_end = 0;
    if (!dns_parse_question(request, request_len, &question, &question_end)) {
        return false;
    }

    //- Create copy of original message
    uint8_t dns_request[65535];
    memcpy(dns_request, request, request_len);
    //- Set upstream DNS ID to '0'
    dns_request[0] = 0;
    dns_request[1] = 0;

    //- Initialize DOH context
    DohContext ctx;
    ctx.curl = curl_easy_init(); //- libcurl handle
    ctx.headers = NULL;          //- List for HTTP headers
    ctx.buffer.data = response;  //- Store received DNS response here
    ctx.buffer.capacity = capacity < 65535 ? capacity : 65535;
    ctx.buffer.length = 0;       //- No bytes received yet
    
    if (ctx.curl == NULL) {
        return false;
    }

    //- Set HTTP, TLS, timeout and callback
    if(!doh_setup(&ctx, config, dns_request, request_len)) {
        curl_slist_free_all(ctx.headers);
        curl_easy_cleanup(ctx.curl);
        return false;
    }
    //- DoH
    if(!doh_perform(ctx.curl)) {
        curl_slist_free_all(ctx.headers);
        curl_easy_cleanup(ctx.curl);
        return false;
    }
    //- Validate received DNS response
    if(!dns_validate_response(response, ctx.buffer.length, &question)) {
        curl_slist_free_all(ctx.headers);
        curl_easy_cleanup(ctx.curl);
        return false;
    }
    //- Restores original client ID 
    response[0] = request[0];
    response[1] = request[1];
    *response_len = ctx.buffer.length;

    //- Free HTTP headers and libcurl handle
    curl_slist_free_all(ctx.headers);
    curl_easy_cleanup(ctx.curl);

    return true;
}
