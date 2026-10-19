#include "doh.h"

static size_t doh_write_callback(char *ptr, size_t size, size_t nmemb, void *userdata) {
    DohBuffer *buffer = userdata;

    if (size != 0 && nmemb > SIZE_MAX/size) {
        return 0;
    }

    size_t total = size * nmemb;

    if (buffer->length > buffer->capacity) {
        return 0;
    }
    if (total > buffer->capacity - buffer->length) {
        return 0;
    }

    memcpy(buffer->data + buffer->length, ptr, total);
    buffer->length += total;

    return total;
}

bool doh_query(const Config *config, const uint8_t *request, size_t request_len, uint8_t *response,
               size_t capacity, size_t *response_len) {
    if (config == NULL || request == NULL || response == NULL ||
        response_len == NULL || request_len < 12 || request_len > 65535) {
        return false;
    }
    *response_len = 0;
    
    CURL *curl = curl_easy_init();
    if(curl == NULL) {
        return false;
    }

    DohBuffer buffer = {
        .data = response,
        .capacity = capacity,
        .length = 0
    };

    curl_easy_setopt(curl, CURLOPT_URL, config->url);
    curl_easy_setopt(curl, CURLOPT_POST, 1L);

    uint8_t dns_request[65535];
    memcpy(dns_request, request, request_len);

    dns_request[0] = 0;
    dns_request[1] = 0;

    curl_easy_setopt(curl, CURLOPT_POSTFIELDS, dns_request);
    curl_easy_setopt(curl, CURLOPT_POSTFIELDSIZE_LARGE, (curl_off_t)request_len);

    curl_easy_setopt(curl, CURLOPT_WRITEFUNCTION, doh_write_callback);
    curl_easy_setopt(curl, CURLOPT_WRITEDATA, &buffer);

    struct curl_slist *headers = NULL;
    headers = curl_slist_append(headers, "Content-Type: application/dns-message");
    if (headers == NULL) {
        curl_easy_cleanup(curl);
        return false;
    }

    struct curl_slist *tmp = NULL;
    tmp = curl_slist_append(headers, "Accept: application/dns-message");
    if (tmp == NULL) {
        curl_slist_free_all(headers);
        curl_easy_cleanup(curl);
        return false;
    }

    headers = tmp;

    curl_easy_setopt(curl, CURLOPT_HTTPHEADER, headers);
    curl_easy_setopt(curl, CURLOPT_TIMEOUT, config->timeout);
    curl_easy_setopt(curl, CURLOPT_SSL_VERIFYPEER, config->insecure ? 0L : 1L);
    curl_easy_setopt(curl, CURLOPT_SSL_VERIFYHOST, config->insecure ? 0L : 2L);
    curl_easy_setopt(curl, CURLOPT_FOLLOWLOCATION, 0L);
    curl_easy_setopt(curl, CURLOPT_HTTP_VERSION, CURL_HTTP_VERSION_1_1);

    curl_easy_setopt(curl, CURLOPT_NOSIGNAL, 1L);
    const char *ca_file = getenv("SSL_CERT_FILE");
    if (ca_file != NULL && ca_file[0] != '\0') {
        curl_easy_setopt(curl, CURLOPT_CAINFO, ca_file);
    }

    CURLcode result = curl_easy_perform(curl);

    long http_status = 0;
    if (result == CURLE_OK) {
        result = curl_easy_getinfo(curl, CURLINFO_RESPONSE_CODE, &http_status);
    }

    bool success = (result == CURLE_OK && http_status >= 200 && http_status < 300);

    if (success) {
        if (buffer.length < 12 || buffer.length > 65535) {
            success = false;
        }
        else if ((response[2] & 0x80) == 0) {
            success = false; // QR must be 1
        }
        else if ((response[2] & 0x78) != 0) {
            success = false; // OPCODE must be QUERY
        }
        else if (response[4] != 0 || response[5] != 1) {
            success = false; // QDCOUNT must be 1
        }
    }
    if (success) {
        response[0] = request[0];
        response[1] = request[1];
        *response_len = buffer.length;
    }

    curl_slist_free_all(headers);
    curl_easy_cleanup(curl);

    return success;
}