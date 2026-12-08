#include "http.h"
#include "domainlist.h"
#include "alert.h"
#include <stdio.h>
#include <string.h>

/* HTTP request methods. We only process packets that start with one of these;
   response packets ("HTTP/1.1 200 OK") don't carry a Host header. */
static const char *HTTP_METHODS[] = {
    "GET ", "POST ", "HEAD ", "PUT ", "DELETE ", "OPTIONS ", "PATCH ", NULL
};

/*
 * Search for needle in buf[0..len-1].
 * Returns a pointer to the first byte AFTER the match, or NULL if not found.
 */
static const uint8_t *find_bytes(const uint8_t *buf, uint16_t len,
                                  const char *needle)
{
    uint16_t nlen = (uint16_t)strlen(needle);
    if (len < nlen) return NULL;
    uint16_t limit = len - nlen;
    for (uint16_t i = 0; i <= limit; i++)
        if (memcmp(buf + i, needle, nlen) == 0)
            return buf + i + nlen;
    return NULL;
}

int http_parse_host(const uint8_t *payload, uint16_t len,
                    char *out, size_t out_size)
{
    if (len < 4) return 0;

    /* Confirm this looks like an HTTP request, not a response or mid-stream data */
    int is_request = 0;
    for (int i = 0; HTTP_METHODS[i]; i++) {
        size_t mlen = strlen(HTTP_METHODS[i]);
        if (len >= (uint16_t)mlen && memcmp(payload, HTTP_METHODS[i], mlen) == 0) {
            is_request = 1;
            break;
        }
    }
    if (!is_request) return 0;

    /* The Host header sits on its own line: "\r\nHost: <value>\r\n".
       Searching for "\r\nHost: " avoids matching "Host:" inside a URL path. */
    const uint8_t *host = find_bytes(payload, len, "\r\nHost: ");
    if (!host) return 0;

    /* Copy the header value until \r, \n, or end of captured data */
    uint16_t remaining = (uint16_t)(len - (uint16_t)(host - payload));
    size_t   out_pos   = 0;
    while (out_pos < remaining && out_pos < out_size - 1 &&
           host[out_pos] != '\r' && host[out_pos] != '\n') {
        out[out_pos] = (char)host[out_pos];
        out_pos++;
    }
    out[out_pos] = '\0';

    if (out[0] == '\0') return 0;

    /* Strip port if present: "example.com:8080" → "example.com" */
    char *colon = strrchr(out, ':');
    if (colon) *colon = '\0';

    /* Lowercase for consistent domain matching */
    for (char *p = out; *p; p++)
        if (*p >= 'A' && *p <= 'Z') *p |= 0x20;

    return 1;
}

int http_handle(const Packet *pkt)
{
    char domain[256];
    if (!http_parse_host(pkt->payload, pkt->payload_len, domain, sizeof(domain)))
        return 0;

    if (domainlist_is_active() && !domainlist_match(domain)) return 0;

    printf("HTTP  client=%-15s  domain=%s\n", pkt->src_ip, domain);
    alert_enqueue(pkt->src_ip, pkt->src_mac, domain, "http");
    return 1;
}
