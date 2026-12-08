#pragma once
#include "dispatch.h"
#include <stdint.h>

/* Called by the dispatcher for every TCP/80 packet.
   Returns 1 if a watchlisted domain was found, 0 otherwise. */
int http_handle(const Packet *pkt);

/* Extract the Host header value from an HTTP request payload into out[].
   Lowercases the result and strips any port suffix (e.g. "host:8080" → "host").
   Returns 1 on success, 0 if no valid Host header was found.
   Exposed for unit tests. */
int http_parse_host(const uint8_t *payload, uint16_t len,
                    char *out, size_t out_size);
