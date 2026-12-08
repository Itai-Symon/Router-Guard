#pragma once
#include "dispatch.h"
#include <stdint.h>

/* Called by the dispatcher for every TCP/443 packet.
   Returns 1 if a watchlisted domain was found, 0 otherwise. */
int tls_handle(const Packet *pkt);

/* Parse a TLS ClientHello and extract the SNI hostname into out[].
   Returns 1 on success, 0 if the payload is not a ClientHello or has no SNI.
   Exposed for unit tests. */
int tls_parse_sni(const uint8_t *payload, uint16_t len,
                  char *out, size_t out_size);
