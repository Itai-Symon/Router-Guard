#pragma once
#include "dispatch.h"
#include <stdint.h>

/* Called by the dispatcher for every UDP/53 packet.
   Returns 1 if a watchlisted domain was found, 0 otherwise. */
int dns_handle(const Packet *pkt);

/* Exposed for unit tests; not part of the normal interface */
int dns_parse_name(const uint8_t *msg, uint16_t msg_len,
                   uint16_t offset, char *out, size_t out_size);
