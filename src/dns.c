#include "dns.h"
#include <stdio.h>

/* Stub: print the raw facts we extracted from the headers.
   Stage 4 will replace this with real DNS message parsing. */
void dns_handle(const Packet *pkt)
{
    printf("DNS  src=%-40s  mac=%s  payload=%u bytes\n",
           pkt->src_ip, pkt->src_mac, pkt->payload_len);
}
