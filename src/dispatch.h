#pragma once
#include <stdint.h>
#include <pcap.h>

/*
 * Fields extracted from the packet headers and passed to each protocol handler.
 * The handler receives the payload pointer and length for its own layer, plus
 * the client's IP and MAC so it can include them in alerts later.
 */
typedef struct {
    char           src_ip[46];   /* sender's IP — the client for HTTP/TLS, the resolver for DNS */
    char           dst_ip[46];   /* receiver's IP — the client for DNS responses                 */
    char           src_mac[18];  /* "xx:xx:xx:xx:xx:xx", NUL-terminated                         */
    const uint8_t *payload;      /* first byte of the protocol payload (after UDP/TCP hdr)       */
    uint16_t       payload_len;  /* bytes available from payload to end of capture                */
} Packet;

void dispatch(const struct pcap_pkthdr *hdr, const uint8_t *raw);
