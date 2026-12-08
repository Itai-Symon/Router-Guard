#pragma once
#include <stdint.h>
#include <pcap.h>

/*
 * Fields extracted from the packet headers and passed to each protocol handler.
 * The handler receives the payload pointer and length for its own layer, plus
 * the client's IP and MAC so it can include them in alerts later.
 */
typedef struct {
    char           src_ip[46];   /* sender's IP  — client for HTTP/TLS, resolver for DNS */
    char           dst_ip[46];   /* receiver's IP — client for DNS responses              */
    char           src_mac[18];  /* sender's MAC  — client for HTTP/TLS                  */
    char           dst_mac[18];  /* receiver's MAC — client for DNS responses             */
    const uint8_t *payload;      /* first byte of the protocol payload (after UDP/TCP hdr) */
    uint16_t       payload_len;  /* bytes available from payload to end of capture          */
} Packet;

void dispatch(const struct pcap_pkthdr *hdr, const uint8_t *raw);

/* Total number of packets that matched a watchlisted domain. */
long dispatch_get_matches(void);
