#include "dispatch.h"
#include "dns.h"
#include "http.h"
#include "tls.h"
#include <stdio.h>
#include <arpa/inet.h>  /* inet_ntop, ntohs */

/* EtherType constants (big-endian values in the Ethernet header) */
#define ET_IPV4  0x0800
#define ET_IPV6  0x86DD
#define ET_VLAN  0x8100  /* 802.1Q VLAN tag */

/* IP protocol numbers */
#define PROTO_UDP 17
#define PROTO_TCP  6

/* Ethernet header: 6 bytes dst MAC + 6 bytes src MAC + 2 bytes EtherType */
#define ETH_HDR_LEN  14
/* A VLAN tag inserts 4 bytes between the MACs and the real EtherType:
   2 bytes TCI (priority bits + VLAN ID) + 2 bytes real EtherType */
#define VLAN_TAG_LEN  4

static long g_matches = 0;

long dispatch_get_matches(void) { return g_matches; }

void dispatch(const struct pcap_pkthdr *hdr, const uint8_t *raw)
{
    uint32_t cap = hdr->caplen;  /* bytes actually captured; never read past this */

    /* ── Ethernet ──────────────────────────────────────────────────────────── */
    if (cap < ETH_HDR_LEN) return;  /* packet truncated before the header ends */

    /* Ethernet header: bytes 0–5 = dst MAC, bytes 6–11 = src MAC */
    const uint8_t *dst_mac_bytes = raw;
    const uint8_t *src_mac_bytes = raw + 6;

    /* EtherType is at bytes 12–13; the network sends it big-endian,
       so we assemble it manually rather than relying on host byte order */
    uint16_t ethertype = (uint16_t)((raw[12] << 8) | raw[13]);

    /* Point ip at the first byte after the Ethernet header */
    const uint8_t *ip  = raw + ETH_HDR_LEN;
    uint32_t       rem = cap - ETH_HDR_LEN;  /* bytes remaining after Ethernet */

    /* ── 802.1Q VLAN tag (optional) ────────────────────────────────────────── */
    if (ethertype == ET_VLAN) {
        /* The VLAN tag replaced the EtherType slot; the real EtherType
           is 4 bytes in (after 2 bytes of TCI) */
        if (rem < VLAN_TAG_LEN) return;
        ethertype = (uint16_t)((ip[2] << 8) | ip[3]);
        ip  += VLAN_TAG_LEN;
        rem -= VLAN_TAG_LEN;
    }

    /* ── IP header ─────────────────────────────────────────────────────────── */
    Packet     pkt;
    uint8_t    proto;          /* IP protocol number for the transport layer */
    const uint8_t *transport;  /* pointer to the start of the TCP or UDP header */
    uint32_t       trans_rem;  /* bytes remaining from transport header onward */

    if (ethertype == ET_IPV4) {
        if (rem < 20) return;  /* minimum IPv4 header is 20 bytes */

        /* The low 4 bits of byte 0 are the IHL (Internet Header Length)
           in 32-bit words; multiply by 4 to get bytes */
        uint8_t ihl = (uint8_t)((ip[0] & 0x0F) * 4);
        if (ihl < 20 || rem < ihl) return;  /* corrupt or truncated */

        proto = ip[9];  /* protocol field: 6 = TCP, 17 = UDP */

        /* src address at byte 12, dst address at byte 16 of the IPv4 header */
        inet_ntop(AF_INET, ip + 12, pkt.src_ip, sizeof(pkt.src_ip));
        inet_ntop(AF_INET, ip + 16, pkt.dst_ip, sizeof(pkt.dst_ip));

        transport = ip + ihl;
        trans_rem = rem - ihl;

    } else if (ethertype == ET_IPV6) {
        if (rem < 40) return;  /* IPv6 fixed header is always exactly 40 bytes */

        /* Next Header is the IPv6 equivalent of IPv4's protocol field.
           We only handle the simple case where it directly names TCP or UDP.
           IPv6 extension headers (routing, fragmentation, …) are skipped. */
        proto = ip[6];

        /* src address at byte 8, dst address at byte 24 of the IPv6 header */
        inet_ntop(AF_INET6, ip + 8,  pkt.src_ip, sizeof(pkt.src_ip));
        inet_ntop(AF_INET6, ip + 24, pkt.dst_ip, sizeof(pkt.dst_ip));

        transport = ip + 40;
        trans_rem = rem - 40;

    } else {
        return;  /* not IPv4 or IPv6 (e.g. ARP); nothing to do */
    }

    snprintf(pkt.src_mac, sizeof(pkt.src_mac),
             "%02x:%02x:%02x:%02x:%02x:%02x",
             src_mac_bytes[0], src_mac_bytes[1], src_mac_bytes[2],
             src_mac_bytes[3], src_mac_bytes[4], src_mac_bytes[5]);
    snprintf(pkt.dst_mac, sizeof(pkt.dst_mac),
             "%02x:%02x:%02x:%02x:%02x:%02x",
             dst_mac_bytes[0], dst_mac_bytes[1], dst_mac_bytes[2],
             dst_mac_bytes[3], dst_mac_bytes[4], dst_mac_bytes[5]);

    /* ── Transport layer ───────────────────────────────────────────────────── */
    if (proto == PROTO_UDP) {
        /* UDP header is exactly 8 bytes: src port, dst port, length, checksum */
        if (trans_rem < 8) return;

        uint16_t src_port = (uint16_t)((transport[0] << 8) | transport[1]);

        /* DNS payload starts immediately after the 8-byte UDP header */
        pkt.payload     = transport + 8;
        pkt.payload_len = (uint16_t)(trans_rem - 8);

        if (src_port == 53)
            g_matches += dns_handle(&pkt);

        /* Stage 7: else if (dst_port == 80) http_handle(&pkt); */

    } else if (proto == PROTO_TCP) {
        if (trans_rem < 20) return;  /* minimum TCP header is 20 bytes */

        /* The high 4 bits of byte 12 are the Data Offset (header length
           in 32-bit words); multiply by 4 to get bytes */
        uint8_t tcp_hdr_len = (uint8_t)((transport[12] >> 4) * 4);
        if (tcp_hdr_len < 20 || trans_rem < tcp_hdr_len) return;

        uint16_t dst_port = (uint16_t)((transport[2] << 8) | transport[3]);

        pkt.payload     = transport + tcp_hdr_len;
        pkt.payload_len = (uint16_t)(trans_rem - tcp_hdr_len);

        if (dst_port == 80)
            g_matches += http_handle(&pkt);
        else if (dst_port == 443)
            g_matches += tls_handle(&pkt);
    }
}
