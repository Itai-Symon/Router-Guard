#include "dns.h"
#include "domainlist.h"
#include "alert.h"
#include <stdio.h>
#include <string.h>
#include <arpa/inet.h>  /* inet_ntop */

#define DNS_TYPE_A    1
#define DNS_TYPE_AAAA 28

/* How many compression pointer hops we'll follow before giving up.
   Protects against crafted packets with pointer cycles. */
#define MAX_JUMPS 10

/*
 * Decode a DNS name starting at msg[offset] into out[0..out_size-1].
 *
 * DNS names are encoded as a sequence of length-prefixed labels ending
 * with a zero byte:  \x06google\x03com\x00  → "google.com"
 *
 * A compression pointer replaces a label sequence with a 2-byte back-
 * reference.  The top 2 bits are both 1 (0xC0), and the remaining 14
 * bits give the byte offset within this DNS message to jump to.
 *
 * Returns the offset of the first byte AFTER the name in the original
 * stream (after the zero byte, or after the 2-byte pointer).
 * Returns -1 on any error (truncated, loop, out-of-bounds).
 */
int dns_parse_name(const uint8_t *msg, uint16_t msg_len,
                   uint16_t offset, char *out, size_t out_size)
{
    int    jumps   = 0;
    int    jumped  = 0;   /* have we followed at least one pointer? */
    int    end_pos = -1;  /* where the caller should resume reading  */
    size_t opos    = 0;   /* write cursor in out[]                   */
    int    first   = 1;   /* suppress the leading dot on the first label */

    while (1) {
        if (offset >= msg_len) return -1;

        uint8_t b = msg[offset];

        if ((b & 0xC0) == 0xC0) {
            /* ── Compression pointer ──────────────────────────────── */
            if (offset + 1 >= msg_len) return -1;

            /* Before the first jump, record where the original stream
               resumes: right after the 2-byte pointer. */
            if (!jumped) end_pos = offset + 2;

            if (++jumps > MAX_JUMPS) return -1;  /* loop guard */

            /* Target offset: low 6 bits of b, plus all 8 bits of next byte */
            uint16_t ptr = (uint16_t)(((b & 0x3F) << 8) | msg[offset + 1]);
            if (ptr >= msg_len) return -1;

            offset = ptr;
            jumped = 1;
            continue;
        }

        if (b == 0) {
            /* ── End of name ─────────────────────────────────────── */
            if (!jumped) end_pos = offset + 1;
            out[opos] = '\0';
            /* DNS names are case-insensitive; lowercase for consistent matching */
            for (size_t i = 0; i < opos; i++)
                if (out[i] >= 'A' && out[i] <= 'Z') out[i] |= 0x20;
            return end_pos;
        }

        /* ── Regular label: b is the byte count ─────────────────── */
        offset++;                               /* skip the length byte */
        if (offset + b > msg_len) return -1;    /* label extends past capture */

        if (!first) {
            if (opos + 1 >= out_size) return -1;
            out[opos++] = '.';
        }
        first = 0;

        if (opos + b >= out_size) return -1;    /* label won't fit in out[] */
        memcpy(out + opos, msg + offset, b);
        opos   += b;
        offset += b;
    }
}

int dns_handle(const Packet *pkt)
{
    const uint8_t *msg = pkt->payload;
    uint16_t       len = pkt->payload_len;

    /* ── DNS header (12 bytes) ──────────────────────────────────────── */
    if (len < 12) return 0;

    /* Bit 15 of the Flags field is the QR bit: 0 = query, 1 = response.
       We sniff responses because that's where the resolved IPs appear. */
    uint16_t flags = (uint16_t)((msg[2] << 8) | msg[3]);
    if (!(flags & 0x8000)) return 0;

    uint16_t qdcount = (uint16_t)((msg[4] << 8) | msg[5]);
    uint16_t ancount = (uint16_t)((msg[6] << 8) | msg[7]);
    if (qdcount == 0 || ancount == 0) return 0;

    /* ── Question section ───────────────────────────────────────────── */
    uint16_t offset = 12;

    /* The question name is the domain the client originally asked for */
    char qname[256];
    int next = dns_parse_name(msg, len, offset, qname, sizeof(qname));
    if (next < 0) return 0;
    offset = (uint16_t)next;

    /* Skip QTYPE (2 bytes) + QCLASS (2 bytes) */
    if (offset + 4 > len) return 0;
    offset += 4;

    /* If a domain list is loaded, ignore responses for domains not on it.
       If no list is loaded (no -d flag), print everything — useful for testing. */
    if (domainlist_is_active() && !domainlist_match(qname)) return 0;

    /* Alert once per DNS response — the domain is what matters, not individual IPs.
       dst_ip/dst_mac = the querying client (receiver of the DNS response). */
    alert_enqueue(pkt->dst_ip, pkt->dst_mac, qname, "dns");

    /* ── Answer section ─────────────────────────────────────────────── */
    for (uint16_t i = 0; i < ancount && offset < len; i++) {

        /* Each answer record starts with a name (usually a compression
           pointer back to the question name) */
        char aname[256];
        next = dns_parse_name(msg, len, offset, aname, sizeof(aname));
        if (next < 0) break;
        offset = (uint16_t)next;

        /* Resource record fixed part:
           TYPE(2) + CLASS(2) + TTL(4) + RDLENGTH(2) = 10 bytes */
        if (offset + 10 > len) break;
        uint16_t rtype    = (uint16_t)((msg[offset]     << 8) | msg[offset + 1]);
        uint16_t rdlength = (uint16_t)((msg[offset + 8] << 8) | msg[offset + 9]);
        offset += 10;

        if (offset + rdlength > len) break;

        char resolved[46];

        if (rtype == DNS_TYPE_A && rdlength == 4) {
            inet_ntop(AF_INET, msg + offset, resolved, sizeof(resolved));
            printf("DNS  client=%-15s  domain=%-40s  A=%s\n",
                   pkt->dst_ip, qname, resolved);

        } else if (rtype == DNS_TYPE_AAAA && rdlength == 16) {
            inet_ntop(AF_INET6, msg + offset, resolved, sizeof(resolved));
            printf("DNS  client=%-15s  domain=%-40s  AAAA=%s\n",
                   pkt->dst_ip, qname, resolved);
        }
        /* CNAME, MX, TXT, etc. are skipped — only resolved IPs matter */

        offset += rdlength;
    }
    return 1;
}
