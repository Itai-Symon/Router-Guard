#include "tls.h"
#include "domainlist.h"
#include "alert.h"
#include <stdio.h>
#include <string.h>

#define TLS_HANDSHAKE    0x16  /* Content-Type value for a Handshake record */
#define TLS_CLIENT_HELLO 0x01  /* Handshake message type for ClientHello    */
#define EXT_SNI          0x0000 /* TLS extension type for Server Name Indication */

/*
 * Parse a TLS ClientHello from payload[0..len-1] and write the SNI
 * hostname into out[0..out_size-1].
 *
 * We walk through the fixed and variable-length ClientHello fields one by
 * one, bounds-checking every read.  On any malformed or truncated input we
 * return 0 immediately — the packet is untrusted.
 *
 * Returns 1 and fills out[] on success, 0 otherwise.
 */
int tls_parse_sni(const uint8_t *p, uint16_t len,
                  char *out, size_t out_size)
{
    /* ── TLS record header (5 bytes) ───────────────────────────────── */
    if (len < 5) return 0;
    if (p[0] != TLS_HANDSHAKE) return 0;  /* not a Handshake record */

    /* Record length tells us how many bytes follow the 5-byte header.
       If the ClientHello spans multiple TCP segments we may have less;
       clamp avail to what was actually captured. */
    uint16_t record_len = (uint16_t)((p[3] << 8) | p[4]);
    uint16_t avail = (5 + record_len <= len)
                     ? (uint16_t)(5 + record_len)
                     : len;

    /* ── Handshake header (4 bytes: type + 3-byte length) ──────────── */
    if (avail < 9) return 0;
    if (p[5] != TLS_CLIENT_HELLO) return 0;  /* ServerHello etc. → skip */

    /* ── ClientHello body starts at offset 9 ───────────────────────── */
    uint16_t off = 9;

    /* Skip client version (2 bytes) + Random (32 bytes) = 34 bytes total */
    if (off + 34 > avail) return 0;
    off += 34;

    /* Skip Session ID: 1-byte length prefix + data */
    if (off + 1 > avail) return 0;
    uint8_t sid_len = p[off++];
    if (off + sid_len > avail) return 0;
    off += sid_len;

    /* Skip Cipher Suites: 2-byte length prefix + data */
    if (off + 2 > avail) return 0;
    uint16_t cipher_len = (uint16_t)((p[off] << 8) | p[off + 1]);
    off += 2;
    if (off + cipher_len > avail) return 0;
    off += cipher_len;

    /* Skip Compression Methods: 1-byte length prefix + data */
    if (off + 1 > avail) return 0;
    uint8_t comp_len = p[off++];
    if (off + comp_len > avail) return 0;
    off += comp_len;

    /* ── Extensions ─────────────────────────────────────────────────── */
    if (off + 2 > avail) return 0;
    uint16_t ext_total = (uint16_t)((p[off] << 8) | p[off + 1]);
    off += 2;

    uint16_t ext_end = off + ext_total;
    if (ext_end > avail) ext_end = avail;  /* clamp if truncated */

    /* Walk the extension list; each entry: type(2) + length(2) + data */
    while (off + 4 <= ext_end) {
        uint16_t ext_type = (uint16_t)((p[off]     << 8) | p[off + 1]);
        uint16_t ext_len  = (uint16_t)((p[off + 2] << 8) | p[off + 3]);
        off += 4;

        if (ext_len > ext_end - off) break;  /* extension overruns buffer */

        if (ext_type == EXT_SNI) {
            /*
             * SNI extension data layout:
             *   [0-1]  Server Name List length
             *   [2]    Server Name Type: 0x00 = host_name
             *   [3-4]  Server Name length
             *   [5+]   Server Name bytes (not NUL-terminated)
             */
            if (ext_len < 5) break;
            if (p[off + 2] != 0x00) break;  /* only handle host_name type */

            uint16_t name_len = (uint16_t)((p[off + 3] << 8) | p[off + 4]);
            if (name_len > ext_end - off - 5) break;
            if (name_len >= out_size) name_len = (uint16_t)(out_size - 1);

            memcpy(out, p + off + 5, name_len);
            out[name_len] = '\0';

            /* Lowercase for consistent matching */
            for (size_t i = 0; i < name_len; i++)
                if (out[i] >= 'A' && out[i] <= 'Z') out[i] |= 0x20;

            return 1;
        }

        off += ext_len;
    }

    return 0;  /* no SNI extension found */
}

int tls_handle(const Packet *pkt)
{
    char domain[256];
    if (!tls_parse_sni(pkt->payload, pkt->payload_len, domain, sizeof(domain)))
        return 0;

    if (domainlist_is_active() && !domainlist_match(domain)) return 0;

    printf("TLS   client=%-15s  domain=%s\n", pkt->src_ip, domain);
    alert_enqueue(pkt->src_ip, pkt->src_mac, domain, "tls");
    return 1;
}
