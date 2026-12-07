#include <stdio.h>
#include <string.h>
#include <stdint.h>
#include "tls.h"

static int failures = 0;

static void check(const char *name, int cond)
{
    printf("[%s] %s\n", cond ? "PASS" : "FAIL", name);
    if (!cond) failures++;
}

/*
 * Minimal TLS ClientHello for "google.com"
 *
 * Byte map:
 *   [0]       0x16        TLS record type: Handshake
 *   [1-2]     0x03 0x01   Record version (TLS 1.0 — legacy field)
 *   [3-4]     0x00 0x42   Record length: 66 bytes follow
 *   [5]       0x01        Handshake type: ClientHello
 *   [6-8]     0x00 0x00 0x3E  Handshake length: 62
 *   [9-10]    0x03 0x03   Client version (TLS 1.2 — legacy field)
 *   [11-42]   32 × 0x00   Random
 *   [43]      0x00        Session ID length: 0
 *   [44-45]   0x00 0x02   Cipher suites length: 2
 *   [46-47]   0x13 0x01   TLS_AES_128_GCM_SHA256
 *   [48]      0x01        Compression methods length: 1
 *   [49]      0x00        No compression
 *   [50-51]   0x00 0x13   Extensions total length: 19
 *   [52-53]   0x00 0x00   Extension type: SNI
 *   [54-55]   0x00 0x0F   Extension length: 15
 *   [56-57]   0x00 0x0D   Server name list length: 13
 *   [58]      0x00        Server name type: host_name
 *   [59-60]   0x00 0x0A   Server name length: 10
 *   [61-70]   "google.com"
 */
static const uint8_t CLIENTHELLO_GOOGLE[] = {
    0x16, 0x03, 0x01, 0x00, 0x42,
    0x01, 0x00, 0x00, 0x3E,
    0x03, 0x03,
    0x00,0x00,0x00,0x00, 0x00,0x00,0x00,0x00,
    0x00,0x00,0x00,0x00, 0x00,0x00,0x00,0x00,
    0x00,0x00,0x00,0x00, 0x00,0x00,0x00,0x00,
    0x00,0x00,0x00,0x00, 0x00,0x00,0x00,0x00,
    0x00,
    0x00, 0x02, 0x13, 0x01,
    0x01, 0x00,
    0x00, 0x13,
    0x00, 0x00, 0x00, 0x0F,
    0x00, 0x0D,
    0x00,
    0x00, 0x0A,
    'g','o','o','g','l','e','.','c','o','m'
};

/* ── tests ──────────────────────────────────────────────────────────── */

static void test_valid_sni(void)
{
    char out[256];
    int ok = tls_parse_sni(CLIENTHELLO_GOOGLE, sizeof(CLIENTHELLO_GOOGLE),
                           out, sizeof(out));
    check("valid: returns 1",             ok == 1);
    check("valid: extracts google.com",   strcmp(out, "google.com") == 0);
}

static void test_not_handshake(void)
{
    /* Content-Type 0x17 = Application Data (encrypted payload), not Handshake */
    static const uint8_t pkt[] = { 0x17, 0x03, 0x03, 0x00, 0x05,
                                    0x01, 0x02, 0x03, 0x04, 0x05 };
    char out[256];
    int ok = tls_parse_sni(pkt, sizeof(pkt), out, sizeof(out));
    check("app data: returns 0", ok == 0);
}

static void test_server_hello(void)
{
    /* Handshake type 0x02 = ServerHello — we should ignore it */
    uint8_t pkt[71];
    memcpy(pkt, CLIENTHELLO_GOOGLE, sizeof(pkt));
    pkt[5] = 0x02;  /* change ClientHello → ServerHello */
    char out[256];
    int ok = tls_parse_sni(pkt, sizeof(pkt), out, sizeof(out));
    check("server hello: returns 0", ok == 0);
}

static void test_truncated(void)
{
    char out[256];
    /* Feed only the first 20 bytes — not enough to reach extensions */
    int ok = tls_parse_sni(CLIENTHELLO_GOOGLE, 20, out, sizeof(out));
    check("truncated: returns 0", ok == 0);
}

static void test_no_sni_extension(void)
{
    /*
     * Replace the SNI extension type (0x00 0x00) with an unknown type
     * (0xFF 0xFF) so the parser finds no SNI.
     */
    uint8_t pkt[71];
    memcpy(pkt, CLIENTHELLO_GOOGLE, sizeof(pkt));
    pkt[52] = 0xFF;
    pkt[53] = 0xFF;
    char out[256];
    int ok = tls_parse_sni(pkt, sizeof(pkt), out, sizeof(out));
    check("no SNI ext: returns 0", ok == 0);
}

static void test_uppercase_sni(void)
{
    uint8_t pkt[71];
    memcpy(pkt, CLIENTHELLO_GOOGLE, sizeof(pkt));
    /* Uppercase the SNI bytes */
    pkt[61] = 'G'; pkt[62] = 'O'; pkt[63] = 'O';
    pkt[64] = 'G'; pkt[65] = 'L'; pkt[66] = 'E';
    char out[256];
    tls_parse_sni(pkt, sizeof(pkt), out, sizeof(out));
    check("uppercase: lowercased in output", strcmp(out, "google.com") == 0);
}

int main(void)
{
    test_valid_sni();
    test_not_handshake();
    test_server_hello();
    test_truncated();
    test_no_sni_extension();
    test_uppercase_sni();

    printf("\n%d failure(s)\n", failures);
    return failures > 0 ? 1 : 0;
}
