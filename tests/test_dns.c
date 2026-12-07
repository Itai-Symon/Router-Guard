#include <stdio.h>
#include <string.h>
#include <stdint.h>
#include "dns.h"

static int failures = 0;

static void check(const char *name, int cond)
{
    printf("[%s] %s\n", cond ? "PASS" : "FAIL", name);
    if (!cond) failures++;
}

/* ── dns_parse_name tests ───────────────────────────────────────────── */

static void test_simple_name(void)
{
    /* "google.com" in DNS label format: \x06google\x03com\x00 */
    static const uint8_t msg[] = {
        0x06, 'g','o','o','g','l','e',
        0x03, 'c','o','m',
        0x00
    };
    char out[256];
    int next = dns_parse_name(msg, sizeof(msg), 0, out, sizeof(out));

    check("simple: returns offset past the zero terminator",
          next == (int)sizeof(msg));
    check("simple: decodes to google.com",
          strcmp(out, "google.com") == 0);
}

static void test_compression_pointer(void)
{
    /*
     * Layout:
     *   offset  0: "google.com" in label form (12 bytes)
     *   offset 12: 0xC0 0x00 — pointer back to offset 0
     *
     * Parsing the name starting at offset 12 should:
     *   - consume 2 bytes (the pointer itself)
     *   - return offset 14
     *   - resolve to "google.com"
     */
    static const uint8_t msg[] = {
        0x06, 'g','o','o','g','l','e',   /* offset 0  */
        0x03, 'c','o','m',               /* offset 7  */
        0x00,                            /* offset 11 */
        0xC0, 0x00                       /* offset 12: pointer to 0 */
    };
    char out[256];
    int next = dns_parse_name(msg, sizeof(msg), 12, out, sizeof(out));

    check("compression: returns offset past the 2-byte pointer",
          next == 14);
    check("compression: resolves to google.com",
          strcmp(out, "google.com") == 0);
}

static void test_pointer_cycle(void)
{
    /* 0xC0 0x00 at offset 0 points to offset 0 — infinite loop */
    static const uint8_t msg[] = { 0xC0, 0x00 };
    char out[256];
    int next = dns_parse_name(msg, sizeof(msg), 0, out, sizeof(out));

    check("cycle: returns -1 when jump limit exceeded", next == -1);
}

static void test_truncated_label(void)
{
    /* Length byte says 10, but only 3 bytes follow */
    static const uint8_t msg[] = { 0x0A, 'a', 'b', 'c' };
    char out[256];
    int next = dns_parse_name(msg, sizeof(msg), 0, out, sizeof(out));

    check("truncated: returns -1 when label extends past buffer", next == -1);
}

static void test_lowercase(void)
{
    /* Domain names are case-insensitive; we always lowercase the output */
    static const uint8_t msg[] = {
        0x06, 'G','O','O','G','L','E',
        0x03, 'C','O','M',
        0x00
    };
    char out[256];
    dns_parse_name(msg, sizeof(msg), 0, out, sizeof(out));

    check("lowercase: uppercase input is normalised to lowercase",
          strcmp(out, "google.com") == 0);
}

/* ── dns_handle integration test ────────────────────────────────────── */

static void test_a_record(void)
{
    /*
     * Complete DNS response: google.com → 142.250.80.46
     *
     * Header (12 bytes)
     *   ID=0x1234, Flags=0x8180 (response, RD set, RA set),
     *   QDCOUNT=1, ANCOUNT=1, NSCOUNT=0, ARCOUNT=0
     *
     * Question (16 bytes, starts at offset 12)
     *   Name: \x06google\x03com\x00, QTYPE=A(1), QCLASS=IN(1)
     *
     * Answer (16 bytes, starts at offset 28)
     *   Name: 0xC00C (pointer → offset 12 = google.com)
     *   TYPE=A(1), CLASS=IN(1), TTL=64
     *   RDLENGTH=4, RDATA=142.250.80.46
     */
    static const uint8_t dns_msg[] = {
        /* Header */
        0x12, 0x34,
        0x81, 0x80,
        0x00, 0x01,
        0x00, 0x01,
        0x00, 0x00,
        0x00, 0x00,
        /* Question (offset 12) */
        0x06,'g','o','o','g','l','e',
        0x03,'c','o','m',
        0x00,
        0x00, 0x01,
        0x00, 0x01,
        /* Answer (offset 28) */
        0xC0, 0x0C,
        0x00, 0x01,
        0x00, 0x01,
        0x00, 0x00, 0x00, 0x40,
        0x00, 0x04,
        0x8E, 0xFA, 0x50, 0x2E   /* 142.250.80.46 */
    };

    Packet pkt;
    snprintf(pkt.src_ip,  sizeof(pkt.src_ip),  "192.168.0.1");    /* DNS resolver */
    snprintf(pkt.dst_ip,  sizeof(pkt.dst_ip),  "192.168.1.100");  /* querying client */
    snprintf(pkt.src_mac, sizeof(pkt.src_mac), "aa:bb:cc:dd:ee:ff");
    pkt.payload     = dns_msg;
    pkt.payload_len = (uint16_t)sizeof(dns_msg);

    printf("\n--- dns_handle output (verify manually) ---\n");
    dns_handle(&pkt);
    printf("--- expected: DNS  client=192.168.1.100  "
           "domain=google.com  A=142.250.80.46 ---\n\n");

    check("A record: dns_handle does not crash", 1);
}

int main(void)
{
    test_simple_name();
    test_compression_pointer();
    test_pointer_cycle();
    test_truncated_label();
    test_lowercase();
    test_a_record();

    printf("\n%d failure(s)\n", failures);
    return failures > 0 ? 1 : 0;
}
