#include <stdio.h>
#include <string.h>
#include <stdint.h>
#include "http.h"

static int failures = 0;

static void check(const char *name, int cond)
{
    printf("[%s] %s\n", cond ? "PASS" : "FAIL", name);
    if (!cond) failures++;
}

/* Helper: run http_parse_host on a string literal payload */
static int parse(const char *payload, char *out, size_t out_size)
{
    return http_parse_host((const uint8_t *)payload,
                           (uint16_t)strlen(payload), out, out_size);
}

/* ── tests ──────────────────────────────────────────────────────────── */

static void test_basic_get(void)
{
    char domain[256];
    int ok = parse("GET / HTTP/1.1\r\nHost: google.com\r\nUser-Agent: x\r\n\r\n",
                   domain, sizeof(domain));
    check("GET: returns success",          ok == 1);
    check("GET: extracts google.com",      strcmp(domain, "google.com") == 0);
}

static void test_post(void)
{
    char domain[256];
    int ok = parse("POST /api HTTP/1.1\r\nHost: example.com\r\n\r\n",
                   domain, sizeof(domain));
    check("POST: returns success",         ok == 1);
    check("POST: extracts example.com",    strcmp(domain, "example.com") == 0);
}

static void test_response_ignored(void)
{
    char domain[256];
    int ok = parse("HTTP/1.1 200 OK\r\nContent-Type: text/html\r\n\r\n",
                   domain, sizeof(domain));
    check("response: ignored (not a request)", ok == 0);
}

static void test_port_stripped(void)
{
    char domain[256];
    int ok = parse("GET / HTTP/1.1\r\nHost: example.com:8080\r\n\r\n",
                   domain, sizeof(domain));
    check("port: returns success",         ok == 1);
    check("port: strips :8080",            strcmp(domain, "example.com") == 0);
}

static void test_uppercase_host(void)
{
    char domain[256];
    parse("GET / HTTP/1.1\r\nHost: GOOGLE.COM\r\n\r\n", domain, sizeof(domain));
    check("case: uppercased host is lowercased", strcmp(domain, "google.com") == 0);
}

static void test_no_host_header(void)
{
    char domain[256];
    int ok = parse("GET / HTTP/1.1\r\nUser-Agent: test\r\n\r\n",
                   domain, sizeof(domain));
    check("no host: returns 0", ok == 0);
}

static void test_empty_payload(void)
{
    char domain[256];
    int ok = http_parse_host((const uint8_t *)"", 0, domain, sizeof(domain));
    check("empty: returns 0 on empty payload", ok == 0);
}

int main(void)
{
    test_basic_get();
    test_post();
    test_response_ignored();
    test_port_stripped();
    test_uppercase_host();
    test_no_host_header();
    test_empty_payload();

    printf("\n%d failure(s)\n", failures);
    return failures > 0 ? 1 : 0;
}
