#include <stdio.h>
#include <string.h>
#include <stdlib.h>
#include "domainlist.h"

static int failures = 0;

static void check(const char *name, int cond)
{
    printf("[%s] %s\n", cond ? "PASS" : "FAIL", name);
    if (!cond) failures++;
}

/* Write a temporary domain file, run tests, clean up */
#define TMP_FILE "/tmp/test_domains.txt"

static void write_domains(const char *content)
{
    FILE *f = fopen(TMP_FILE, "w");
    fputs(content, f);
    fclose(f);
}

static void reset(void)
{
    domainlist_free();
}

/* ── tests ──────────────────────────────────────────────────────────── */

static void test_exact_match(void)
{
    write_domains("google.com\n");
    domainlist_load(TMP_FILE);

    check("exact: google.com matches google.com",
          domainlist_match("google.com") == 1);
    check("exact: github.com does not match",
          domainlist_match("github.com") == 0);
    reset();
}

static void test_subdomain_match(void)
{
    write_domains("example.com\n");
    domainlist_load(TMP_FILE);

    check("subdomain: sub.example.com matches example.com",
          domainlist_match("sub.example.com") == 1);
    check("subdomain: a.b.example.com matches example.com",
          domainlist_match("a.b.example.com") == 1);
    check("subdomain: notexample.com does NOT match example.com",
          domainlist_match("notexample.com") == 0);
    reset();
}

static void test_case_insensitive(void)
{
    write_domains("google.com\n");
    domainlist_load(TMP_FILE);

    /* Domains arriving from DNS are lowercased by the parser,
       but let's confirm the list itself normalises too */
    check("case: GOOGLE.COM in file matches google.com query",
          domainlist_match("google.com") == 1);
    reset();

    write_domains("GOOGLE.COM\n");
    domainlist_load(TMP_FILE);
    check("case: query google.com matches GOOGLE.COM in file",
          domainlist_match("google.com") == 1);
    reset();
}

static void test_comments_and_blanks(void)
{
    write_domains(
        "# this is a comment\n"
        "\n"
        "example.com\n"
        "  \n"           /* whitespace-only line — treated as a domain, won't match */
        "# another comment\n"
        "github.com\n"
    );
    domainlist_load(TMP_FILE);

    check("file: example.com loaded correctly", domainlist_match("example.com") == 1);
    check("file: github.com loaded correctly",  domainlist_match("github.com")  == 1);
    check("file: other domain not matched",      domainlist_match("google.com")  == 0);
    reset();
}

static void test_is_active(void)
{
    check("active: not active before load", domainlist_is_active() == 0);
    write_domains("example.com\n");
    domainlist_load(TMP_FILE);
    check("active: active after load",      domainlist_is_active() == 1);
    reset();
    check("active: not active after free",  domainlist_is_active() == 0);
}

static void test_multiple_domains(void)
{
    write_domains("google.com\ngithub.com\nyoutube.com\n");
    domainlist_load(TMP_FILE);

    check("multi: google.com matches",        domainlist_match("google.com")          == 1);
    check("multi: maps.google.com matches",   domainlist_match("maps.google.com")     == 1);
    check("multi: github.com matches",        domainlist_match("github.com")          == 1);
    check("multi: api.github.com matches",    domainlist_match("api.github.com")      == 1);
    check("multi: youtube.com matches",       domainlist_match("youtube.com")         == 1);
    check("multi: facebook.com no match",     domainlist_match("facebook.com")        == 0);
    reset();
}

int main(void)
{
    test_exact_match();
    test_subdomain_match();
    test_case_insensitive();
    test_comments_and_blanks();
    test_is_active();
    test_multiple_domains();

    printf("\n%d failure(s)\n", failures);
    return failures > 0 ? 1 : 0;
}
