#include "domainlist.h"
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <stdint.h>
#include <ctype.h>

/* Number of hash buckets. Must be a power of 2 so we can use
   bitwise AND instead of modulo to map a hash to a bucket index. */
#define BUCKETS 1024

typedef struct Node {
    char        *domain;
    struct Node *next;   /* chained list for collision handling */
} Node;

static Node *table[BUCKETS];  /* the hash table; zero-initialised by C */
static int   active = 0;      /* 1 once domainlist_load has been called */

/*
 * djb2 hash: fast, simple, good distribution for short strings like domains.
 * h = h * 33 XOR c, starting from the seed 5381.
 */
static uint32_t hash_str(const char *s)
{
    uint32_t h = 5381;
    while (*s)
        h = h * 33 ^ (unsigned char)*s++;
    return h;
}

static int table_contains(const char *domain)
{
    uint32_t idx = hash_str(domain) & (BUCKETS - 1);
    for (Node *n = table[idx]; n; n = n->next)
        if (strcmp(n->domain, domain) == 0) return 1;
    return 0;
}

static int table_insert(const char *domain)
{
    uint32_t idx  = hash_str(domain) & (BUCKETS - 1);
    Node    *n    = malloc(sizeof(Node));
    if (!n) return -1;
    n->domain = strdup(domain);
    if (!n->domain) { free(n); return -1; }
    /* Insert at the head of the chain (fastest, order doesn't matter) */
    n->next    = table[idx];
    table[idx] = n;
    return 0;
}

/* Parse one input line (already NUL-terminated).  Skips blanks/comments,
   normalises to lowercase, inserts into the table.  Returns 1 if inserted,
   0 if the line was skipped. */
static int ingest_line(char *line)
{
    line[strcspn(line, "\r\n")] = '\0';
    if (line[0] == '\0' || line[0] == '#') return 0;

    for (char *p = line; *p; p++)
        *p = (char)tolower((unsigned char)*p);

    return table_insert(line) == 0 ? 1 : 0;
}

int domainlist_load(const char *path)
{
    FILE *f = fopen(path, "r");
    if (!f) { perror(path); return -1; }

    char line[256];
    int  count = 0;

    while (fgets(line, sizeof(line), f))
        count += ingest_line(line);

    fclose(f);
    active = 1;  /* mark as loaded even if the file was empty */
    return count;
}

int domainlist_load_buffer(const char *buf, size_t len)
{
    char   line[256];
    size_t i = 0;
    int    count = 0;

    while (i < len) {
        /* Copy one line (up to '\n' or end of buffer) into `line`. */
        size_t j = 0;
        while (i < len && buf[i] != '\n' && j + 1 < sizeof(line))
            line[j++] = buf[i++];
        line[j] = '\0';
        /* Skip the rest of an over-long line, including its newline. */
        while (i < len && buf[i] != '\n') i++;
        if (i < len) i++;  /* consume '\n' */

        count += ingest_line(line);
    }

    active = 1;
    return count;
}

int domainlist_match(const char *domain)
{
    /*
     * Walk up the domain hierarchy one label at a time:
     *   sub.example.com  →  check
     *       example.com  →  check  ← if this is in the list, we match
     *               com  →  check
     *
     * This is label-boundary matching: we only split at dots, never
     * mid-label, so "notexample.com" does NOT match "example.com".
     */
    const char *p = domain;
    while (*p) {
        if (table_contains(p)) return 1;
        const char *dot = strchr(p, '.');
        if (!dot) break;        /* no more dots; last label won't match a TLD alone */
        p = dot + 1;            /* advance past the dot to the next label */
    }
    return 0;
}

int domainlist_is_active(void) { return active; }

void domainlist_free(void)
{
    for (int i = 0; i < BUCKETS; i++) {
        Node *n = table[i];
        while (n) {
            Node *next = n->next;
            free(n->domain);
            free(n);
            n = next;
        }
        table[i] = NULL;
    }
    active = 0;
}
