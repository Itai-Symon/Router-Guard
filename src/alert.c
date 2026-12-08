#include "alert.h"
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <time.h>
#include <stdint.h>
#include <stdatomic.h>
#include <pthread.h>
#include <unistd.h>
#include <curl/curl.h>

/* ── Tunables ──────────────────────────────────────────────────────── */
#define QUEUE_CAP      256   /* max queued events before we start dropping  */
#define MAX_RETRIES      3   /* POST attempts; delays are 1 s, 2 s          */
#define DEDUPE_BUCKETS 512   /* hash table size for the dedupe map          */

/* ── Alert event ───────────────────────────────────────────────────── */
typedef struct {
    char timestamp[32];
    char client_ip[46];
    char client_mac[18];
    char domain[256];
    char source[8];     /* "dns", "http", or "tls" */
} AlertEvent;

/* ── Bounded ring-buffer queue ─────────────────────────────────────── */
static struct {
    AlertEvent      events[QUEUE_CAP];
    int             head;        /* next write slot  */
    int             tail;        /* next read slot   */
    int             count;
    pthread_mutex_t lock;
    pthread_cond_t  not_empty;
} q;

/* ── Dedupe map ────────────────────────────────────────────────────── */
typedef struct DedupeNode {
    char                key[300];   /* "client_ip:domain" */
    time_t              last_sent;
    struct DedupeNode  *next;
} DedupeNode;

static DedupeNode      *dedupe_table[DEDUPE_BUCKETS];
static pthread_mutex_t  dedupe_lock = PTHREAD_MUTEX_INITIALIZER;

/* ── Module globals ────────────────────────────────────────────────── */
static char          g_url[512];
static int           g_dedupe_secs    = 60;
static int           g_active         = 0;
static volatile int  g_stop           = 0;
static int           g_sender_started = 0;  /* tracks whether alert_start was called */
static pthread_t     g_sender_tid;
static atomic_long   g_stat_sent    = 0;
static atomic_long   g_stat_dropped = 0;

/* ── Internal helpers ──────────────────────────────────────────────── */

static uint32_t hash_str(const char *s)
{
    uint32_t h = 5381;
    while (*s)
        h = h * 33 ^ (unsigned char)*s++;
    return h;
}

/*
 * Check whether this (client_ip, domain) pair should fire an alert now.
 * Returns 1 (allow) if it's a new pair or the dedupe window has expired,
 * 0 (suppress) if an alert was already sent within the window.
 */
static int dedupe_allow(const char *client_ip, const char *domain)
{
    char     key[300];
    snprintf(key, sizeof(key), "%s:%s", client_ip, domain);
    uint32_t idx = hash_str(key) & (DEDUPE_BUCKETS - 1);
    time_t   now = time(NULL);

    pthread_mutex_lock(&dedupe_lock);

    for (DedupeNode *n = dedupe_table[idx]; n; n = n->next) {
        if (strcmp(n->key, key) == 0) {
            if (now - n->last_sent < g_dedupe_secs) {
                pthread_mutex_unlock(&dedupe_lock);
                return 0;  /* still within window */
            }
            n->last_sent = now;  /* window expired — reset and allow */
            pthread_mutex_unlock(&dedupe_lock);
            return 1;
        }
    }

    /* First time we've seen this pair */
    DedupeNode *n = malloc(sizeof(DedupeNode));
    if (n) {
        snprintf(n->key, sizeof(n->key), "%s", key);
        n->last_sent   = now;
        n->next        = dedupe_table[idx];
        dedupe_table[idx] = n;
    }
    pthread_mutex_unlock(&dedupe_lock);
    return 1;
}

/* curl write callback — discard the HTTP response body */
static size_t write_devnull(void *buf, size_t size, size_t nmemb, void *userp)
{
    (void)buf; (void)userp;
    return size * nmemb;
}

/*
 * Serialise event to JSON and POST it to g_url.
 * Retries up to MAX_RETRIES times with exponential backoff.
 * Returns 1 on success, 0 if all attempts failed.
 */
static int post_alert(const AlertEvent *ev)
{
    char json[700];
    snprintf(json, sizeof(json),
        "{\"timestamp\":\"%s\","
         "\"client_ip\":\"%s\","
         "\"client_mac\":\"%s\","
         "\"domain\":\"%s\","
         "\"source\":\"%s\"}",
        ev->timestamp, ev->client_ip, ev->client_mac, ev->domain, ev->source);

    int delay = 1;
    for (int attempt = 0; attempt < MAX_RETRIES; attempt++) {
        CURL *curl = curl_easy_init();
        if (!curl) return 0;

        struct curl_slist *hdrs = NULL;
        hdrs = curl_slist_append(hdrs, "Content-Type: application/json");

        curl_easy_setopt(curl, CURLOPT_URL,            g_url);
        curl_easy_setopt(curl, CURLOPT_POSTFIELDS,     json);
        curl_easy_setopt(curl, CURLOPT_HTTPHEADER,     hdrs);
        curl_easy_setopt(curl, CURLOPT_CONNECTTIMEOUT, 5L);
        curl_easy_setopt(curl, CURLOPT_TIMEOUT,        10L);
        curl_easy_setopt(curl, CURLOPT_WRITEFUNCTION,  write_devnull);

        CURLcode res = curl_easy_perform(curl);
        curl_slist_free_all(hdrs);
        curl_easy_cleanup(curl);

        if (res == CURLE_OK) return 1;

        /* Back off before retrying; skip the sleep on the last attempt */
        if (attempt < MAX_RETRIES - 1) sleep(delay);
        delay *= 2;  /* 1 s → 2 s */
    }
    return 0;
}

/* ── Sender thread ─────────────────────────────────────────────────── */
static void *sender_fn(void *arg)
{
    (void)arg;

    while (1) {
        AlertEvent ev;

        pthread_mutex_lock(&q.lock);
        /* Sleep until there is something to send or we are asked to stop */
        while (q.count == 0 && !g_stop)
            pthread_cond_wait(&q.not_empty, &q.lock);

        if (g_stop && q.count == 0) {
            /* Drain complete; exit */
            pthread_mutex_unlock(&q.lock);
            break;
        }

        /* Dequeue one event */
        ev     = q.events[q.tail];
        q.tail = (q.tail + 1) % QUEUE_CAP;
        q.count--;
        pthread_mutex_unlock(&q.lock);

        if (!dedupe_allow(ev.client_ip, ev.domain)) continue;

        if (post_alert(&ev))
            atomic_fetch_add(&g_stat_sent, 1);
    }

    return NULL;
}

/* ── Public API ────────────────────────────────────────────────────── */

int alert_init(const char *url, int dedupe_secs)
{
    snprintf(g_url, sizeof(g_url), "%s", url);
    g_dedupe_secs = dedupe_secs;

    /* Reset state so alert_init can be called again cleanly after alert_stop */
    g_stop         = 0;
    q.head = q.tail = q.count = 0;
    atomic_store(&g_stat_sent,    0);
    atomic_store(&g_stat_dropped, 0);

    pthread_mutex_init(&q.lock, NULL);
    pthread_cond_init(&q.not_empty, NULL);

    /* curl_global_init must be called before any threads are created */
    if (curl_global_init(CURL_GLOBAL_DEFAULT) != CURLE_OK) return -1;

    g_active = 1;
    return 0;
}

int alert_start(void)
{
    if (!g_active) return -1;
    int r = pthread_create(&g_sender_tid, NULL, sender_fn, NULL);
    if (r == 0) g_sender_started = 1;
    return r;
}

int alert_is_active(void) { return g_active; }

int alert_enqueue(const char *client_ip, const char *client_mac,
                  const char *domain,    const char *source)
{
    if (!g_active) return 0;

    AlertEvent ev;

    /* Timestamp at capture time, not send time */
    time_t    now = time(NULL);
    struct tm tm_buf;
    struct tm *tm = gmtime_r(&now, &tm_buf);
    strftime(ev.timestamp, sizeof(ev.timestamp), "%Y-%m-%dT%H:%M:%SZ", tm);

    snprintf(ev.client_ip,  sizeof(ev.client_ip),  "%s", client_ip);
    snprintf(ev.client_mac, sizeof(ev.client_mac), "%s", client_mac);
    snprintf(ev.domain,     sizeof(ev.domain),     "%s", domain);
    snprintf(ev.source,     sizeof(ev.source),     "%s", source);

    pthread_mutex_lock(&q.lock);
    if (q.count == QUEUE_CAP) {
        /* Queue full — drop this event rather than blocking the capture thread */
        pthread_mutex_unlock(&q.lock);
        atomic_fetch_add(&g_stat_dropped, 1);
        return 0;
    }
    q.events[q.head] = ev;
    q.head  = (q.head + 1) % QUEUE_CAP;
    q.count++;
    pthread_cond_signal(&q.not_empty);
    pthread_mutex_unlock(&q.lock);
    return 1;
}

void alert_stop(void)
{
    if (!g_active) return;

    /* Wake the sender thread and tell it to drain and exit */
    pthread_mutex_lock(&q.lock);
    g_stop = 1;
    pthread_cond_signal(&q.not_empty);
    pthread_mutex_unlock(&q.lock);

    /* Only join if alert_start was called; alert_stop may be called on
       error paths where the sender thread was never started */
    if (g_sender_started) {
        pthread_join(g_sender_tid, NULL);
        g_sender_started = 0;
    }

    curl_global_cleanup();
    g_active = 0;
}

void alert_get_stats(long *sent, long *dropped)
{
    *sent    = (long)atomic_load(&g_stat_sent);
    *dropped = (long)atomic_load(&g_stat_dropped);
}
