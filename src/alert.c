#include "alert.h"
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <errno.h>
#include <time.h>
#include <stdint.h>
#include <poll.h>
#include <curl/curl.h>

/* ── Tunables ──────────────────────────────────────────────────────────── */
#define MAX_INFLIGHT    128      /* easy handles alive in the multi at once   */
#define DEDUPE_BUCKETS  512      /* hash table size for (client, domain) map  */
#define SHUTDOWN_GRACE_MS 2000   /* how long to pump the loop on alert_stop  */

/* ── In-flight transfer context ────────────────────────────────────────── */
/* libcurl does NOT copy CURLOPT_POSTFIELDS or CURLOPT_HTTPHEADER, so the
   body and header slist have to live until the transfer completes. */
typedef struct TransferCtx {
    CURL              *easy;
    struct curl_slist *hdrs;
    char               json[700];
    struct TransferCtx *prev, *next;
} TransferCtx;

/* ── Dedupe table (single-threaded; no lock needed) ───────────────────── */
typedef struct DedupeNode {
    char                key[320];    /* "client_ip:domain:source" */
    time_t              last_sent;
    struct DedupeNode  *next;
} DedupeNode;

static DedupeNode *g_dedupe[DEDUPE_BUCKETS];

/* ── curl multi state & sockets we want poll() to watch ──────────────── */
static CURLM *g_multi = NULL;

typedef struct {
    curl_socket_t fd;
    short         events;   /* POLLIN | POLLOUT */
} WatchedFd;

static WatchedFd       g_watch[ALERT_MAX_POLLFDS];
static int             g_nwatch = 0;

/* Deadline requested by curl's timer callback (-1 = none). */
static long            g_timer_ms = -1;
static struct timespec g_timer_set_at;

/* ── Linked list of outstanding transfers (for shutdown cleanup) ──────── */
static TransferCtx *g_inflight = NULL;
static int          g_inflight_n = 0;

/* ── Module state ─────────────────────────────────────────────────────── */
static char g_url[512];
static int  g_dedupe_secs = 60;
static int  g_active      = 0;
static long g_stat_sent       = 0;
static long g_stat_dropped    = 0;
static long g_stat_suppressed = 0;  /* alerts dropped by the dedupe window */

/* ── Small helpers ─────────────────────────────────────────────────────── */

static uint32_t hash_str(const char *s)
{
    uint32_t h = 5381;
    while (*s) h = h * 33 ^ (unsigned char)*s++;
    return h;
}

static long monotonic_ms_since(const struct timespec *t0)
{
    struct timespec now;
    clock_gettime(CLOCK_MONOTONIC, &now);
    return (long)(now.tv_sec - t0->tv_sec) * 1000L
         + (now.tv_nsec - t0->tv_nsec) / 1000000L;
}

static void ctx_link(TransferCtx *c)
{
    c->prev = NULL;
    c->next = g_inflight;
    if (g_inflight) g_inflight->prev = c;
    g_inflight = c;
    g_inflight_n++;
}

static void ctx_unlink(TransferCtx *c)
{
    if (c->prev) c->prev->next = c->next;
    else         g_inflight     = c->next;
    if (c->next) c->next->prev = c->prev;
    g_inflight_n--;
}

static void ctx_destroy(TransferCtx *c)
{
    if (c->hdrs) curl_slist_free_all(c->hdrs);
    free(c);
}

/*
 * Returns 1 if this (client_ip, domain, source) alert should be sent now,
 * 0 if an identical alert was sent within g_dedupe_secs.
 *
 * Source is part of the key so each protocol gets its own window: DNS,
 * HTTP, and TLS are distinct observations and shouldn't silently suppress
 * each other.  This matches Zeek/Suricata's convention of one event per
 * protocol observation; cross-protocol correlation belongs downstream.
 */
static int dedupe_allow(const char *client_ip, const char *domain,
                        const char *source)
{
    char key[320];
    snprintf(key, sizeof(key), "%s:%s:%s", client_ip, domain, source);
    uint32_t idx = hash_str(key) & (DEDUPE_BUCKETS - 1);
    time_t   now = time(NULL);

    for (DedupeNode *n = g_dedupe[idx]; n; n = n->next) {
        if (strcmp(n->key, key) == 0) {
            if (now - n->last_sent < g_dedupe_secs) return 0;
            n->last_sent = now;
            return 1;
        }
    }

    DedupeNode *n = malloc(sizeof(*n));
    if (!n) return 1;  /* OOM here just means an extra POST — acceptable */
    snprintf(n->key, sizeof(n->key), "%s", key);
    n->last_sent = now;
    n->next = g_dedupe[idx];
    g_dedupe[idx] = n;
    return 1;
}

static size_t write_devnull(void *buf, size_t size, size_t nmemb, void *userp)
{
    (void)buf; (void)userp;
    return size * nmemb;
}

/* ── curl multi callbacks ─────────────────────────────────────────────── */

/*
 * curl calls this whenever it wants us to watch a socket (add/modify),
 * or stop watching (remove).  We maintain g_watch[] which the main loop
 * copies into its pollfd array each iteration.
 */
static int socket_cb(CURL *easy, curl_socket_t s, int what,
                     void *userp, void *socketp)
{
    (void)easy; (void)userp; (void)socketp;

    if (what == CURL_POLL_REMOVE) {
        for (int i = 0; i < g_nwatch; i++) {
            if (g_watch[i].fd == s) {
                g_watch[i] = g_watch[--g_nwatch];  /* swap-and-pop */
                break;
            }
        }
        return 0;
    }

    short events = 0;
    if (what == CURL_POLL_IN  || what == CURL_POLL_INOUT) events |= POLLIN;
    if (what == CURL_POLL_OUT || what == CURL_POLL_INOUT) events |= POLLOUT;

    for (int i = 0; i < g_nwatch; i++) {
        if (g_watch[i].fd == s) {
            g_watch[i].events = events;
            return 0;
        }
    }
    if (g_nwatch < ALERT_MAX_POLLFDS) {
        g_watch[g_nwatch].fd     = s;
        g_watch[g_nwatch].events = events;
        g_nwatch++;
    }
    return 0;
}

/*
 * curl calls this to tell us when its state machine next needs attention.
 *   timeout_ms  < 0  → no timer pending; clear any scheduled wakeup
 *   timeout_ms == 0  → attention needed now
 *   timeout_ms  > 0  → attention needed in this many ms
 */
static int timer_cb(CURLM *multi, long timeout_ms, void *userp)
{
    (void)multi; (void)userp;
    g_timer_ms = timeout_ms;
    clock_gettime(CLOCK_MONOTONIC, &g_timer_set_at);
    return 0;
}

/* ── Completion handling ──────────────────────────────────────────────── */

/* Drain all finished transfers from curl's completion queue. */
static void drain_completions(void)
{
    int      msgs_left;
    CURLMsg *msg;

    while ((msg = curl_multi_info_read(g_multi, &msgs_left))) {
        if (msg->msg != CURLMSG_DONE) continue;

        CURL        *easy = msg->easy_handle;
        TransferCtx *ctx  = NULL;
        curl_easy_getinfo(easy, CURLINFO_PRIVATE, &ctx);

        if (msg->data.result == CURLE_OK) g_stat_sent++;
        else                              g_stat_dropped++;
        /* Transfer-level failures count as drops: no retries, and the
           event never reached the alert server. */

        curl_multi_remove_handle(g_multi, easy);
        curl_easy_cleanup(easy);
        if (ctx) {
            ctx_unlink(ctx);
            ctx_destroy(ctx);
        }
    }
}

/* ── Public API ───────────────────────────────────────────────────────── */

int alert_init(const char *url, int dedupe_secs)
{
    snprintf(g_url, sizeof(g_url), "%s", url);
    g_dedupe_secs  = dedupe_secs;
    g_nwatch          = 0;
    g_timer_ms        = -1;
    g_stat_sent       = 0;
    g_stat_dropped    = 0;
    g_stat_suppressed = 0;
    g_inflight        = NULL;
    g_inflight_n      = 0;

    if (curl_global_init(CURL_GLOBAL_DEFAULT) != CURLE_OK) return -1;

    g_multi = curl_multi_init();
    if (!g_multi) { curl_global_cleanup(); return -1; }

    curl_multi_setopt(g_multi, CURLMOPT_SOCKETFUNCTION, socket_cb);
    curl_multi_setopt(g_multi, CURLMOPT_TIMERFUNCTION,  timer_cb);

    g_active = 1;
    return 0;
}

int alert_is_active(void) { return g_active; }
int alert_inflight(void)  { return g_inflight_n; }

int alert_enqueue(const char *client_ip, const char *client_mac,
                  const char *domain,    const char *source)
{
    if (!g_active) return 0;

    /* Dedupe before allocating anything.  Suppressions are tracked so
       operators can see the real volume behind the alert stream. */
    if (!dedupe_allow(client_ip, domain, source)) {
        g_stat_suppressed++;
        return 1;
    }

    if (g_inflight_n >= MAX_INFLIGHT) {
        g_stat_dropped++;
        return 0;
    }

    TransferCtx *ctx = malloc(sizeof(*ctx));
    if (!ctx) { g_stat_dropped++; return 0; }
    ctx->easy = NULL;
    ctx->hdrs = NULL;

    char      ts[32];
    time_t    now = time(NULL);
    struct tm tm_buf;
    strftime(ts, sizeof(ts), "%Y-%m-%dT%H:%M:%SZ",
             gmtime_r(&now, &tm_buf));

    snprintf(ctx->json, sizeof(ctx->json),
        "{\"timestamp\":\"%s\","
         "\"client_ip\":\"%s\","
         "\"client_mac\":\"%s\","
         "\"domain\":\"%s\","
         "\"source\":\"%s\"}",
        ts, client_ip, client_mac, domain, source);

    ctx->easy = curl_easy_init();
    if (!ctx->easy) { free(ctx); g_stat_dropped++; return 0; }

    ctx->hdrs = curl_slist_append(NULL, "Content-Type: application/json");

    curl_easy_setopt(ctx->easy, CURLOPT_URL,            g_url);
    curl_easy_setopt(ctx->easy, CURLOPT_POSTFIELDS,     ctx->json);
    curl_easy_setopt(ctx->easy, CURLOPT_HTTPHEADER,     ctx->hdrs);
    curl_easy_setopt(ctx->easy, CURLOPT_CONNECTTIMEOUT, 5L);
    curl_easy_setopt(ctx->easy, CURLOPT_TIMEOUT,        10L);
    /* Safe cancellation in event-driven code; also suppresses SIGPIPE */
    curl_easy_setopt(ctx->easy, CURLOPT_NOSIGNAL,       1L);
    curl_easy_setopt(ctx->easy, CURLOPT_WRITEFUNCTION,  write_devnull);
    curl_easy_setopt(ctx->easy, CURLOPT_PRIVATE,        ctx);

    CURLMcode rc = curl_multi_add_handle(g_multi, ctx->easy);
    if (rc != CURLM_OK) {
        curl_easy_cleanup(ctx->easy);
        ctx_destroy(ctx);
        g_stat_dropped++;
        return 0;
    }

    ctx_link(ctx);
    return 1;
}

int alert_prepare_poll(struct pollfd *fds)
{
    for (int i = 0; i < g_nwatch; i++) {
        fds[i].fd      = g_watch[i].fd;
        fds[i].events  = g_watch[i].events;
        fds[i].revents = 0;
    }
    return g_nwatch;
}

long alert_poll_timeout_ms(void)
{
    if (g_timer_ms < 0) return -1;
    long remaining = g_timer_ms - monotonic_ms_since(&g_timer_set_at);
    return remaining < 0 ? 0 : remaining;
}

void alert_handle_events(struct pollfd *fds, int nfds)
{
    if (!g_active) return;

    int still_running = 0;

    for (int i = 0; i < nfds; i++) {
        if (fds[i].revents == 0) continue;

        int ev = 0;
        if (fds[i].revents & (POLLIN  | POLLHUP)) ev |= CURL_CSELECT_IN;
        if (fds[i].revents & POLLOUT)             ev |= CURL_CSELECT_OUT;
        if (fds[i].revents & POLLERR)             ev |= CURL_CSELECT_ERR;

        curl_multi_socket_action(g_multi, fds[i].fd, ev, &still_running);
    }

    /* Fire the timer path when curl's deadline has elapsed.
       Safe to call even if no timer is pending (curl will ignore). */
    if (g_timer_ms >= 0 &&
        monotonic_ms_since(&g_timer_set_at) >= g_timer_ms) {
        curl_multi_socket_action(g_multi, CURL_SOCKET_TIMEOUT, 0,
                                 &still_running);
    }

    drain_completions();
}

void alert_stop(void)
{
    if (!g_active) return;

    /* Grace period: keep pumping the loop so in-flight POSTs can finish. */
    struct timespec started;
    clock_gettime(CLOCK_MONOTONIC, &started);

    while (g_inflight_n > 0 &&
           monotonic_ms_since(&started) < SHUTDOWN_GRACE_MS) {

        struct pollfd fds[ALERT_MAX_POLLFDS];
        int n = alert_prepare_poll(fds);

        long tmo = alert_poll_timeout_ms();
        if (tmo < 0 || tmo > 200) tmo = 200;

        if (n > 0) {
            int r = poll(fds, n, (int)tmo);
            if (r < 0 && errno == EINTR) continue;
        } else {
            /* No sockets registered but transfers exist → let the timer tick. */
            struct timespec ts = {0, (long)tmo * 1000000L};
            nanosleep(&ts, NULL);
        }

        alert_handle_events(fds, n);
    }

    /* Anything still outstanding when the grace expires is cancelled and
       counted as dropped — it never reached the alert server. */
    while (g_inflight) {
        TransferCtx *next = g_inflight->next;
        curl_multi_remove_handle(g_multi, g_inflight->easy);
        curl_easy_cleanup(g_inflight->easy);
        ctx_destroy(g_inflight);
        g_inflight = next;
        g_inflight_n--;
        g_stat_dropped++;
    }

    curl_multi_cleanup(g_multi);
    g_multi = NULL;
    curl_global_cleanup();

    /* Release dedupe table so alert_init can be called again cleanly */
    for (int i = 0; i < DEDUPE_BUCKETS; i++) {
        DedupeNode *n = g_dedupe[i];
        while (n) { DedupeNode *nx = n->next; free(n); n = nx; }
        g_dedupe[i] = NULL;
    }

    g_nwatch   = 0;
    g_timer_ms = -1;
    g_active   = 0;
}

void alert_get_stats(long *sent, long *dropped)
{
    *sent    = g_stat_sent;
    *dropped = g_stat_dropped;
}

long alert_suppressed(void) { return g_stat_suppressed; }
