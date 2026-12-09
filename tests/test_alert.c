/*
 * tests/test_alert.c — unit tests for the alert module.
 *
 * Four test groups:
 *   1. inactive_before_init  — no network, checks state before alert_init
 *   2. sends_alert           — one event reaches the stub HTTP server
 *   3. dedupe                — identical (ip, domain) suppressed; different fires
 *   4. overflow              — flooding past MAX_INFLIGHT increments drops
 *
 * A minimal stub HTTP server runs in a background thread for groups 2-4.
 * It accepts connections on a loopback port and replies HTTP 200 to every POST.
 *
 * Since the alert module is now single-threaded (curl_multi driven by the
 * caller's event loop), alert_stop() pumps the loop internally during a
 * grace period, so the tests look the same as before: enqueue → stop → read
 * stats.
 */

#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <unistd.h>
#include <signal.h>
#include <pthread.h>
#include <sys/socket.h>
#include <netinet/in.h>
#include <arpa/inet.h>

#include "alert.h"

/* ── PASS / FAIL helpers ─────────────────────────────────────────────── */
static int failures = 0;
#define PASS(label)       printf("[PASS] %s\n", (label))
#define FAIL(label)       do { printf("[FAIL] %s\n", (label)); failures++; } while (0)
#define CHECK(label, cond) do { if (cond) PASS(label); else FAIL(label); } while (0)

/* ── Minimal stub HTTP server ────────────────────────────────────────── */

static int           stub_fd       = -1;
static int           stub_port     = 0;
static volatile int  stub_running  = 0;
static volatile int  stub_requests = 0;
static pthread_t     stub_tid;

static void *stub_fn(void *arg)
{
    (void)arg;
    while (stub_running) {
        fd_set rfds;
        FD_ZERO(&rfds);
        FD_SET(stub_fd, &rfds);
        struct timeval tv = { 0, 100000 };  /* 100 ms poll on stub_running */
        if (select(stub_fd + 1, &rfds, NULL, NULL, &tv) <= 0) continue;

        int conn = accept(stub_fd, NULL, NULL);
        if (conn < 0) continue;

        char buf[4096];
        recv(conn, buf, sizeof(buf) - 1, 0);

        const char *resp = "HTTP/1.1 200 OK\r\nContent-Length: 0\r\n\r\n";
        send(conn, resp, strlen(resp), 0);
        close(conn);
        stub_requests++;
    }
    return NULL;
}

static int stub_start(void)
{
    stub_fd = socket(AF_INET, SOCK_STREAM, 0);
    if (stub_fd < 0) return -1;

    int yes = 1;
    setsockopt(stub_fd, SOL_SOCKET, SO_REUSEADDR, &yes, sizeof(yes));

    struct sockaddr_in addr;
    memset(&addr, 0, sizeof(addr));
    addr.sin_family      = AF_INET;
    addr.sin_addr.s_addr = htonl(INADDR_LOOPBACK);
    addr.sin_port        = 0;

    if (bind(stub_fd, (struct sockaddr *)&addr, sizeof(addr)) < 0) return -1;
    if (listen(stub_fd, 32) < 0) return -1;

    socklen_t slen = sizeof(addr);
    getsockname(stub_fd, (struct sockaddr *)&addr, &slen);
    stub_port = ntohs(addr.sin_port);

    stub_running  = 1;
    stub_requests = 0;
    return pthread_create(&stub_tid, NULL, stub_fn, NULL);
}

static void stub_stop(void)
{
    stub_running = 0;
    pthread_join(stub_tid, NULL);
    close(stub_fd);
    stub_fd = -1;
}

static void make_url(char *buf, size_t size)
{
    snprintf(buf, size, "http://127.0.0.1:%d/alert", stub_port);
}

/* ── Test groups ─────────────────────────────────────────────────────── */

/* Group 1: state before any alert_init call */
static void test_inactive_before_init(void)
{
    CHECK("inactive: alert_is_active() == 0 before init", !alert_is_active());

    int r = alert_enqueue("1.2.3.4", "aa:bb:cc:dd:ee:ff", "test.com", "dns");
    CHECK("inactive: enqueue returns 0 when not initialised", r == 0);
}

/* Group 2: a single enqueue produces exactly one POST to the stub */
static void test_sends_alert(void)
{
    char url[64];
    if (stub_start() != 0) { FAIL("sends: stub_start failed"); return; }
    make_url(url, sizeof(url));

    alert_init(url, 60);
    CHECK("sends: active after init", alert_is_active());

    alert_enqueue("192.168.1.1", "aa:bb:cc:dd:ee:ff", "alpha.com", "dns");

    /* alert_stop pumps the event loop until in-flight drains (or grace expires) */
    alert_stop();

    long sent, dropped;
    alert_get_stats(&sent, &dropped);
    CHECK("sends: sent == 1",         sent == 1);
    CHECK("sends: dropped == 0",      dropped == 0);
    CHECK("sends: stub got 1 request", stub_requests == 1);

    stub_stop();
}

/*
 * Group 3: per-source dedupe
 *   Key is (client_ip, domain, source).  Each protocol gets its own window,
 *   so DNS, HTTP, and TLS observations for the same domain all fire —
 *   only an exact repeat within the window is suppressed.
 *
 *   The 5 enqueues below exercise: exact-repeat dedupe (beta/tls),
 *   same-tuple-different-source (beta/http passes), and a fresh tuple
 *   (gamma/http passes).  Expect 3 sends and 2 suppressions.
 */
static void test_dedupe(void)
{
    char url[64];
    if (stub_start() != 0) { FAIL("dedupe: stub_start failed"); return; }
    make_url(url, sizeof(url));

    alert_init(url, 60);

    alert_enqueue("192.168.1.2", "bb:cc:dd:ee:ff:00", "beta.com",  "tls");  /* send  */
    alert_enqueue("192.168.1.2", "bb:cc:dd:ee:ff:00", "beta.com",  "tls");  /* dup   */
    alert_enqueue("192.168.1.2", "bb:cc:dd:ee:ff:00", "beta.com",  "http"); /* send  */
    alert_enqueue("192.168.1.2", "bb:cc:dd:ee:ff:00", "beta.com",  "http"); /* dup   */
    alert_enqueue("192.168.1.2", "bb:cc:dd:ee:ff:00", "gamma.com", "http"); /* send  */

    alert_stop();

    long sent, dropped;
    alert_get_stats(&sent, &dropped);
    CHECK("dedupe: sent == 3",            sent == 3);
    CHECK("dedupe: dropped == 0",         dropped == 0);
    CHECK("dedupe: suppressed == 2",      alert_suppressed() == 2);
    CHECK("dedupe: stub got 3 requests",  stub_requests == 3);

    stub_stop();
}

/*
 * Group 4: overflow
 *   Each alert_enqueue beyond MAX_INFLIGHT is dropped immediately (no
 *   waiting on the event loop), so the dropped counter climbs during
 *   the flood.  After alert_stop drains the in-flight batch, every
 *   enqueued event is accounted for as sent + dropped.
 *
 *   MAX_INFLIGHT in alert.c is 128.  We flood with 200 so we comfortably
 *   exceed it even if a few complete between enqueues.
 */
static void test_overflow(void)
{
    const int FLOOD_TOTAL = 200;

    char url[64];
    if (stub_start() != 0) { FAIL("overflow: stub_start failed"); return; }
    make_url(url, sizeof(url));

    alert_init(url, 60);

    for (int i = 0; i < FLOOD_TOTAL; i++) {
        char domain[64];
        snprintf(domain, sizeof(domain), "flood%d.com", i);
        alert_enqueue("10.0.0.1", "cc:dd:ee:ff:00:11", domain, "http");
    }

    long sent_mid, dropped_mid;
    alert_get_stats(&sent_mid, &dropped_mid);
    CHECK("overflow: dropped > 0 during flood", dropped_mid > 0);

    alert_stop();

    long sent, dropped;
    alert_get_stats(&sent, &dropped);
    /* Every event was either POSTed successfully or dropped at enqueue */
    CHECK("overflow: sent + dropped == total enqueued",
          sent + dropped == FLOOD_TOTAL);

    stub_stop();
}

/* ── Entry point ─────────────────────────────────────────────────────── */
int main(void)
{
    /* libcurl may provoke SIGPIPE on a half-closed TCP connection even with
       CURLOPT_NOSIGNAL (depending on the backend); ignore it in the test too. */
    signal(SIGPIPE, SIG_IGN);

    test_inactive_before_init();
    test_sends_alert();
    test_dedupe();
    test_overflow();

    printf("\n%d failure(s)\n", failures);
    return failures ? EXIT_FAILURE : EXIT_SUCCESS;
}
