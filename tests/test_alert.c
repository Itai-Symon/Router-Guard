/*
 * tests/test_alert.c — unit tests for the alert module.
 *
 * Four test groups:
 *   1. inactive_before_init  — no network, checks state before alert_init
 *   2. sends_alert           — one event reaches the stub HTTP server
 *   3. dedupe                — identical (ip, domain) suppressed; different domain fires
 *   4. overflow              — flooding the queue increments the drop counter
 *
 * A minimal stub HTTP server runs in a background thread for groups 2-4.
 * It accepts connections on a loopback port and replies HTTP 200 to every POST.
 */

#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <unistd.h>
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
static volatile int  stub_requests = 0;  /* incremented after each HTTP 200 reply */
static pthread_t     stub_tid;

static void *stub_fn(void *arg)
{
    (void)arg;
    while (stub_running) {
        fd_set rfds;
        FD_ZERO(&rfds);
        FD_SET(stub_fd, &rfds);
        struct timeval tv = { 0, 100000 };  /* 100 ms poll so we notice stub_running=0 */
        if (select(stub_fd + 1, &rfds, NULL, NULL, &tv) <= 0) continue;

        int conn = accept(stub_fd, NULL, NULL);
        if (conn < 0) continue;

        /* Read and discard the HTTP request */
        char buf[4096];
        recv(conn, buf, sizeof(buf) - 1, 0);

        const char *resp = "HTTP/1.1 200 OK\r\nContent-Length: 0\r\n\r\n";
        send(conn, resp, strlen(resp), 0);
        close(conn);
        stub_requests++;  /* written only by this thread; read after sender joins */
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
    addr.sin_port        = 0;  /* ask the OS for a free port */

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
    alert_start();

    alert_enqueue("192.168.1.1", "aa:bb:cc:dd:ee:ff", "alpha.com", "dns");

    /* alert_stop drains the queue (joins the sender) before returning */
    alert_stop();

    long sent, dropped;
    alert_get_stats(&sent, &dropped);
    CHECK("sends: sent == 1",         sent == 1);
    CHECK("sends: dropped == 0",      dropped == 0);
    CHECK("sends: stub got 1 request", stub_requests == 1);

    stub_stop();
}

/*
 * Group 3: dedupe
 *   - same (ip, domain) enqueued twice → both enter the queue, but the
 *     sender discards the second after dedupe_allow() returns 0
 *   - different domain on the same client → fires a second POST
 */
static void test_dedupe(void)
{
    char url[64];
    if (stub_start() != 0) { FAIL("dedupe: stub_start failed"); return; }
    make_url(url, sizeof(url));

    alert_init(url, 60);
    alert_start();

    alert_enqueue("192.168.1.2", "bb:cc:dd:ee:ff:00", "beta.com", "tls");   /* 1st */
    alert_enqueue("192.168.1.2", "bb:cc:dd:ee:ff:00", "beta.com", "tls");   /* dup */
    alert_enqueue("192.168.1.2", "bb:cc:dd:ee:ff:00", "gamma.com", "http"); /* new */

    alert_stop();

    long sent, dropped;
    alert_get_stats(&sent, &dropped);
    /* beta.com fires once (dup suppressed by dedupe), gamma.com fires once */
    CHECK("dedupe: sent == 2",          sent == 2);
    CHECK("dedupe: dropped == 0",       dropped == 0);
    CHECK("dedupe: stub got 2 requests", stub_requests == 2);

    stub_stop();
}

/*
 * Group 4: overflow
 *   Enqueue more than QUEUE_CAP events.  Each alert_enqueue call that
 *   finds the queue full increments g_stat_dropped immediately (before
 *   the sender is involved), so we can read the counter right after the
 *   loop without waiting for the sender.
 *
 *   The sender processes events concurrently, but each curl POST takes
 *   several ms (local TCP round-trip + curl overhead), while alert_enqueue
 *   is a mutex lock + store — roughly 1 µs.  The queue fills up well before
 *   the sender can drain it.
 *
 *   After alert_stop (which joins the sender), every event either succeeded
 *   (counted in sent) or was dropped at enqueue time (counted in dropped),
 *   so sent + dropped == total enqueued.
 */
static void test_overflow(void)
{
#define QUEUE_CAP_VAL  256          /* must match QUEUE_CAP in alert.c */
#define FLOOD_TOTAL    (QUEUE_CAP_VAL + 50)

    char url[64];
    if (stub_start() != 0) { FAIL("overflow: stub_start failed"); return; }
    make_url(url, sizeof(url));

    alert_init(url, 60);
    alert_start();

    for (int i = 0; i < FLOOD_TOTAL; i++) {
        char domain[64];
        snprintf(domain, sizeof(domain), "flood%d.com", i);
        alert_enqueue("10.0.0.1", "cc:dd:ee:ff:00:11", domain, "http");
    }

    /* Read dropped immediately — it is set by alert_enqueue, not the sender */
    long sent_mid, dropped_mid;
    alert_get_stats(&sent_mid, &dropped_mid);
    CHECK("overflow: dropped > 0 during flood", dropped_mid > 0);

    /* Drain the remaining queue; stub responds 200 to every request */
    alert_stop();

    long sent, dropped;
    alert_get_stats(&sent, &dropped);
    /* No items are silently lost: every event either entered the queue
       (and was successfully POSTed) or was dropped at enqueue time */
    CHECK("overflow: sent + dropped == total enqueued",
          sent + dropped == FLOOD_TOTAL);

    stub_stop();
}

/* ── Entry point ─────────────────────────────────────────────────────── */
int main(void)
{
    test_inactive_before_init();
    test_sends_alert();
    test_dedupe();
    test_overflow();

    printf("\n%d failure(s)\n", failures);
    return failures ? EXIT_FAILURE : EXIT_SUCCESS;
}
