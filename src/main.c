#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <unistd.h>
#include <errno.h>
#include <signal.h>
#include <poll.h>
#include <pcap.h>
#include "dispatch.h"
#include "domainlist.h"
#include "alert.h"

#define SNAPLEN             65535
#define PROMISC             0
#define PCAP_READ_TIMEOUT_MS 100
#define PCAP_BUFFER_BYTES   (4 * 1024 * 1024)   /* room for short bursts */
#define LOOP_MAX_IDLE_MS    1000
#define DEFAULT_DEDUPE_WINDOW 60

/* Capture DNS responses, HTTP requests, and TLS ClientHellos. */
#define BPF_FILTER \
    "udp src port 53 or (tcp dst port 80) or (tcp dst port 443)"

typedef struct {
    const char *iface;        /* -i: live capture interface (e.g. en0)     */
    const char *pcap_file;    /* -r: read from a saved .pcap file           */
    const char *domains_file; /* -d: optional domain watchlist file         */
    const char *alert_url;    /* -u: optional HTTP endpoint for JSON alerts */
    int         dedupe_window;/* -w: dedupe window in seconds               */
    int         verbose;      /* -v: extra output                           */
} Config;

static void usage(const char *prog)
{
    fprintf(stderr,
        "Usage: %s [-i <iface> | -r <file>] [-d <domains>] [-u <url>] [-w <secs>] [-v]\n"
        "\n"
        "  -i <iface>    Live capture interface (e.g. en0)\n"
        "  -r <file>     Read packets from a saved .pcap file\n"
        "  -d <domains>  File with one domain per line to watch for\n"
        "  -u <url>      POST JSON alerts to this URL\n"
        "  -w <secs>     Suppress duplicate alerts for this many seconds (default: %d)\n"
        "  -v            Verbose output\n",
        prog, DEFAULT_DEDUPE_WINDOW);
}

static Config parse_args(int argc, char *argv[])
{
    Config cfg = {
        .iface         = NULL,
        .pcap_file     = NULL,
        .domains_file  = NULL,
        .alert_url     = NULL,
        .dedupe_window = DEFAULT_DEDUPE_WINDOW,
        .verbose       = 0,
    };

    int opt;
    while ((opt = getopt(argc, argv, "i:r:d:u:w:v")) != -1) {
        switch (opt) {
        case 'i': cfg.iface        = optarg;       break;
        case 'r': cfg.pcap_file    = optarg;       break;
        case 'd': cfg.domains_file = optarg;       break;
        case 'u': cfg.alert_url    = optarg;       break;
        case 'w': cfg.dedupe_window = atoi(optarg);break;
        case 'v': cfg.verbose      = 1;            break;
        default:
            usage(argv[0]);
            exit(EXIT_FAILURE);
        }
    }

    if (!cfg.iface && !cfg.pcap_file) {
        fprintf(stderr, "Error: provide -i <iface> or -r <file>\n");
        usage(argv[0]);
        exit(EXIT_FAILURE);
    }
    if (cfg.iface && cfg.pcap_file) {
        fprintf(stderr, "Error: -i and -r are mutually exclusive\n");
        usage(argv[0]);
        exit(EXIT_FAILURE);
    }

    return cfg;
}

static long               pkt_count = 0;
static volatile sig_atomic_t g_stop  = 0;

static void packet_handler(u_char *user,
                            const struct pcap_pkthdr *hdr,
                            const u_char *packet)
{
    (void)user;
    pkt_count++;
    dispatch(hdr, (const uint8_t *)packet);
}

static void handle_signal(int sig)
{
    (void)sig;
    g_stop = 1;
}

/*
 * Open a live interface with explicit buffer and immediate-mode settings.
 * Returns an activated pcap_t or NULL (and prints to stderr).
 *   - pcap_set_immediate_mode: on BSD/macOS, poll() on the pcap fd will
 *     only wake up on packets if either immediate mode or the read timeout
 *     is set; we set both for portability.
 *   - pcap_set_buffer_size: larger kernel buffer absorbs bursts.
 */
static pcap_t *open_live(const char *iface)
{
    char    errbuf[PCAP_ERRBUF_SIZE] = {0};
    pcap_t *h = pcap_create(iface, errbuf);
    if (!h) {
        fprintf(stderr, "pcap_create: %s\n", errbuf);
        return NULL;
    }

    pcap_set_snaplen       (h, SNAPLEN);
    pcap_set_promisc       (h, PROMISC);
    pcap_set_timeout       (h, PCAP_READ_TIMEOUT_MS);
    pcap_set_buffer_size   (h, PCAP_BUFFER_BYTES);
    pcap_set_immediate_mode(h, 1);

    int r = pcap_activate(h);
    if (r < 0) {
        fprintf(stderr, "pcap_activate: %s\n", pcap_statustostr(r));
        pcap_close(h);
        return NULL;
    }
    if (r > 0) {
        /* Warnings (e.g. PCAP_WARNING_PROMISC_NOTSUP) — proceed. */
        fprintf(stderr, "pcap warning: %s\n", pcap_statustostr(r));
    }
    return h;
}

/* Install BPF filter on an open handle; returns 0 on success. */
static int install_filter(pcap_t *h)
{
    struct bpf_program fp;
    if (pcap_compile(h, &fp, BPF_FILTER, 1, PCAP_NETMASK_UNKNOWN) == -1) {
        fprintf(stderr, "pcap_compile: %s\n", pcap_geterr(h));
        return -1;
    }
    if (pcap_setfilter(h, &fp) == -1) {
        fprintf(stderr, "pcap_setfilter: %s\n", pcap_geterr(h));
        pcap_freecode(&fp);
        return -1;
    }
    pcap_freecode(&fp);
    return 0;
}

/*
 * Single event loop: polls the pcap fd and any sockets curl wants to
 * watch.  Returns when g_stop is raised by a signal handler.
 */
static void run_event_loop(pcap_t *h, int pcap_fd, int alerts_enabled)
{
    while (!g_stop) {
        struct pollfd fds[1 + ALERT_MAX_POLLFDS];

        fds[0].fd      = pcap_fd;
        fds[0].events  = POLLIN;
        fds[0].revents = 0;

        int alert_n = alerts_enabled
                    ? alert_prepare_poll(&fds[1])
                    : 0;
        int nfds = 1 + alert_n;

        /* Clamp poll timeout to the sooner of curl's next deadline or
           our own idle tick (so we notice signals even with no traffic). */
        int tmo = LOOP_MAX_IDLE_MS;
        if (alerts_enabled) {
            long a = alert_poll_timeout_ms();
            if (a >= 0 && a < tmo) tmo = (int)a;
        }

        int r = poll(fds, nfds, tmo);
        if (r < 0) {
            if (errno == EINTR) continue;  /* likely our own signal */
            perror("poll");
            break;
        }

        if (fds[0].revents & (POLLIN | POLLHUP)) {
            /* -1 = drain whatever pcap has buffered right now. */
            int n = pcap_dispatch(h, -1, packet_handler, NULL);
            if (n == -1) {
                fprintf(stderr, "pcap_dispatch: %s\n", pcap_geterr(h));
                break;
            }
        }

        if (alerts_enabled)
            alert_handle_events(&fds[1], alert_n);
    }
}

int main(int argc, char *argv[])
{
    Config cfg = parse_args(argc, argv);

    if (cfg.domains_file) {
        int n = domainlist_load(cfg.domains_file);
        if (n < 0) return EXIT_FAILURE;
        printf("Loaded %d domain(s) from %s\n", n, cfg.domains_file);
    }

    int alerts_enabled = 0;
    if (cfg.alert_url) {
        if (alert_init(cfg.alert_url, cfg.dedupe_window) != 0) {
            fprintf(stderr, "Error: failed to initialise alert system\n");
            domainlist_free();
            return EXIT_FAILURE;
        }
        alerts_enabled = 1;
        printf("Alerts → %s  (dedupe window: %d s)\n",
               cfg.alert_url, cfg.dedupe_window);
    }

    /* Install signal handlers before opening pcap so we can break cleanly. */
    signal(SIGINT,  handle_signal);
    signal(SIGTERM, handle_signal);
    /* libcurl on a half-closed TCP connection would otherwise trip SIGPIPE,
       and so would our stub-writes in tests; ignore it process-wide. */
    signal(SIGPIPE, SIG_IGN);

    pcap_t *h = NULL;
    if (cfg.pcap_file) {
        char errbuf[PCAP_ERRBUF_SIZE] = {0};
        h = pcap_open_offline(cfg.pcap_file, errbuf);
        if (!h) {
            fprintf(stderr, "pcap_open_offline: %s\n", errbuf);
            if (alerts_enabled) alert_stop();
            domainlist_free();
            return EXIT_FAILURE;
        }
    } else {
        h = open_live(cfg.iface);
        if (!h) {
            if (alerts_enabled) alert_stop();
            domainlist_free();
            return EXIT_FAILURE;
        }
    }

    if (pcap_datalink(h) != DLT_EN10MB) {
        fprintf(stderr, "Error: unsupported link layer %d (expected Ethernet)\n",
                pcap_datalink(h));
        pcap_close(h);
        if (alerts_enabled) alert_stop();
        domainlist_free();
        return EXIT_FAILURE;
    }

    if (install_filter(h) != 0) {
        pcap_close(h);
        if (alerts_enabled) alert_stop();
        domainlist_free();
        return EXIT_FAILURE;
    }

    printf("Capturing on %s  (filter: %s)\n",
           cfg.pcap_file ? cfg.pcap_file : cfg.iface,
           BPF_FILTER);

    if (cfg.pcap_file) {
        /* Offline: no fd to poll; drain the file in one shot, then pump
           the alert loop to send whatever was enqueued. */
        if (pcap_dispatch(h, -1, packet_handler, NULL) == -1)
            fprintf(stderr, "pcap_dispatch: %s\n", pcap_geterr(h));
        /* alert_stop pumps its own grace loop; no separate drain needed. */
    } else {
        char errbuf[PCAP_ERRBUF_SIZE] = {0};
        if (pcap_setnonblock(h, 1, errbuf) == -1) {
            fprintf(stderr, "pcap_setnonblock: %s\n", errbuf);
            pcap_close(h);
            if (alerts_enabled) alert_stop();
            domainlist_free();
            return EXIT_FAILURE;
        }
        int pcap_fd = pcap_get_selectable_fd(h);
        if (pcap_fd < 0) {
            fprintf(stderr, "Error: pcap handle is not selectable on this platform\n");
            pcap_close(h);
            if (alerts_enabled) alert_stop();
            domainlist_free();
            return EXIT_FAILURE;
        }
        run_event_loop(h, pcap_fd, alerts_enabled);
    }

    /* Capture pcap drop stats before closing (live only). */
    struct pcap_stat ps = {0};
    int have_pcap_stats = 0;
    if (!cfg.pcap_file && pcap_stats(h, &ps) == 0) have_pcap_stats = 1;

    pcap_close(h);

    if (alerts_enabled) alert_stop();
    domainlist_free();

    printf("\n── Stats ───────────────────────────────────────\n");
    printf("  Packets seen    : %ld\n", pkt_count);
    printf("  Domain matches  : %ld\n", dispatch_get_matches());
    if (have_pcap_stats) {
        printf("  pcap kernel drop: %u\n", ps.ps_drop);
        printf("  pcap iface drop : %u\n", ps.ps_ifdrop);
    }
    if (alerts_enabled) {
        long sent, dropped;
        alert_get_stats(&sent, &dropped);
        printf("  Alerts sent     : %ld\n", sent);
        printf("  Alerts dropped  : %ld\n", dropped);
    }
    printf("────────────────────────────────────────────────\n");
    return EXIT_SUCCESS;
}
