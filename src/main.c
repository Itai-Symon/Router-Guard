#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <unistd.h>
#include <signal.h>
#include <pcap.h>
#include "dispatch.h"
#include "domainlist.h"
#include "alert.h"

#define SNAPLEN    65535
#define PROMISC    0
#define TIMEOUT_MS 1000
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

static long    pkt_count = 0;
static pcap_t *g_handle  = NULL;  /* file-static so the signal handler can reach it */

static void packet_handler(u_char *user,
                            const struct pcap_pkthdr *hdr,
                            const u_char *packet)
{
    (void)user;
    pkt_count++;
    dispatch(hdr, (const uint8_t *)packet);
}

/* Called on SIGINT or SIGTERM.  pcap_breakloop is async-signal-safe. */
static void handle_signal(int sig)
{
    (void)sig;
    if (g_handle) pcap_breakloop(g_handle);
}

int main(int argc, char *argv[])
{
    Config cfg = parse_args(argc, argv);

    if (cfg.domains_file) {
        int n = domainlist_load(cfg.domains_file);
        if (n < 0) return EXIT_FAILURE;
        printf("Loaded %d domain(s) from %s\n", n, cfg.domains_file);
    }

    if (cfg.alert_url) {
        if (alert_init(cfg.alert_url, cfg.dedupe_window) != 0) {
            fprintf(stderr, "Error: failed to initialise alert system\n");
            domainlist_free();
            return EXIT_FAILURE;
        }
        if (alert_start() != 0) {
            fprintf(stderr, "Error: failed to start sender thread\n");
            domainlist_free();
            return EXIT_FAILURE;
        }
        printf("Alerts → %s  (dedupe window: %d s)\n",
               cfg.alert_url, cfg.dedupe_window);
    }

    signal(SIGINT,  handle_signal);
    signal(SIGTERM, handle_signal);

    char errbuf[PCAP_ERRBUF_SIZE];

    if (cfg.pcap_file)
        g_handle = pcap_open_offline(cfg.pcap_file, errbuf);
    else
        g_handle = pcap_open_live(cfg.iface, SNAPLEN, PROMISC, TIMEOUT_MS, errbuf);

    if (!g_handle) {
        fprintf(stderr, "pcap error: %s\n", errbuf);
        alert_stop();
        domainlist_free();
        return EXIT_FAILURE;
    }

    if (pcap_datalink(g_handle) != DLT_EN10MB) {
        fprintf(stderr, "Error: unsupported link layer %d (expected Ethernet)\n",
                pcap_datalink(g_handle));
        pcap_close(g_handle);
        alert_stop();
        domainlist_free();
        return EXIT_FAILURE;
    }

    struct bpf_program fp;
    if (pcap_compile(g_handle, &fp, BPF_FILTER, 1, PCAP_NETMASK_UNKNOWN) == -1) {
        fprintf(stderr, "pcap_compile failed: %s\n", pcap_geterr(g_handle));
        pcap_close(g_handle);
        alert_stop();
        domainlist_free();
        return EXIT_FAILURE;
    }
    if (pcap_setfilter(g_handle, &fp) == -1) {
        fprintf(stderr, "pcap_setfilter failed: %s\n", pcap_geterr(g_handle));
        pcap_freecode(&fp);
        pcap_close(g_handle);
        alert_stop();
        domainlist_free();
        return EXIT_FAILURE;
    }
    pcap_freecode(&fp);

    printf("Capturing on %s  (filter: %s)\n",
           cfg.pcap_file ? cfg.pcap_file : cfg.iface,
           BPF_FILTER);

    pcap_loop(g_handle, -1, packet_handler, NULL);
    /* pcap_loop returns -2 when pcap_breakloop is called (signal), or 0 on EOF */

    pcap_close(g_handle);
    g_handle = NULL;

    /* Drain the alert queue before reading sent/dropped so the counts are final */
    alert_stop();
    domainlist_free();

    printf("\n── Stats ───────────────────────────────────────\n");
    printf("  Packets seen    : %ld\n", pkt_count);
    printf("  Domain matches  : %ld\n", dispatch_get_matches());
    if (cfg.alert_url) {
        long sent, dropped;
        alert_get_stats(&sent, &dropped);
        printf("  Alerts sent     : %ld\n", sent);
        printf("  Alerts dropped  : %ld\n", dropped);
    }
    printf("────────────────────────────────────────────────\n");
    return EXIT_SUCCESS;
}
