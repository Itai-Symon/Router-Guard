#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <unistd.h>
#include <pcap.h>
#include "dispatch.h"
#include "domainlist.h"

/* Capture the full packet; 65535 is the maximum IP packet size. */
#define SNAPLEN    65535
/* 0 = only capture packets addressed to this machine (sufficient when running on
   the client itself). Set to 1 on the router so we see other clients' traffic. */
#define PROMISC    0
/* How long pcap waits for packets before returning to our code, in ms.
   This only affects live capture; it does not limit how long we run. */
#define TIMEOUT_MS 1000

/* Capture DNS responses, HTTP requests, and TLS ClientHellos. */
#define BPF_FILTER \
    "udp src port 53 or (tcp dst port 80) or (tcp dst port 443)"

typedef struct {
    const char *iface;        /* -i: live capture on this interface (e.g. en0) */
    const char *pcap_file;    /* -r: read from a saved .pcap file instead       */
    const char *domains_file; /* -d: optional domain watchlist file             */
    int         verbose;      /* -v: print extra detail                         */
} Config;

static void usage(const char *prog)
{
    fprintf(stderr,
        "Usage: %s [-i <iface> | -r <file>] [-d <domains>] [-v]\n"
        "\n"
        "  -i <iface>    Live capture interface (e.g. en0)\n"
        "  -r <file>     Read packets from a saved .pcap file\n"
        "  -d <domains>  File with one domain per line to watch for\n"
        "  -v            Verbose output\n",
        prog);
}

static Config parse_args(int argc, char *argv[])
{
    Config cfg = {
        .iface        = NULL,
        .pcap_file    = NULL,
        .domains_file = NULL,
        .verbose      = 0,
    };

    int opt;
    while ((opt = getopt(argc, argv, "i:r:d:v")) != -1) {
        switch (opt) {
        case 'i': cfg.iface        = optarg; break;
        case 'r': cfg.pcap_file    = optarg; break;
        case 'd': cfg.domains_file = optarg; break;
        case 'v': cfg.verbose      = 1;      break;
        default:
            usage(argv[0]);
            exit(EXIT_FAILURE);
        }
    }

    /* Exactly one of -i or -r is required. */
    if (!cfg.iface && !cfg.pcap_file) {
        fprintf(stderr, "Error: provide -i <iface> for live capture or -r <file> to read a pcap\n");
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

/* Running total of packets seen; printed at the end. */
static long pkt_count = 0;

static void packet_handler(u_char *user,
                            const struct pcap_pkthdr *hdr,
                            const u_char *packet)
{
    (void)user;
    pkt_count++;
    dispatch(hdr, (const uint8_t *)packet);
}

int main(int argc, char *argv[])
{
    Config cfg = parse_args(argc, argv);

    if (cfg.domains_file) {
        int n = domainlist_load(cfg.domains_file);
        if (n < 0) return EXIT_FAILURE;
        printf("Loaded %d domain(s) from %s\n", n, cfg.domains_file);
    }

    char   errbuf[PCAP_ERRBUF_SIZE];
    pcap_t *handle;

    if (cfg.pcap_file) {
        handle = pcap_open_offline(cfg.pcap_file, errbuf);
    } else {
        handle = pcap_open_live(cfg.iface, SNAPLEN, PROMISC, TIMEOUT_MS, errbuf);
    }

    if (!handle) {
        fprintf(stderr, "pcap error: %s\n", errbuf);
        domainlist_free();
        return EXIT_FAILURE;
    }

    if (pcap_datalink(handle) != DLT_EN10MB) {
        fprintf(stderr, "Error: unsupported link layer %d (expected Ethernet)\n",
                pcap_datalink(handle));
        pcap_close(handle);
        domainlist_free();
        return EXIT_FAILURE;
    }

    struct bpf_program fp;
    if (pcap_compile(handle, &fp, BPF_FILTER, 1, PCAP_NETMASK_UNKNOWN) == -1) {
        fprintf(stderr, "pcap_compile failed: %s\n", pcap_geterr(handle));
        pcap_close(handle);
        domainlist_free();
        return EXIT_FAILURE;
    }

    if (pcap_setfilter(handle, &fp) == -1) {
        fprintf(stderr, "pcap_setfilter failed: %s\n", pcap_geterr(handle));
        pcap_freecode(&fp);
        pcap_close(handle);
        domainlist_free();
        return EXIT_FAILURE;
    }

    pcap_freecode(&fp);

    printf("Capturing DNS responses on %s  (filter: %s)\n",
           cfg.pcap_file ? cfg.pcap_file : cfg.iface,
           BPF_FILTER);

    pcap_loop(handle, -1, packet_handler, NULL);

    printf("Done. %ld DNS response(s) seen.\n", pkt_count);
    pcap_close(handle);
    domainlist_free();
    return EXIT_SUCCESS;
}
