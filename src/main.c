#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <unistd.h>
#include <pcap.h>

/* Capture the full packet; 65535 is the maximum IP packet size. */
#define SNAPLEN    65535
/* 0 = only capture packets addressed to this machine (sufficient when running on
   the client itself). Set to 1 on the router so we see other clients' traffic. */
#define PROMISC    0
/* How long pcap waits for packets before returning to our code, in ms.
   This only affects live capture; it does not limit how long we run. */
#define TIMEOUT_MS 1000

/* We only want DNS responses: packets whose UDP source port is 53. */
#define BPF_FILTER "udp src port 53"

typedef struct {
    const char *iface;      /* -i: live capture on this interface (e.g. en0) */
    const char *pcap_file;  /* -r: read from a saved .pcap file instead       */
    int         verbose;    /* -v: print extra detail                          */
} Config;

static void usage(const char *prog)
{
    fprintf(stderr,
        "Usage: %s [-i <iface> | -r <file>] [-v]\n"
        "\n"
        "  -i <iface>  Live capture interface (e.g. en0)\n"
        "  -r <file>   Read packets from a saved .pcap file\n"
        "  -v          Verbose output\n",
        prog);
}

static Config parse_args(int argc, char *argv[])
{
    Config cfg = { .iface = NULL, .pcap_file = NULL, .verbose = 0 };

    int opt;
    while ((opt = getopt(argc, argv, "i:r:v")) != -1) {
        switch (opt) {
        case 'i': cfg.iface     = optarg; break;
        case 'r': cfg.pcap_file = optarg; break;
        case 'v': cfg.verbose   = 1;      break;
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

/*
 * pcap calls this function once per captured packet.
 *
 * user   – arbitrary pointer we passed to pcap_loop (NULL for now).
 * hdr    – pcap metadata: timestamp, caplen (bytes actually captured),
 *           and len (original packet size on the wire).
 * packet – the raw bytes, starting from the Ethernet header.
 */
static void packet_handler(u_char *user,
                            const struct pcap_pkthdr *hdr,
                            const u_char *packet)
{
    /* Suppress "unused parameter" warnings until we use these in later stages. */
    (void)user;
    (void)packet;

    pkt_count++;
    printf("[%ld] DNS response: %u bytes\n", pkt_count, hdr->caplen);
}

int main(int argc, char *argv[])
{
    Config cfg = parse_args(argc, argv);

    char   errbuf[PCAP_ERRBUF_SIZE]; /* pcap writes error messages here */
    pcap_t *handle;

    if (cfg.pcap_file) {
        /* Offline mode: read packets from a file. No root required. */
        handle = pcap_open_offline(cfg.pcap_file, errbuf);
    } else {
        /* Live mode: open the network interface.
           Requires root (sudo) because we're reading packets not addressed to us. */
        handle = pcap_open_live(cfg.iface, SNAPLEN, PROMISC, TIMEOUT_MS, errbuf);
    }

    if (!handle) {
        fprintf(stderr, "pcap error: %s\n", errbuf);
        return EXIT_FAILURE;
    }

    /* Confirm the link layer is Ethernet (DLT_EN10MB).
       Our parser will assume a 14-byte Ethernet header; if the link type is
       something else (e.g. loopback, raw 802.11) those offsets would be wrong. */
    if (pcap_datalink(handle) != DLT_EN10MB) {
        fprintf(stderr, "Error: unsupported link layer %d (expected Ethernet)\n",
                pcap_datalink(handle));
        pcap_close(handle);
        return EXIT_FAILURE;
    }

    /* Compile the BPF filter string into a kernel-ready program. */
    struct bpf_program fp;
    if (pcap_compile(handle, &fp, BPF_FILTER, 1, PCAP_NETMASK_UNKNOWN) == -1) {
        fprintf(stderr, "pcap_compile failed: %s\n", pcap_geterr(handle));
        pcap_close(handle);
        return EXIT_FAILURE;
    }

    /* Install the compiled filter. The kernel will now drop non-matching packets
       before they ever reach our process. */
    if (pcap_setfilter(handle, &fp) == -1) {
        fprintf(stderr, "pcap_setfilter failed: %s\n", pcap_geterr(handle));
        pcap_freecode(&fp);
        pcap_close(handle);
        return EXIT_FAILURE;
    }

    /* The kernel has its own copy of the compiled filter; free ours. */
    pcap_freecode(&fp);

    printf("Capturing DNS responses on %s  (filter: %s)\n",
           cfg.pcap_file ? cfg.pcap_file : cfg.iface,
           BPF_FILTER);

    /* Loop forever (-1) calling packet_handler for each matching packet.
       For -r (file), it stops automatically at EOF. */
    pcap_loop(handle, -1, packet_handler, NULL);

    printf("Done. %ld DNS response(s) seen.\n", pkt_count);
    pcap_close(handle);
    return EXIT_SUCCESS;
}
