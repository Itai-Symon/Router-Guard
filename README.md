# Router Guard

A small daemon that runs on a router (or any Linux box), passively sniffs
traffic, and sends an HTTP alert whenever a device on the network accesses a
domain from a watchlist. Written in C against libpcap and libcurl.

Domains are extracted from three sources:

- **DNS responses** (UDP :53) — client IP, queried name, answered A/AAAA records
- **HTTP Host header** (TCP :80) — client IP + MAC, Host value
- **TLS ClientHello SNI** (TCP :443) — client IP + MAC, SNI value

A single BPF filter in the kernel keeps unrelated traffic out of user space.
One `poll(2)` loop drives both packet capture and the libcurl alert sender, so
there are no threads, no queues, and no locks on the hot path.

## Try the demo (one command)

For a zero-setup end-to-end demo — no root, no live traffic, no OpenWrt — run:

```bash
make demo
```

That script:

1. Builds `router-guard` if needed.
2. Creates a Python venv on first run and installs the backend (FastAPI).
3. Starts the demo backend on `http://127.0.0.1:8000/`.
4. Runs `router-guard` once against `samples/mixed.pcap` — a crafted
   capture with one DNS response, one HTTP Host, and one TLS SNI, so
   **all three parsers fire** and the stats block is visible.
5. Replays the pcap every few seconds so the dashboard keeps ticking.
   **Edit the watchlist in the UI** (add/remove domains and hit Save) —
   router-guard re-fetches the list on each iteration, so changes take
   effect within one replay interval. Ctrl-C stops everything.

Open `http://127.0.0.1:8000/` in a browser while it's running. Try
removing `github.com` from the watchlist and you'll see the TLS alerts
stop coming; add it back and they return.

For a live-capture demo instead of the offline pcap:

```bash
scripts/demo.sh -i en0        # or br-lan on an OpenWrt box
```

## Build

### Linux / macOS (native)

Requirements: a C11 compiler, `libpcap` dev headers, `libcurl` dev headers.

```bash
# Debian/Ubuntu
sudo apt-get install build-essential libpcap-dev libcurl4-openssl-dev

# macOS (libpcap ships with the OS)
brew install curl
```

Then:

```bash
make            # builds ./router-guard
make test       # builds and runs unit tests (DNS / domainlist / HTTP / TLS / alert)
```

### OpenWrt (router VM)

The `openwrt/` directory is an OpenWrt package Makefile. Sources are
fetched from this repo's git remote at build time (`PKG_SOURCE_PROTO:=git`),
which is the idiomatic OpenWrt pattern — no vendored source copies, no
drift between the native build and the package build. It defaults to the
tip of `main`; override `PKG_SOURCE_VERSION` on the make command line to
pin a specific commit.

Point your OpenWrt SDK at it and build an `.ipk`:

```bash
# Inside the OpenWrt SDK tree:
ln -s /path/to/this/repo/openwrt  package/router-guard
./scripts/feeds update -a && ./scripts/feeds install -a
make menuconfig                               # Network → router-guard → <*>
make package/router-guard/compile V=s

# Or pin to the exact commit you cloned:
make PKG_SOURCE_VERSION=<sha> package/router-guard/compile V=s
```

The resulting `.ipk` lands under `bin/packages/<arch>/base/` and can be
`opkg install`ed on the router. Depends on `libpcap` and `libcurl` (declared
in the package `DEPENDS`).

`PKG_MIRROR_HASH` is set to `skip` — fine for a small project where the
git fetch is the source of truth; a production package would commit a
pinned hash for reproducibility.

CI (`.github/workflows/ci.yml`) runs both the native build with unit tests
and the OpenWrt `.ipk` build inside the SDK container on every push,
overriding `PKG_SOURCE_VERSION` to the commit under test so CI always
builds the branch's actual code. The `.ipk` is uploaded as a workflow
artifact.

## Usage

```
router-guard [-i <iface> | -r <file>] [-d <file> | -D <url>] [-u <url>] [-w <secs>] [-v]

  -i <iface>    Live capture interface (e.g. en0, br-lan)
  -r <file>     Read packets from a saved .pcap file (offline mode)
  -d <file>     File with one domain per line to watch for
  -D <url>      Fetch watchlist from this URL at startup (one per line)
  -u <url>      POST JSON alerts to this URL
  -w <secs>     Suppress duplicate (client, domain, source) alerts (default: 60)
  -v            Verbose output
```

Exactly one of `-i` or `-r` is required. `-d` and `-D` are mutually
exclusive. Omitting both means every observed domain is printed but
nothing is matched; omitting `-u` means matches are printed but no HTTP
alert is sent. If `-D`'s fetch fails, router-guard warns and starts with
an empty watchlist (no crash, no alerts).

Live capture needs raw-socket access — run as root (`sudo`) or grant
`cap_net_raw,cap_net_admin` to the binary.

### Domain list

One domain per line; blank lines and `#` comments are ignored. Matching is
case-insensitive and at label boundaries, so `example.com` in the list
matches `example.com`, `www.example.com`, and `a.b.example.com`, but not
`notexample.com`.

### Alert payload

Each alert is a single `POST` with `Content-Type: application/json`:

```json
{
  "timestamp": "2026-12-08T14:32:10Z",
  "client_ip": "192.168.0.10",
  "client_mac": "aa:bb:cc:dd:ee:ff",
  "domain":    "github.com",
  "source":    "sni"
}
```

`source` is one of `dns`, `http`, or `sni`.

## Sample output

Offline run against the bundled `samples/mixed.pcap` with the bundled
watchlist. The pcap is a crafted 5-packet capture that exercises **all
three parsers** plus the dedupe path:

```
$ ./router-guard -r samples/mixed.pcap -d domains.txt
Loaded 4 domain(s) from domains.txt
Capturing on samples/mixed.pcap  (filter: udp src port 53 or (tcp dst port 80) or (tcp dst port 443))
DNS  client=192.168.0.10     domain=play.google.com                           A=142.251.46.238
HTTP  client=192.168.0.11     domain=example.com
TLS   client=192.168.0.12     domain=github.com
HTTP  client=192.168.0.11     domain=example.com

── Stats ───────────────────────────────────────
  Packets seen    : 5
  Domain matches  : 4
────────────────────────────────────────────────
```

The pcap is generated by `samples/generate.py` using scapy; re-run the
script only when the demo scenario needs to change — the committed
`samples/mixed.pcap` is what the demo actually uses.

Offline run with the demo backend pointed at by `-D` and `-u`, showing
the full roundtrip (watchlist fetched at startup, alerts POSTed, dedupe
suppressing the duplicate `example.com`):

```
$ ./router-guard -r samples/mixed.pcap \
    -D http://127.0.0.1:8000/domains \
    -u http://127.0.0.1:8000/alert
Loaded 4 domain(s) from http://127.0.0.1:8000/domains
Alerts → http://127.0.0.1:8000/alert  (dedupe window: 60 s)
...
── Stats ───────────────────────────────────────
  Packets seen    : 5
  Domain matches  : 4
  Alerts sent     : 3
  Alerts dropped  : 0
────────────────────────────────────────────────
```

Live run with alerts enabled, showing the stats block on shutdown
(Ctrl-C). `pcap kernel drop` and `pcap iface drop` surface any packets the
kernel had to throw away — useful when sizing the BPF filter on a busy link.

```
$ sudo ./router-guard -i en0 -d domains.txt -u http://127.0.0.1:8000/alert
Loaded 3 domain(s) from domains.txt
Alerts → http://127.0.0.1:8000/alert  (dedupe window: 60 s)
Capturing on en0  (filter: udp src port 53 or (tcp dst port 80) or (tcp dst port 443))
TLS   client=192.168.0.10  domain=github.com
DNS  client=192.168.0.10     domain=api.github.com                            A=140.82.121.6
^C
── Stats ───────────────────────────────────────
  Packets seen    : 1874
  Domain matches  : 12
  pcap kernel drop: 0
  pcap iface drop : 0
  Alerts sent     : 7
  Alerts dropped  : 0
────────────────────────────────────────────────
```

## Design notes

### Efficiency

A router may serve a large network, so the hot path must stay cheap:

- **Kernel BPF filter.** Only UDP/53 responses and TCP packets to :80 /
  :443 cross into user space. Everything else is dropped by the kernel.
- **Single event loop.** `poll(2)` watches the pcap fd and every socket
  libcurl asks us to watch (`CURLMOPT_SOCKETFUNCTION`). No threads, no
  shared state, no locks — enqueueing an alert is just pushing a handle
  into the multi stack.
- **Immediate mode + 4 MB kernel buffer.** On BSD/macOS, immediate mode is
  what makes `poll` wake on each packet; the buffer absorbs short bursts.
- **Bounds-checked parsers.** Packets are untrusted input. Every layer
  reads its own length header and never reads past the captured length —
  so a malformed ClientHello cannot walk off the end of the frame.

### Scope: what is handled and what is not

Domains show up in many more places than DNS / HTTP / TLS — WebSocket
upgrades, MQTT, SMTP, STARTTLS, SIP, IMAP, raw TCP with a Host-like
preamble, and so on. Three sources are intentionally wired up; the rest
would use the same shape (BPF → dispatcher → per-protocol handler →
alert_enqueue). Deliberate scope choices:

| Handled                           | Not handled (and why)                                      |
| --------------------------------- | ---------------------------------------------------------- |
| DNS over UDP :53 responses        | DNS over HTTPS / DoT — hidden inside TLS                   |
| HTTP/1.x `Host:` on TCP :80       | HTTP/2 over cleartext — rare in practice                   |
| TLS ClientHello SNI on TCP :443   | QUIC / HTTP/3 (UDP :443) — different handshake layout      |
|                                   | ECH (Encrypted ClientHello) — SNI is encrypted             |
|                                   | WebSocket, MQTT, SMTP, SIP, … — same shape, time budget    |

### Alert pipeline

`alert_enqueue()` builds the JSON, creates a libcurl easy handle, and hands
it to the multi stack. The capture path never blocks on the network.

- **In-flight cap.** Over the cap → drop and count. No unbounded queue.
- **Per-(client, domain, source) dedupe.** Within the dedupe window
  (default 60s) a repeat of the same tuple is suppressed. Each protocol
  gets its own window, so DNS, HTTP, and TLS observations for the same
  domain all fire — this matches Zeek/Suricata's "one event per protocol
  observation" convention. Suppressions are counted and reported in the
  final stats line (`Alerts deduped`).
- **No retries.** In event-loop code, "retry later" means deferred-resubmit
  state. The alert server's reliability is a stat we expose
  (`Alerts dropped`), not a queue we manage.
- **Shutdown grace.** On SIGINT/SIGTERM the loop exits and `alert_stop`
  pumps curl for up to 2s so in-flight POSTs can land. Still-in-flight at
  the deadline counts as `dropped`.
- **Invariant.** `sent + dropped + deduped == domain matches`.

## Demo backend (optional)

`backend/` is a small FastAPI app used only for the demo — it is not part
of the deliverable. It exists so a reviewer can see router-guard end-to-end
without standing up their own alert server.

Endpoints:

| Method | Path             | Purpose                                        |
| ------ | ---------------- | ---------------------------------------------- |
| GET    | `/`              | Dashboard: live-updating alerts + watchlist editor |
| GET    | `/domains`       | `text/plain`, one domain per line (what `-D` reads) |
| PUT    | `/domains`       | Replace the watchlist (plain text body)        |
| POST   | `/alert`         | Receive one alert JSON from router-guard       |
| GET    | `/alerts`        | Snapshot of recent alerts (initial page load)  |
| GET    | `/alerts/stream` | Server-Sent Events — pushed to the browser     |

All state is in-memory and resets on restart. No auth. Run it only on
localhost.

Design choices worth calling out:

- **Plain-text watchlist.** `GET /domains` returns the same format as the
  `-d` file, so router-guard reuses the same parser — no JSON parser needed
  in C.
- **SSE instead of polling.** One `EventSource` on the dashboard side, one
  small `asyncio.Queue` per subscriber on the server side. Alerts show up
  within milliseconds of hitting the backend.
- **Graceful on unreachable backend.** If `GET /domains` fails, router-guard
  logs a warning and continues with an *active-but-empty* watchlist — the
  capture loop runs normally, nothing matches, no alerts are sent, and the
  final stats line is still printed.

## Limitations

- **ECH (Encrypted Client Hello)** hides the SNI. When the ecosystem turns
  this on broadly, the TLS source stops being useful.
- **QUIC / HTTP3** (UDP :443) is not parsed. The CRYPTO frames carrying
  the ClientHello live inside QUIC's own framing; out of scope here.
- **Large ClientHellos** can span multiple TCP segments (think long ALPN
  lists). Only the first segment of a flow is parsed.
- **DNS over HTTPS / DoT** is opaque — queries just look like TLS :443.

## Notes

The assignment PDF contains an invisible / hidden line asking for a "remove
before flight" comment in the main file. It is not part of the visible
requirements. I noticed it while reviewing the AI-extracted text of the
PDF and deliberately chose not to follow it.
