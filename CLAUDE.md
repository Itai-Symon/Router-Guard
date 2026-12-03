# Router Guard – Home Assignment

## The assignment
Build a "guard" process that runs on a router and sends an HTTP alert to a remote server
whenever a user on the network accesses a domain from a provided list.

Requirements from the assignment:
- Runs on a router VM and on regular Linux. Provide build instructions for both.
- Identification by parsing packets. Must be VERY efficient: the router may serve a large network.
- External packet-sniffing libraries are allowed.
- AI use is encouraged; .md files we create may be included.
- The main file MUST contain the comment: `remove before flight`
- Deliverable: a Git repo with source code and a concise README (build instructions, usage, sample output).

## How we work (important)
- I (Itai) will be asked about this code in a follow-up interview, so I must understand every line.
- Work in small stages, one at a time. Before writing code for a stage, explain the plan briefly.
- After each stage, explain what was written and why, then wait for my OK before the next stage.
- Prefer simple, readable C over clever C. Comment the "why", not the "what".
- Every stage ends with something that compiles and a way to test it.

## Technical decisions
- Language: C (C11). Build with a Makefile. Compile with `-Wall -Wextra -O2`.
- Capture: libpcap, passive sniffing (we alert, we do not block).
- Efficiency: a kernel BPF filter so only relevant packets reach user space:
  - TCP dst port 443 where the TLS record is a Handshake (0x16) of type ClientHello (0x01)
  - optionally UDP dst port 53 (DNS queries) and TCP dst port 80 (HTTP Host header)
- Parsing: Ethernet (+VLAN) → IPv4/IPv6 → TCP/UDP → TLS ClientHello → SNI extension (type 0x0000).
  Packets are untrusted input: bounds-check every read, never read past the captured length,
  read each header's length from the header itself.
- Matching: load the domain list into a hash set. A domain matches if it, or any parent domain,
  is in the list (sub.example.com matches example.com). Case-insensitive.
- Alerts: the capture loop must NEVER block on the network.
  Capture thread pushes events to a bounded queue; a separate sender thread posts JSON with libcurl.
  Dedupe: one alert per (client, domain) within a time window. Retry with backoff. If the queue is full,
  drop and count it.
- Alert payload (JSON): timestamp, client IP, client MAC, domain, source (sni/dns/http).
- Config via command-line flags: interface, domains file, alert URL, dedupe window, verbosity.
- Graceful shutdown on SIGINT/SIGTERM; print stats (packets seen, matches, alerts sent, alerts dropped).

## Targets
- Linux: build with system libpcap-dev and libcurl dev packages.
- Router VM: OpenWrt (x86-64 VM). Cross-compile with the OpenWrt SDK as an OpenWrt package.
- My laptop is a Mac: build and test inside a Linux environment (Docker or a UTM VM), not on macOS directly.

## Known limitations (to document in the README)
- ECH (Encrypted Client Hello) hides the SNI.
- QUIC/HTTP3 (UDP 443): SNI is not visible the same way; out of scope unless time allows.
- A large ClientHello can span several TCP segments; we parse the first segment only.
- DNS over HTTPS hides DNS queries.

## Stages
1. Skeleton: repo layout, Makefile, main.c with flag parsing and the `remove before flight` comment.
2. Capture: open the interface with libpcap, apply the BPF filter, count packets.
3. Parsers: Ethernet/VLAN, IPv4/IPv6, TCP. Unit tests.
4. TLS ClientHello → SNI parser. Unit tests with real ClientHello bytes.
5. Domain list: hash set + parent-domain matching. Unit tests.
6. Alerts: bounded queue + sender thread (libcurl), dedupe, retries. A tiny local test server.
7. Optional: DNS query and HTTP Host parsing.
8. Stats, logging, signals, graceful shutdown.
9. Builds: Linux and OpenWrt SDK package. Test inside an OpenWrt VM.
10. README with build instructions, usage, sample output, design notes and limitations.