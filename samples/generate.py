#!/usr/bin/env python3
"""
Generate samples/mixed.pcap — a small pcap exercising every source
router-guard knows how to parse (DNS, HTTP Host, TLS SNI).

The resulting pcap is committed to the repo, so testers do not need scapy.
Only re-run this script when the demo scenario needs to change.

    pip install scapy
    python3 samples/generate.py

Scenario:
  1. DNS response   : client 192.168.0.10 ← resolver, play.google.com
  2. HTTP GET       : client 192.168.0.11 → example.com:80
  3. TLS ClientHello: client 192.168.0.12 → github.com:443
  4. TLS ClientHello: client 192.168.0.12 → notmatched.com:443  (non-match)
  5. HTTP GET       : client 192.168.0.11 → example.com:80       (dedupe)
"""
from pathlib import Path

from scapy.all import (
    DNS, DNSQR, DNSRR, Ether, IP, TCP, UDP, Raw, wrpcap,
)


RESOLVER_IP = "192.168.0.1"
RESOLVER_MAC = "aa:bb:cc:00:00:01"

# Three distinct clients so the dashboard shows variety.
CLIENT_DNS = ("192.168.0.10", "aa:bb:cc:00:00:10")
CLIENT_HTTP = ("192.168.0.11", "aa:bb:cc:00:00:11")
CLIENT_TLS = ("192.168.0.12", "aa:bb:cc:00:00:12")


def tls_client_hello(sni: str) -> bytes:
    """Minimal but valid TLS ClientHello record containing an SNI extension.

    Layout (big-endian, lengths in bytes):
      record : type(0x16) version(0x0301) length(u16) + handshake
      hs     : type(0x01) length(u24) version(0x0303) random(32) + body
      body   : session_id(u8=0) cipher_suites(u16 len = 2, 0x002f)
               compression_methods(u8 len = 1, 0x00)
               extensions(u16 len + items)
      ext    : type(0x0000 server_name) length(u16)
               server_name_list(u16 len)
                 name_type(0x00 host_name) name(u16 len + bytes)
    """
    host = sni.encode("ascii")

    # server_name_list entry: name_type(1) + u16 len + host
    sn_entry = b"\x00" + len(host).to_bytes(2, "big") + host
    # server_name_list: u16 len + entries
    sn_list = len(sn_entry).to_bytes(2, "big") + sn_entry
    # extension: type(2) + u16 len + payload
    ext_sni = b"\x00\x00" + len(sn_list).to_bytes(2, "big") + sn_list
    # extensions block: u16 len + extensions
    exts = len(ext_sni).to_bytes(2, "big") + ext_sni

    body = (
        b"\x00"                         # session_id length = 0
        b"\x00\x02\x00\x2f"             # cipher_suites: len=2, TLS_RSA_WITH_AES_128_CBC_SHA
        b"\x01\x00"                     # compression_methods: len=1, null
        + exts
    )
    handshake_body = b"\x03\x03" + (b"\x00" * 32) + body     # version + random + body
    handshake = (
        b"\x01"                                              # handshake type: ClientHello
        + len(handshake_body).to_bytes(3, "big")             # 24-bit length
        + handshake_body
    )
    record = (
        b"\x16"                                              # content type: handshake
        b"\x03\x01"                                          # legacy version TLS 1.0
        + len(handshake).to_bytes(2, "big")
        + handshake
    )
    return record


def pkt_dns_response() -> Ether:
    cip, cmac = CLIENT_DNS
    qname = "play.google.com"
    return (
        Ether(src=RESOLVER_MAC, dst=cmac)
        / IP(src=RESOLVER_IP, dst=cip)
        / UDP(sport=53, dport=33333)
        / DNS(
            id=0x1234, qr=1, aa=0, rd=1, ra=1,
            qd=DNSQR(qname=qname, qtype="A"),
            an=DNSRR(rrname=qname, type="A", ttl=60, rdata="142.251.46.238"),
        )
    )


def pkt_http_get(host: str) -> Ether:
    cip, cmac = CLIENT_HTTP
    req = (
        f"GET / HTTP/1.1\r\n"
        f"Host: {host}\r\n"
        f"User-Agent: router-guard-demo/1.0\r\n"
        f"Accept: */*\r\n\r\n"
    ).encode("ascii")
    return (
        Ether(src=cmac, dst=RESOLVER_MAC)
        / IP(src=cip, dst="93.184.216.34")
        / TCP(sport=44444, dport=80, flags="PA", seq=1, ack=1)
        / Raw(load=req)
    )


def pkt_tls_client_hello(sni: str) -> Ether:
    cip, cmac = CLIENT_TLS
    return (
        Ether(src=cmac, dst=RESOLVER_MAC)
        / IP(src=cip, dst="140.82.121.3")
        / TCP(sport=55555, dport=443, flags="PA", seq=1, ack=1)
        / Raw(load=tls_client_hello(sni))
    )


def main() -> None:
    packets = [
        pkt_dns_response(),
        pkt_http_get("example.com"),
        pkt_tls_client_hello("github.com"),
        pkt_tls_client_hello("notmatched.com"),
        pkt_http_get("example.com"),      # same (client, domain) → dedupe
    ]
    out = Path(__file__).with_name("mixed.pcap")
    wrpcap(str(out), packets)
    print(f"Wrote {out} ({out.stat().st_size} bytes, {len(packets)} packets)")


if __name__ == "__main__":
    main()
