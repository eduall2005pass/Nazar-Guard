"""Unit tests and performance check for the built-in local DNS filter server."""

import socket
import struct
import sys
import time
import unittest
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))

from service.dns_server import (
    TYPE_A,
    TYPE_AAAA,
    DomainMatcher,
    LocalDnsServer,
    build_blocked_response,
    parse_dns_question,
)


def _make_query(domain: str, qtype: int = TYPE_A, tx_id: bytes = b"\x12\x34") -> bytes:
    header = tx_id + struct.pack("!HHHHH", 0x0100, 1, 0, 0, 0)
    qname = b"".join(bytes([len(p)]) + p.encode("ascii") for p in domain.split(".")) + b"\x00"
    return header + qname + struct.pack("!HH", qtype, 1)


class DnsServerTests(unittest.TestCase):
    def test_matcher_exact_subdomain_allowlist_and_toggle(self):
        m = DomainMatcher()
        m.update(["badsite.com", "adult.example.org"], allowlist=["ok.badsite.com"], enabled=True)

        self.assertTrue(m.is_blocked("badsite.com"))
        self.assertTrue(m.is_blocked("www.badsite.com"))
        self.assertTrue(m.is_blocked("cdn.m.badsite.com"))
        self.assertFalse(m.is_blocked("ok.badsite.com"))
        self.assertFalse(m.is_blocked("sub.ok.badsite.com"))
        self.assertFalse(m.is_blocked("google.com"))
        self.assertFalse(m.is_blocked("safe-site.net"))

        # When Admin pauses protection
        m.update(["badsite.com"], enabled=False)
        self.assertFalse(m.is_blocked("badsite.com"))

    def test_parse_and_block_response_wire_format(self):
        pkt_a = _make_query("cdn.badsite.com", TYPE_A)
        parsed = parse_dns_question(pkt_a)
        self.assertIsNotNone(parsed)
        qname, qtype, qclass, q_end = parsed
        self.assertEqual((qname, qtype, qclass), ("cdn.badsite.com", TYPE_A, 1))

        resp_a = build_blocked_response(pkt_a, qtype, q_end)
        self.assertEqual(resp_a[:2], b"\x12\x34")
        self.assertEqual(resp_a[-4:], b"\x00\x00\x00\x00")

        pkt_aaaa = _make_query("cdn.badsite.com", TYPE_AAAA)
        _, qt6, _, qe6 = parse_dns_question(pkt_aaaa)
        resp_aaaa = build_blocked_response(pkt_aaaa, qt6, qe6)
        self.assertEqual(resp_aaaa[-16:], b"\x00" * 16)

    def test_high_scale_lookup_speed(self):
        domains = [f"adult-domain-{i}.example.com" for i in range(200_000)]
        m = DomainMatcher()
        t0 = time.perf_counter()
        count = m.update(domains)
        load_ms = (time.perf_counter() - t0) * 1000
        self.assertEqual(count, 200_000)

        t1 = time.perf_counter()
        hits = 0
        for i in range(10_000):
            if m.is_blocked(f"sub.adult-domain-{i}.example.com"):
                hits += 1
        lookup_ms = (time.perf_counter() - t1) * 1000
        self.assertEqual(hits, 10_000)
        # 10,000 subdomain lookups should easily stay well under 250ms in pure Python
        self.assertLess(lookup_ms, 250.0, f"Lookup too slow: {lookup_ms:.1f}ms (load {load_ms:.1f}ms)")

    def test_live_udp_block_roundtrip(self):
        m = DomainMatcher()
        m.update(["blocked-live.test"])
        srv = LocalDnsServer(m, bind_ip="127.0.0.1", port=0, upstreams=("127.0.0.1:65530",))
        port = srv.start()
        try:
            with socket.socket(socket.AF_INET, socket.SOCK_DGRAM) as cli:
                cli.settimeout(2.0)
                cli.sendto(_make_query("www.blocked-live.test", TYPE_A), ("127.0.0.1", port))
                data, _ = cli.recvfrom(4096)
                self.assertEqual(data[:2], b"\x12\x34")
                self.assertEqual(data[-4:], b"\x00\x00\x00\x00")
                self.assertEqual(srv.blocked_queries, 1)
        finally:
            srv.stop()


if __name__ == "__main__":
    unittest.main()
