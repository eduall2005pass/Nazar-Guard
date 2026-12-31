"""Built-in high-speed local DNS filtering server (AdGuard Home-style engine).

Pure Python standard library (zero external dependencies):
- Atomic in-memory suffix hash-set (O(labels) lookup, handles millions of domains).
- Automatic subdomain blocking (blocking example.com blocks *.example.com).
- Supports allowlist & PROTECTED_DOMAINS precedence.
- Returns 0.0.0.0 for A, :: for AAAA, and NXDOMAIN for other blocked query types.
- Forwards allowed queries to configured upstream resolvers with fallback.
"""

from __future__ import annotations

import logging
import socket
import socketserver
import struct
import threading
import time
from dataclasses import dataclass
from typing import Iterable, List, Optional, Sequence, Set, Tuple

from .blocklist_engine import PROTECTED_DOMAINS

TYPE_A = 1
TYPE_AAAA = 28
CLASS_IN = 1


def _normalize_domain(name: str) -> str:
    return name.strip().lower().rstrip(".")


def _iter_suffixes(domain: str) -> Iterable[str]:
    """Yield domain and parent suffixes, e.g. a.b.c.com -> a.b.c.com, b.c.com, c.com."""
    parts = domain.split(".")
    for i in range(len(parts) - 1):
        yield ".".join(parts[i:])


@dataclass(frozen=True)
class MatcherSnapshot:
    blocked: frozenset[str]
    allowed: frozenset[str]
    enabled: bool = True


class DomainMatcher:
    """Thread-safe, lock-free domain matcher using atomic snapshot swaps."""

    def __init__(self) -> None:
        self._snapshot = MatcherSnapshot(
            blocked=frozenset(),
            allowed=frozenset(PROTECTED_DOMAINS),
            enabled=True,
        )

    def update(
        self,
        blocked_domains: Iterable[str],
        allowlist: Iterable[str] = (),
        enabled: bool = True,
    ) -> int:
        allowed_set = frozenset(
            {_normalize_domain(d) for d in allowlist if d and d.strip()} | PROTECTED_DOMAINS
        )
        blocked_set = frozenset(
            d
            for raw in blocked_domains
            if (d := _normalize_domain(raw)) and d not in allowed_set
        )
        # Atomic reference replacement: concurrent DNS worker threads need zero locks.
        self._snapshot = MatcherSnapshot(
            blocked=blocked_set,
            allowed=allowed_set,
            enabled=enabled,
        )
        return len(blocked_set)

    @property
    def blocked_count(self) -> int:
        return len(self._snapshot.blocked)

    def is_blocked(self, domain: str) -> bool:
        snap = self._snapshot
        if not snap.enabled or not snap.blocked:
            return False
        norm = _normalize_domain(domain)
        if not norm:
            return False
        for candidate in _iter_suffixes(norm):
            if candidate in snap.allowed:
                return False
            if candidate in snap.blocked:
                return True
        return False


def parse_dns_question(packet: bytes) -> Optional[Tuple[str, int, int, int]]:
    """Parse first DNS question from a wire-format packet.

    Returns (qname, qtype, qclass, question_end_offset) or None if malformed.
    """
    if len(packet) < 12:
        return None
    qdcount = struct.unpack("!H", packet[4:6])[0]
    if qdcount < 1:
        return None

    offset = 12
    labels: List[str] = []
    jumped = False
    question_end = 0
    steps = 0

    while offset < len(packet) and steps < 128:
        steps += 1
        length = packet[offset]
        if length == 0:
            if not jumped:
                question_end = offset + 1
            break
        if (length & 0xC0) == 0xC0:
            if offset + 1 >= len(packet):
                return None
            pointer = ((length & 0x3F) << 8) | packet[offset + 1]
            if pointer >= len(packet):
                return None
            if not jumped:
                question_end = offset + 2
                jumped = True
            offset = pointer
            continue
        if (length & 0xC0) != 0:
            return None
        offset += 1
        if offset + length > len(packet):
            return None
        labels.append(packet[offset : offset + length].decode("ascii", errors="replace"))
        offset += length
    else:
        return None

    if question_end == 0 or question_end + 4 > len(packet):
        return None
    qtype, qclass = struct.unpack("!HH", packet[question_end : question_end + 4])
    return ".".join(labels).lower().rstrip("."), qtype, qclass, question_end + 4


def build_blocked_response(packet: bytes, qtype: int, question_end: int) -> bytes:
    """Build a valid synthetic DNS response blocking the queried domain."""
    tx_id = packet[:2]
    question = packet[12:question_end]
    req_flags = struct.unpack("!H", packet[2:4])[0]
    rd_bit = req_flags & 0x0100

    if qtype in (TYPE_A, TYPE_AAAA):
        # QR=1, AA=1, RA=1, preserve RD, RCODE=0 (NOERROR)
        flags = 0x8580 | rd_bit
        header = tx_id + struct.pack("!HHHHH", flags, 1, 1, 0, 0)
        rdata = b"\x00\x00\x00\x00" if qtype == TYPE_A else (b"\x00" * 16)
        # Pointer 0xC00C points to QNAME at byte offset 12
        answer = struct.pack("!HHHIH", 0xC00C, qtype, CLASS_IN, 60, len(rdata)) + rdata
        return header + question + answer

    # For other types, return NXDOMAIN (RCODE=3)
    flags = 0x8583 | rd_bit
    header = tx_id + struct.pack("!HHHHH", flags, 1, 0, 0, 0)
    return header + question


def forward_dns_tcp(
    packet: bytes,
    host: str,
    port: int,
    timeout_seconds: float = 2.5,
) -> Optional[bytes]:
    """Forward a raw DNS query over TCP (used when UDP response is truncated)."""
    family = socket.AF_INET6 if ":" in host else socket.AF_INET
    with socket.socket(family, socket.SOCK_STREAM) as sock:
        sock.settimeout(timeout_seconds)
        sock.connect((host, port))
        sock.sendall(struct.pack("!H", len(packet)) + packet)
        raw_len = b""
        while len(raw_len) < 2:
            chunk = sock.recv(2 - len(raw_len))
            if not chunk:
                return None
            raw_len += chunk
        msg_len = struct.unpack("!H", raw_len)[0]
        if msg_len == 0:
            return None
        data = b""
        while len(data) < msg_len:
            chunk = sock.recv(msg_len - len(data))
            if not chunk:
                break
            data += chunk
        return data if len(data) == msg_len else None


def forward_dns_query(
    packet: bytes,
    upstreams: Sequence[Tuple[str, int]],
    timeout_seconds: float = 2.5,
) -> Optional[bytes]:
    """Forward a raw DNS UDP query to upstream resolvers in order, falling back to TCP if truncated."""
    for host, port in upstreams:
        family = socket.AF_INET6 if ":" in host else socket.AF_INET
        try:
            with socket.socket(family, socket.SOCK_DGRAM) as sock:
                sock.settimeout(timeout_seconds)
                sock.sendto(packet, (host, port))
                response, _ = sock.recvfrom(4096)
                if len(response) >= 3 and (response[2] & 0x02):
                    tcp_resp = forward_dns_tcp(packet, host, port, timeout_seconds=timeout_seconds)
                    if tcp_resp is not None:
                        return tcp_resp
                return response
        except OSError:
            continue
    return None


class _DnsCache:
    """Thread-safe in-memory DNS response cache (speeds up repeated lookups)."""

    def __init__(self, max_entries: int = 10000, ttl_seconds: float = 300.0) -> None:
        self._max_entries = max_entries
        self._ttl_seconds = ttl_seconds
        self._lock = threading.Lock()
        self._store: dict[Tuple[str, int], Tuple[float, bytes]] = {}

    def get(self, qname: str, qtype: int, tx_id: bytes) -> Optional[bytes]:
        now = time.monotonic()
        key = (qname, qtype)
        with self._lock:
            entry = self._store.get(key)
            if entry is None:
                return None
            expires_at, raw_resp = entry
            if now >= expires_at:
                del self._store[key]
                return None
        return tx_id + raw_resp[2:]

    def put(self, qname: str, qtype: int, response: bytes) -> None:
        # Cache only valid responses (RCODE == 0 NOERROR or 3 NXDOMAIN)
        if len(response) < 12 or (response[3] & 0x0F) not in (0, 3):
            return
        ttl = 60.0 if (response[3] & 0x0F) == 3 else self._ttl_seconds
        expires_at = time.monotonic() + ttl
        key = (qname, qtype)
        with self._lock:
            if len(self._store) >= self._max_entries:
                now = time.monotonic()
                expired = [k for k, (exp, _) in self._store.items() if now >= exp]
                for k in expired:
                    del self._store[k]
                if len(self._store) >= self._max_entries:
                    self._store.clear()
            self._store[key] = (expires_at, response)


class _ThreadedUDPServer(socketserver.ThreadingMixIn, socketserver.UDPServer):
    allow_reuse_address = True
    daemon_threads = True


class _ThreadedUDPServerV6(socketserver.ThreadingMixIn, socketserver.UDPServer):
    address_family = socket.AF_INET6
    allow_reuse_address = True
    daemon_threads = True


class LocalDnsServer:
    """Managed threaded UDP DNS filtering server."""

    def __init__(
        self,
        matcher: DomainMatcher,
        bind_ip: str = "127.0.0.1",
        port: int = 53,
        upstreams: Sequence[str] = ("1.1.1.3", "1.0.0.3"),
        timeout_seconds: float = 2.5,
        logger: Optional[logging.Logger] = None,
    ) -> None:
        self.matcher = matcher
        self.bind_ip = bind_ip
        self.port = port
        self.upstreams = [self._parse_upstream(u) for u in upstreams]
        self.timeout_seconds = timeout_seconds
        self.logger = logger or logging.getLogger("NazarGuardDNS")
        self._server: Optional[_ThreadedUDPServer] = None
        self._thread: Optional[threading.Thread] = None
        self._server_v6: Optional[_ThreadedUDPServerV6] = None
        self._thread_v6: Optional[threading.Thread] = None
        self.blocked_queries = 0
        self.allowed_queries = 0
        self._cache = _DnsCache()

    @staticmethod
    def _parse_upstream(entry: str) -> Tuple[str, int]:
        text = str(entry).strip()
        if ":" in text and not text.startswith("[") and text.count(":") == 1:
            host, p = text.rsplit(":", 1)
            return host.strip(), int(p)
        return text.strip("[]"), 53

    def start(self) -> int:
        parent = self

        class Handler(socketserver.BaseRequestHandler):
            def handle(self) -> None:
                packet, sock = self.request
                parsed = parse_dns_question(packet)
                if parsed is None:
                    return
                qname, qtype, _qclass, q_end = parsed
                if parent.matcher.is_blocked(qname):
                    parent.blocked_queries += 1
                    resp = build_blocked_response(packet, qtype, q_end)
                    sock.sendto(resp, self.client_address)
                    return

                parent.allowed_queries += 1
                cached_resp = parent._cache.get(qname, qtype, packet[:2])
                if cached_resp is not None:
                    sock.sendto(cached_resp, self.client_address)
                    return
                upstream_resp = forward_dns_query(
                    packet,
                    parent.upstreams,
                    timeout_seconds=parent.timeout_seconds,
                )
                if upstream_resp:
                    parent._cache.put(qname, qtype, upstream_resp)
                    sock.sendto(upstream_resp, self.client_address)
                else:
                    # SERVFAIL (RCODE=2) if all upstreams are unreachable
                    flags = 0x8182 | (struct.unpack("!H", packet[2:4])[0] & 0x0100)
                    fail_pkt = (
                        packet[:2]
                        + struct.pack("!HHHHH", flags, 1, 0, 0, 0)
                        + packet[12:q_end]
                    )
                    sock.sendto(fail_pkt, self.client_address)

        self._server = _ThreadedUDPServer((self.bind_ip, self.port), Handler)
        actual_port = self._server.server_address[1]
        self._thread = threading.Thread(
            target=self._server.serve_forever,
            name="NazarGuardDNS",
            daemon=True,
        )
        self._thread.start()

        # Also bind IPv6 loopback so Windows IPv6 DNS queries to ::1 are filtered immediately.
        if self.bind_ip == "127.0.0.1":
            try:
                self._server_v6 = _ThreadedUDPServerV6(("::1", actual_port), Handler)
                self._thread_v6 = threading.Thread(
                    target=self._server_v6.serve_forever,
                    name="NazarGuardDNSv6",
                    daemon=True,
                )
                self._thread_v6.start()
                self.logger.info("Local DNS filter server also listening on [::1]:%d", actual_port)
            except OSError as exc:
                self._server_v6 = None
                self._thread_v6 = None
                self.logger.warning("IPv6 loopback DNS bind skipped ([::1]:%d): %s", actual_port, exc)

        self.logger.info(
            "Local DNS filter server listening on %s:%d (upstreams: %s)",
            self.bind_ip,
            actual_port,
            ", ".join(f"{h}:{p}" for h, p in self.upstreams),
        )
        return actual_port

    def stop(self) -> None:
        if self._server is not None:
            self._server.shutdown()
            self._server.server_close()
            self._server = None
        if self._thread is not None:
            self._thread.join(timeout=5)
            self._thread = None
        if self._server_v6 is not None:
            self._server_v6.shutdown()
            self._server_v6.server_close()
            self._server_v6 = None
        if self._thread_v6 is not None:
            self._thread_v6.join(timeout=5)
            self._thread_v6 = None
