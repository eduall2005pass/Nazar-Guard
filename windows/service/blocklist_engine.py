"""Domain parsing, blocklist downloading, and safe hosts-file management.

Ports Nazar Guard's filter-parser.js, manual-domains.js, and multi-mirror
locked-updater.js logic to pure Python standard library.
"""

from __future__ import annotations

import http.client
import json
import os
import re
import socket
import ssl
import struct
import tempfile
import urllib.error
import urllib.parse
import urllib.request
from dataclasses import dataclass, field
from datetime import datetime, timezone
from pathlib import Path
from typing import Iterable, List, Optional, Set, Tuple

HOST_RE = re.compile(
    r"^(?=.{1,253}$)(?:[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?\.)+[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?$"
)
HOSTS_LINE_RE = re.compile(r"^(?:0\.0\.0\.0|127\.0\.0\.1|::)\s+([^\s]+)")
ADBLOCK_LINE_RE = re.compile(r"^\|\|([a-z0-9.-]+)\^$")
IPV4_RE = re.compile(r"^\d+(?:\.\d+){3}$")

# Preserved from Nazar Guard src/filter-parser.js to avoid breaking shared roots.
PROTECTED_DOMAINS: Set[str] = {
    "google.com",
    "youtube.com",
    "youtu.be",
    "googleapis.com",
    "gstatic.com",
    "android.com",
    "gmail.com",
    "drive.google.com",
    "docs.google.com",
    "github.com",
    "github.io",
    "githubusercontent.com",
    "jsdelivr.net",
    "gitlab.com",
    "cloudflare.com",
    "pages.dev",
    "tumblr.com",
    "blogspot.com",
    "wordpress.com",
    "medium.com",
    "facebook.com",
    "instagram.com",
    "whatsapp.com",
    "twitter.com",
    "x.com",
    "reddit.com",
    "telegram.org",
    "t.me",
    "wikipedia.org",
    "wikimedia.org",
    "microsoft.com",
    "windows.com",
    "windowsupdate.com",
    "edge.microsoft.com",
}

HOSTS_START_MARKER = "# >>> NAZAR GUARD START >>>"
HOSTS_END_MARKER = "# <<< NAZAR GUARD END <<<"


@dataclass
class ParseResult:
    blocks: Set[str] = field(default_factory=set)
    allows: Set[str] = field(default_factory=set)
    skipped: int = 0


def parse_filter_lines(lines: Iterable[str]) -> ParseResult:
    """Parse hosts, adblock (||domain^), wildcard (*.domain), and plain domain lines."""
    result = ParseResult()
    for raw in lines:
        line = raw.strip().lower()
        if not line or line[0] in "!#;[" or line.startswith("//"):
            continue
        is_exception = line.startswith("@@")
        if is_exception:
            line = line[2:]
        line = line.split("#", 1)[0].strip()

        hosts_match = HOSTS_LINE_RE.match(line)
        ad_match = ADBLOCK_LINE_RE.match(line)
        if hosts_match:
            domain = hosts_match.group(1)
        elif ad_match:
            domain = ad_match.group(1)
        elif re.match(r"^[a-z0-9.*-]+$", line):
            domain = line[2:] if line.startswith("*.") else line
        else:
            domain = ""

        domain = domain.rstrip(".")
        if (
            not domain
            or not HOST_RE.match(domain)
            or IPV4_RE.match(domain)
            or domain in PROTECTED_DOMAINS
        ):
            result.skipped += 1
            continue

        if is_exception:
            result.allows.add(domain)
        else:
            result.blocks.add(domain)
    return result


def normalize_manual_domain(raw_input: str) -> str:
    """Normalize a user/admin domain or HTTP(S) URL to a bare hostname."""
    raw = str(raw_input or "").strip()
    if not raw or len(raw) > 2048 or re.search(r"\s|\*", raw):
        raise ValueError("Enter a valid website domain or HTTP(S) URL.")

    candidate = raw if re.match(r"^[a-z][a-z\d+.-]*://", raw, re.I) else f"https://{raw}"
    parsed = urllib.parse.urlsplit(candidate)
    if parsed.scheme.lower() not in {"http", "https"} or parsed.username or parsed.password:
        raise ValueError("Only HTTP(S) websites without credentials are supported.")

    host = (parsed.hostname or "").lower().rstrip(".")
    if host.startswith("www."):
        host = host[4:]
    if host != "localhost" and not HOST_RE.match(host):
        raise ValueError(f"Invalid domain name: {raw}")
    return host


def normalize_keyword(raw_input: str) -> str:
    """Normalize a URL keyword entry for Edge URLBlocklist policy."""
    kw = re.sub(r"\s+", " ", str(raw_input or "").strip()).lower()
    if len(kw) < 3:
        raise ValueError("Keyword must be at least 3 characters.")
    if len(kw) > 100:
        raise ValueError("Keyword must be 100 characters or fewer.")
    if re.search(r"[\x00-\x1f\x7f*]", kw):
        raise ValueError("Keyword contains invalid characters.")
    return kw


def read_list_file(path: Path) -> List[str]:
    """Read non-empty, non-comment lines from a UTF-8 config list file."""
    if not path.exists():
        return []
    entries: List[str] = []
    for line in path.read_text(encoding="utf-8-sig", errors="replace").splitlines():
        stripped = line.strip()
        if not stripped or stripped.startswith("#"):
            continue
        entries.append(stripped)
    return entries


def write_text_atomic(path: Path, content: str) -> None:
    """Atomically write UTF-8 text to disk using a temporary sibling file."""
    path.parent.mkdir(parents=True, exist_ok=True)
    fd, tmp_name = tempfile.mkstemp(prefix=".ng_", dir=str(path.parent))
    try:
        with os.fdopen(fd, "w", encoding="utf-8", newline="\n") as handle:
            handle.write(content)
            handle.flush()
            os.fsync(handle.fileno())
        os.replace(tmp_name, path)
    except Exception:
        try:
            os.unlink(tmp_name)
        except OSError:
            pass
        raise


def build_managed_hosts_content(
    existing_hosts_text: str,
    blocked_domains: Iterable[str],
    allowlist: Set[str],
    max_entries: int = 25000,
) -> Tuple[str, int]:
    """Replace only the managed Nazar Guard section inside hosts file text.

    Preserves all unrelated user/system entries outside the markers.
    Returns (new_hosts_text, written_domain_count).
    """
    base_text = strip_managed_hosts_section(existing_hosts_text)

    ordered: List[str] = []
    seen: Set[str] = set()
    for raw in blocked_domains:
        domain = raw.strip().lower().rstrip(".")
        if not domain or domain in allowlist or domain in PROTECTED_DOMAINS:
            continue
        if domain not in seen:
            seen.add(domain)
            ordered.append(domain)
            if len(ordered) >= max_entries:
                break

    if not ordered:
        return base_text, 0

    now_iso = datetime.now(timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")
    lines = [
        HOSTS_START_MARKER,
        f"# Managed by NazarGuardService ({len(ordered)} domains) - updated {now_iso}",
        "# Do not edit manually; changes inside this block are overwritten by the service.",
    ]
    for domain in ordered:
        lines.append(f"0.0.0.0 {domain}")
        if not domain.startswith("www.") and len(domain) < 248:
            lines.append(f"0.0.0.0 www.{domain}")
    lines.append(HOSTS_END_MARKER)

    prefix = base_text.rstrip()
    merged = (prefix + "\n\n" if prefix else "") + "\n".join(lines) + "\n"
    return merged, len(ordered)


def strip_managed_hosts_section(hosts_text: str) -> str:
    """Remove the managed Nazar Guard block while preserving all other hosts lines."""
    pattern = re.compile(
        re.escape(HOSTS_START_MARKER) + r".*?" + re.escape(HOSTS_END_MARKER) + r"\r?\n?",
        re.DOTALL,
    )
    cleaned = pattern.sub("", hosts_text)
    return cleaned.rstrip() + ("\n" if cleaned.strip() else "")


DIRECT_DNS_FALLBACKS: Tuple[str, ...] = ("1.1.1.3", "1.0.0.3", "94.140.14.15", "1.1.1.1", "8.8.8.8")


def _build_a_query(hostname: str, tx_id: int = 0x4E47) -> bytes:
    header = struct.pack("!HHHHHH", tx_id, 0x0100, 1, 0, 0, 0)
    labels = b"".join(
        bytes([len(part)]) + part.encode("ascii")
        for part in hostname.strip(".").split(".")
        if part
    )
    return header + labels + b"\x00" + struct.pack("!HH", 1, 1)


def _skip_dns_name(packet: bytes, offset: int) -> int:
    steps = 0
    while offset < len(packet) and steps < 64:
        steps += 1
        length = packet[offset]
        if length == 0:
            return offset + 1
        if (length & 0xC0) == 0xC0:
            return offset + 2
        offset += 1 + length
    return len(packet)


def _resolve_ipv4_direct(hostname: str, timeout_seconds: float = 3.0) -> Optional[str]:
    """Resolve an IPv4 address directly via public DNS when system getaddrinfo fails."""
    query = _build_a_query(hostname)
    for resolver in DIRECT_DNS_FALLBACKS:
        try:
            with socket.socket(socket.AF_INET, socket.SOCK_DGRAM) as sock:
                sock.settimeout(timeout_seconds)
                sock.sendto(query, (resolver, 53))
                resp, _ = sock.recvfrom(4096)
            if len(resp) < 12:
                continue
            qdcount, ancount = struct.unpack("!HH", resp[4:8])
            if ancount == 0:
                continue
            offset = 12
            for _ in range(qdcount):
                offset = _skip_dns_name(resp, offset) + 4
            for _ in range(ancount):
                if offset >= len(resp):
                    break
                offset = _skip_dns_name(resp, offset)
                if offset + 10 > len(resp):
                    break
                rtype, _rclass, _ttl, rdlength = struct.unpack("!HHIH", resp[offset : offset + 10])
                offset += 10
                if rtype == 1 and rdlength == 4 and offset + 4 <= len(resp):
                    ip = socket.inet_ntop(socket.AF_INET, resp[offset : offset + 4])
                    if ip not in ("0.0.0.0", "127.0.0.1"):
                        return ip
                offset += rdlength
        except OSError:
            continue
    return None


class _SNIHTTPSConnection(http.client.HTTPSConnection):
    """HTTPSConnection that dials a pre-resolved IP while validating the real hostname."""

    def __init__(self, resolved_ip: str, sni_host: str, port: int = 443, timeout: float = 30.0) -> None:
        super().__init__(sni_host, port=port, timeout=timeout, context=ssl.create_default_context())
        self._resolved_ip = resolved_ip
        self._sni_host = sni_host

    def connect(self) -> None:
        sock = socket.create_connection((self._resolved_ip, self.port), self.timeout, self.source_address)
        if self._tunnel_host:
            self.sock = sock
            self._tunnel()
        self.sock = self._context.wrap_socket(sock, server_hostname=self._sni_host)


def _fetch_https_with_direct_dns(
    url: str,
    headers: dict,
    timeout_seconds: int,
    max_bytes: int,
) -> Tuple[int, dict, str]:
    """Fetch an HTTPS URL using direct DNS resolution + verified TLS SNI (follows up to 5 redirects)."""
    current = url
    for _ in range(6):
        parsed = urllib.parse.urlsplit(current)
        if parsed.scheme.lower() != "https" or not parsed.hostname:
            raise ValueError(f"Insecure or invalid redirect URL rejected: {current}")
        host = parsed.hostname
        port = parsed.port or 443
        resolved_ip = _resolve_ipv4_direct(host, timeout_seconds=min(4.0, float(timeout_seconds)))
        if not resolved_ip:
            raise OSError(f"Direct DNS fallback could not resolve {host}")

        path = parsed.path or "/"
        if parsed.query:
            path += "?" + parsed.query

        conn = _SNIHTTPSConnection(resolved_ip, host, port=port, timeout=timeout_seconds)
        try:
            conn.request("GET", path, headers={**headers, "Host": host, "Connection": "close"})
            resp = conn.getresponse()
            resp_headers = {k.lower(): v for k, v in resp.getheaders()}
            if resp.status in (301, 302, 303, 307, 308):
                loc = resp_headers.get("location", "")
                if not loc:
                    raise ValueError(f"HTTP {resp.status} redirect missing Location header")
                current = urllib.parse.urljoin(current, loc)
                continue
            if resp.status == 304:
                return 304, resp_headers, ""
            if resp.status >= 400:
                raise urllib.error.HTTPError(current, resp.status, resp.reason, resp.headers, None)

            chunks: List[bytes] = []
            total = 0
            while True:
                chunk = resp.read(65536)
                if not chunk:
                    break
                total += len(chunk)
                if total > max_bytes:
                    raise ValueError(f"Filter list exceeded {max_bytes} bytes")
                chunks.append(chunk)
            return resp.status, resp_headers, b"".join(chunks).decode("utf-8", errors="replace")
        finally:
            conn.close()
    raise RuntimeError(f"Too many redirects while fetching {url}")


def _is_dns_error(exc: Exception) -> bool:
    if isinstance(exc, socket.gaierror):
        return True
    if isinstance(exc, urllib.error.URLError) and isinstance(exc.reason, socket.gaierror):
        return True
    msg = str(exc).lower()
    return "getaddrinfo failed" in msg or "11001" in msg or "name or service not known" in msg


def _parse_downloaded_filter(
    url: str,
    content_type: str,
    etag: str,
    last_modified: str,
    text: str,
) -> Tuple[ParseResult, dict, bool]:
    if "text/html" in content_type.lower():
        raise ValueError("Expected text filter list, received HTML")
    parsed = parse_filter_lines(text.splitlines())
    if not parsed.blocks:
        raise ValueError("Filter list contained no supported domain rules")
    new_state = {
        "source_url": url,
        "etag": etag,
        "last_modified": last_modified,
        "count": len(parsed.blocks),
        "skipped": parsed.skipped,
        "updated_at": datetime.now(timezone.utc).isoformat(),
        "last_error": "",
    }
    return parsed, new_state, False


def download_filter_with_fallback(
    urls: List[str],
    state_entry: dict,
    timeout_seconds: int = 60,
    max_bytes: int = 64 * 1024 * 1024,
) -> Tuple[Optional[ParseResult], dict, bool]:
    """Download a filter list trying primary + fallback HTTPS URLs.

    Automatically falls back to direct public DNS + verified TLS SNI if system
    getaddrinfo() fails (e.g. while local 127.0.0.1:53 DNS is unavailable).
    Returns (parse_result_or_none_if_304, updated_state_entry, unchanged_bool).
    """
    last_error: Optional[Exception] = None
    for url in urls:
        parsed_url = urllib.parse.urlsplit(url)
        if parsed_url.scheme.lower() != "https":
            last_error = ValueError(f"Refusing non-HTTPS filter URL: {url}")
            continue

        req_headers = {"User-Agent": "NazarGuardWindows/1.3 (+local-admin-service)"}
        same_source = state_entry.get("source_url") in (None, "", url)
        if same_source and state_entry.get("etag"):
            req_headers["If-None-Match"] = state_entry["etag"]
        if same_source and state_entry.get("last_modified"):
            req_headers["If-Modified-Since"] = state_entry["last_modified"]

        req = urllib.request.Request(url, headers=req_headers)
        try:
            with urllib.request.urlopen(req, timeout=timeout_seconds) as resp:
                final_scheme = urllib.parse.urlsplit(resp.geturl()).scheme.lower()
                if final_scheme != "https":
                    raise ValueError(f"Insecure redirect rejected: {resp.geturl()}")
                chunks: List[bytes] = []
                total = 0
                while True:
                    chunk = resp.read(65536)
                    if not chunk:
                        break
                    total += len(chunk)
                    if total > max_bytes:
                        raise ValueError(f"Filter list exceeded {max_bytes} bytes")
                    chunks.append(chunk)
                text = b"".join(chunks).decode("utf-8", errors="replace")
                return _parse_downloaded_filter(
                    url,
                    resp.headers.get("Content-Type") or "",
                    resp.headers.get("ETag", ""),
                    resp.headers.get("Last-Modified", ""),
                    text,
                )
        except urllib.error.HTTPError as exc:
            if exc.code == 304 and same_source:
                new_state = dict(state_entry)
                new_state["checked_at"] = datetime.now(timezone.utc).isoformat()
                new_state["last_error"] = ""
                return None, new_state, True
            last_error = exc
        except Exception as exc:
            if _is_dns_error(exc):
                try:
                    status, resp_headers, text = _fetch_https_with_direct_dns(
                        url, req_headers, timeout_seconds=timeout_seconds, max_bytes=max_bytes
                    )
                    if status == 304 and same_source:
                        new_state = dict(state_entry)
                        new_state["checked_at"] = datetime.now(timezone.utc).isoformat()
                        new_state["last_error"] = ""
                        return None, new_state, True
                    return _parse_downloaded_filter(
                        url,
                        resp_headers.get("content-type", ""),
                        resp_headers.get("etag", ""),
                        resp_headers.get("last-modified", ""),
                        text,
                    )
                except urllib.error.HTTPError as direct_http_exc:
                    if direct_http_exc.code == 304 and same_source:
                        new_state = dict(state_entry)
                        new_state["checked_at"] = datetime.now(timezone.utc).isoformat()
                        new_state["last_error"] = ""
                        return None, new_state, True
                    last_error = direct_http_exc
                except Exception as direct_exc:
                    last_error = direct_exc
            else:
                last_error = exc

    raise RuntimeError(f"All filter mirrors failed: {last_error}")

def load_cached_domains(cache_file: Path) -> List[str]:
    if not cache_file.exists():
        return []
    return read_list_file(cache_file)


def save_cached_domains(cache_file: Path, domains: Iterable[str]) -> None:
    write_text_atomic(cache_file, "\n".join(sorted(set(domains))) + "\n")


def load_json(path: Path, default: dict) -> dict:
    if not path.exists():
        return dict(default)
    # utf-8-sig: Windows PowerShell 5.1 and Notepad may prefix files with a BOM.
    return json.loads(path.read_text(encoding="utf-8-sig"))


def save_json(path: Path, data: dict) -> None:
    write_text_atomic(path, json.dumps(data, indent=2) + "\n")
