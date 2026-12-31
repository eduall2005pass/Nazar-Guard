"""Windows-specific enforcement helpers for hosts, Edge Registry policies, and Firewall.

All operations use official Windows APIs/tools:
- winreg for HKLM\\SOFTWARE\\Policies\\Microsoft\\Edge
- netsh advfirewall for clearly named NazarGuard firewall rules
- ipconfig /flushdns after managed hosts updates
"""

from __future__ import annotations

import json
import logging
import re
import subprocess
from pathlib import Path
from typing import List

from .blocklist_engine import (
    build_managed_hosts_content,
    strip_managed_hosts_section,
    write_text_atomic,
)

HOSTS_PATH = Path(r"C:\Windows\System32\drivers\etc\hosts")
EDGE_POLICY_SUBKEY = r"SOFTWARE\Policies\Microsoft\Edge"
EDGE_URL_BLOCKLIST_SUBKEY = r"SOFTWARE\Policies\Microsoft\Edge\URLBlocklist"
FIREWALL_DOT_RULE_NAME = "NazarGuard - Block Bypass DNS-over-TLS (TCP 853)"
EXT_ID_RE = re.compile(r"^[a-p]{32}$")


def flush_dns_cache(logger: logging.Logger) -> None:
    try:
        subprocess.run(
            ["ipconfig", "/flushdns"],
            check=False,
            capture_output=True,
            text=True,
            creationflags=getattr(subprocess, "CREATE_NO_WINDOW", 0),
        )
    except Exception as exc:
        logger.warning("Failed to flush DNS cache: %s", exc)


def apply_hosts_blocklist(
    blocked_domains: List[str],
    allowlist: set[str],
    max_entries: int,
    logger: logging.Logger,
    hosts_path: Path = HOSTS_PATH,
) -> int:
    """Safely update the managed section of the Windows hosts file."""
    existing = hosts_path.read_text(encoding="utf-8", errors="replace") if hosts_path.exists() else ""
    new_text, count = build_managed_hosts_content(
        existing,
        blocked_domains,
        allowlist,
        max_entries=max_entries,
    )
    if new_text != existing:
        write_text_atomic(hosts_path, new_text)
        flush_dns_cache(logger)
        logger.info("Updated hosts file with %d managed domains.", count)
    return count


def remove_hosts_blocklist(logger: logging.Logger, hosts_path: Path = HOSTS_PATH) -> None:
    if not hosts_path.exists():
        return
    existing = hosts_path.read_text(encoding="utf-8", errors="replace")
    cleaned = strip_managed_hosts_section(existing)
    if cleaned != existing:
        write_text_atomic(hosts_path, cleaned)
        flush_dns_cache(logger)
        logger.info("Removed Nazar Guard managed section from hosts file.")


def apply_edge_policies(config: dict, keywords: List[str], logger: logging.Logger) -> None:
    """Apply mandatory Microsoft Edge policies under HKLM (Administrator/SYSTEM only)."""
    import winreg  # Windows-only standard library module

    ep = config.get("edge_policies", {})
    dns = config.get("dns", {})

    with winreg.CreateKeyEx(winreg.HKEY_LOCAL_MACHINE, EDGE_POLICY_SUBKEY, 0, winreg.KEY_SET_VALUE) as key:
        if ep.get("disable_inprivate", True):
            winreg.SetValueEx(key, "InPrivateModeAvailability", 0, winreg.REG_DWORD, 1)
        if ep.get("disable_guest_mode", True):
            winreg.SetValueEx(key, "BrowserGuestModeEnabled", 0, winreg.REG_DWORD, 0)
        if ep.get("disable_devtools", True):
            winreg.SetValueEx(key, "DeveloperToolsAvailability", 0, winreg.REG_DWORD, 2)
        if ep.get("force_google_safesearch", True):
            winreg.SetValueEx(key, "ForceGoogleSafeSearch", 0, winreg.REG_DWORD, 1)
        if ep.get("force_youtube_restrict_strict", True):
            winreg.SetValueEx(key, "ForceYouTubeRestrict", 0, winreg.REG_DWORD, 2)

        if config.get("dns_server", {}).get("enabled", False):
            # Force Edge to use our local 127.0.0.1:53 filtering DNS server instead of bypassing via DoH.
            winreg.SetValueEx(key, "DnsOverHttpsMode", 0, winreg.REG_SZ, "off")
            try:
                winreg.DeleteValue(key, "DnsOverHttpsTemplates")
            except OSError:
                pass
        else:
            doh_mode = dns.get("doh_mode", "secure")
            doh_template = dns.get("doh_template", "").strip()
            if doh_mode and doh_template:
                winreg.SetValueEx(key, "DnsOverHttpsMode", 0, winreg.REG_SZ, doh_mode)
                winreg.SetValueEx(key, "DnsOverHttpsTemplates", 0, winreg.REG_SZ, doh_template)

        ext_id = str(ep.get("force_install_extension_id", "")).strip().lower()
        if EXT_ID_RE.match(ext_id):
            ext_settings = {
                ext_id: {
                    "installation_mode": "force_installed",
                    "update_url": "https://edge.microsoft.com/extensionwebstorebase/v1/crx",
                    "runtime_allowed_hosts": ["*://*"],
                    "toolbar_pin": "force_shown",
                }
            }
            winreg.SetValueEx(
                key,
                "ExtensionSettings",
                0,
                winreg.REG_SZ,
                json.dumps(ext_settings, separators=(",", ":")),
            )

    # Rebuild URLBlocklist subkey for edge://extensions and keyword patterns.
    entries: List[str] = []
    if ep.get("block_extensions_page", False):
        entries.append("edge://extensions")
    if ep.get("apply_keyword_url_blocklist", True):
        for kw in keywords[:950]:  # Edge policy list safety cap
            entries.append(f"*{kw}*")

    with winreg.CreateKeyEx(
        winreg.HKEY_LOCAL_MACHINE,
        EDGE_URL_BLOCKLIST_SUBKEY,
        0,
        winreg.KEY_READ | winreg.KEY_SET_VALUE,
    ) as bl_key:
        # Clear previous numbered values owned by Nazar Guard.
        existing_names = []
        idx = 0
        while True:
            try:
                name, _, _ = winreg.EnumValue(bl_key, idx)
                existing_names.append(name)
                idx += 1
            except OSError:
                break
        for name in existing_names:
            try:
                winreg.DeleteValue(bl_key, name)
            except OSError:
                pass
        for i, pattern in enumerate(entries, start=1):
            winreg.SetValueEx(bl_key, str(i), 0, winreg.REG_SZ, pattern)

    logger.info("Applied Microsoft Edge policies (%d URLBlocklist entries).", len(entries))


def apply_firewall_dot_block(enabled: bool, logger: logging.Logger) -> None:
    """Create or remove an outbound TCP 853 (DNS-over-TLS) block rule."""
    flags = getattr(subprocess, "CREATE_NO_WINDOW", 0)
    subprocess.run(
        ["netsh", "advfirewall", "firewall", "delete", "rule", f"name={FIREWALL_DOT_RULE_NAME}"],
        check=False,
        capture_output=True,
        text=True,
        creationflags=flags,
    )
    if not enabled:
        return
    result = subprocess.run(
        [
            "netsh",
            "advfirewall",
            "firewall",
            "add",
            "rule",
            f"name={FIREWALL_DOT_RULE_NAME}",
            "dir=out",
            "action=block",
            "protocol=TCP",
            "remoteport=853",
            "enable=yes",
            "profile=any",
        ],
        check=False,
        capture_output=True,
        text=True,
        creationflags=flags,
    )
    if result.returncode == 0:
        logger.info("Windows Firewall rule active: %s", FIREWALL_DOT_RULE_NAME)
    else:
        logger.warning("Failed to add firewall rule: %s", result.stderr.strip() or result.stdout.strip())
