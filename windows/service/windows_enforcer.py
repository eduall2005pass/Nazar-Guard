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
    read_list_file,
)

HOSTS_PATH = Path(r"C:\Windows\System32\drivers\etc\hosts")
EDGE_POLICY_SUBKEY = r"SOFTWARE\Policies\Microsoft\Edge"
CHROMIUM_DOH_SUBKEYS = (
    r"SOFTWARE\Policies\Google\Chrome",
    r"SOFTWARE\Policies\BraveSoftware\Brave",
)
FIREFOX_DOH_SUBKEY = r"SOFTWARE\Policies\Mozilla\Firefox\DNSOverHTTPS"
POLICY_LIST_DIR = Path(r"C:\ProgramData\NazarGuard\config")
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
        if ep.get("force_bing_safesearch_strict", True):
            winreg.SetValueEx(key, "ForceBingSafeSearch", 0, winreg.REG_DWORD, 2)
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

    # Keywords are NOT written to URLBlocklist (Edge ignores *word* patterns and caps it
    # at 1000); the title agent and the extension enforce them.
    block = read_policy_list("url_blocklist.txt")
    if len(block) > 1000:
        logger.warning("URLBlocklist has %d entries; browsers ignore those after 1000.", len(block))
    allow = read_policy_list("url_allowlist.txt")
    ext_pages = {
        EDGE_POLICY_SUBKEY: "edge://extensions",
        r"SOFTWARE\Policies\Google\Chrome": "chrome://extensions",
        r"SOFTWARE\Policies\BraveSoftware\Brave": "brave://extensions",
    }
    for browser_subkey in (EDGE_POLICY_SUBKEY,) + CHROMIUM_DOH_SUBKEYS:
        b_block = list(block)
        if ep.get("block_extensions_page", False) and browser_subkey in ext_pages:
            b_block.insert(0, ext_pages[browser_subkey])
        write_policy_list("URLBlocklist", b_block, base_subkey=browser_subkey)
        write_policy_list("URLAllowlist", allow, base_subkey=browser_subkey)
    extensions = read_policy_list("extension_allowlist.txt")
    write_policy_list("ExtensionInstallAllowlist", extensions, keep_existing=True)

    if config.get("dns_server", {}).get("enabled", False):
        # Prevent Chrome, Brave, and Firefox from bypassing local 127.0.0.1:53 DNS via DoH.
        for subkey in CHROMIUM_DOH_SUBKEYS:
            with winreg.CreateKeyEx(winreg.HKEY_LOCAL_MACHINE, subkey, 0, winreg.KEY_SET_VALUE) as bkey:
                winreg.SetValueEx(bkey, "DnsOverHttpsMode", 0, winreg.REG_SZ, "off")
                try:
                    winreg.DeleteValue(bkey, "DnsOverHttpsTemplates")
                except OSError:
                    pass
        with winreg.CreateKeyEx(winreg.HKEY_LOCAL_MACHINE, FIREFOX_DOH_SUBKEY, 0, winreg.KEY_SET_VALUE) as fkey:
            winreg.SetValueEx(fkey, "Enabled", 0, winreg.REG_DWORD, 0)
            winreg.SetValueEx(fkey, "Locked", 0, winreg.REG_DWORD, 1)

    logger.info("Applied browser policies (%d URLBlocklist entries).", len(block))


def read_policy_list(name: str) -> List[str]:
    return read_list_file(POLICY_LIST_DIR / name)


def write_policy_list(
    policy: str,
    entries: List[str],
    keep_existing: bool = False,
    base_subkey: str = EDGE_POLICY_SUBKEY,
) -> None:
    """Write a numbered list policy under HKLM, replacing it unless keep_existing."""
    import winreg  # Windows-only standard library module

    with winreg.CreateKeyEx(winreg.HKEY_LOCAL_MACHINE, f"{base_subkey}\\{policy}", 0,
                            winreg.KEY_READ | winreg.KEY_SET_VALUE) as key:
        existing = [winreg.EnumValue(key, i) for i in range(winreg.QueryInfoKey(key)[1])]
        if keep_existing:
            entries = list(dict.fromkeys([value for _, value, _ in existing] + entries))
        for name, _, _ in existing:
            winreg.DeleteValue(key, name)
        for number, entry in enumerate(entries, start=1):
            winreg.SetValueEx(key, str(number), 0, winreg.REG_SZ, entry)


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


def enforce_system_dns(
    bind_ip: str,
    logger: logging.Logger,
    bind_ipv6: str = "::1",
) -> None:
    """Ensure every active non-loopback network adapter (incl. USB tethering) uses local IPv4 & IPv6 DNS."""
    ip4 = str(bind_ip or "127.0.0.1").strip()
    if not re.match(r"^\d{1,3}(?:\.\d{1,3}){3}$", ip4):
        return
    ip6 = str(bind_ipv6 or "::1").strip()
    if not re.match(r"^[0-9a-fA-F:]+$", ip6) or ":" not in ip6:
        ip6 = "::1"
    ps_script = (
        f"$target4 = @('{ip4}'); "
        f"$target6 = @('{ip6}'); "
        "$changed = $false; "
        "$adapters = Get-NetAdapter -ErrorAction SilentlyContinue | "
        "Where-Object { $_.Status -eq 'Up' -and $_.InterfaceDescription -notmatch 'Loopback|Virtual' }; "
        "foreach ($a in $adapters) { "
        "$adapterChanged = $false; "
        "$cur4 = @((Get-DnsClientServerAddress -InterfaceIndex $a.ifIndex -AddressFamily IPv4 -ErrorAction SilentlyContinue).ServerAddresses); "
        "if (($cur4 -join ',') -ne ($target4 -join ',')) { "
        "Set-DnsClientServerAddress -InterfaceIndex $a.ifIndex -ServerAddresses $target4 -ErrorAction SilentlyContinue; "
        "$adapterChanged = $true "
        "}; "
        "$cur6 = @((Get-DnsClientServerAddress -InterfaceIndex $a.ifIndex -AddressFamily IPv6 -ErrorAction SilentlyContinue).ServerAddresses); "
        "$v6Bound = Get-NetAdapterBinding -InterfaceIndex $a.ifIndex -ComponentID ms_tcpip6 -ErrorAction SilentlyContinue; "
        "if (($cur6.Count -gt 0 -or ($v6Bound -and $v6Bound.Enabled)) -and (($cur6 -join ',') -ne ($target6 -join ','))) { "
        "Set-DnsClientServerAddress -InterfaceIndex $a.ifIndex -ServerAddresses $target6 -ErrorAction SilentlyContinue; "
        "$adapterChanged = $true "
        "}; "
        "if ($adapterChanged) { Write-Output $a.Name; $changed = $true } "
        "}; "
        "if ($changed) { Clear-DnsClientCache -ErrorAction SilentlyContinue }"
    )
    try:
        res = subprocess.run(
            ["powershell.exe", "-NoProfile", "-ExecutionPolicy", "Bypass", "-Command", ps_script],
            check=False,
            capture_output=True,
            text=True,
            timeout=15,
            creationflags=getattr(subprocess, "CREATE_NO_WINDOW", 0),
        )
        updated = [line.strip() for line in (res.stdout or "").splitlines() if line.strip()]
        if updated:
            logger.info("Enforced local DNS (%s, %s) on adapter(s): %s", ip4, ip6, ", ".join(updated))
    except Exception as exc:
        logger.warning("Failed enforcing system DNS on active adapters: %s", exc)
