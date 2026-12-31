r"""Legitimate Windows Service for Nazar Guard using pywin32 & Windows SCM.

Runs as LocalSystem with Automatic startup. Hosts an authenticated Named Pipe
IPC server (\\.\pipe\NazarGuardIPC) that verifies each caller's Windows token
and enforces add-only access for Standard Users and full control for Administrators.
"""

from __future__ import annotations

import logging
import sys
import threading
import time
from datetime import datetime, timezone
from logging.handlers import RotatingFileHandler
from pathlib import Path

import servicemanager
import win32event
import win32service
import win32serviceutil

from service import update_status
from service.agent_monitor import AgentMonitor
from service.blocklist_engine import (
    download_filter_with_fallback,
    load_cached_domains,
    load_json,
    normalize_keyword,
    normalize_manual_domain,
    read_list_file,
    save_cached_domains,
    save_json,
)
from service.dns_server import DomainMatcher, LocalDnsServer
from service.ipc_auth import ServicePaths
from service.ipc_server import NazarGuardIPCServer
from service.windows_enforcer import (
    apply_edge_policies,
    apply_firewall_dot_block,
    apply_hosts_blocklist,
    enforce_system_dns,
    remove_hosts_blocklist,
)

DATA_DIR = Path(r"C:\ProgramData\NazarGuard")
CONFIG_PATH = DATA_DIR / "config" / "config.json"
MANUAL_DOMAINS_PATH = DATA_DIR / "config" / "manual_domains.txt"
KEYWORDS_PATH = DATA_DIR / "config" / "keywords.txt"
ALLOWLIST_PATH = DATA_DIR / "config" / "allowlist.txt"
STATE_PATH = DATA_DIR / "state.json"
CACHE_DIR = DATA_DIR / "cache"
LOG_PATH = DATA_DIR / "logs" / "service.log"
PUBLIC_SYNC_PATH = DATA_DIR / "public" / "sync.json"


def configure_logging() -> logging.Logger:
    LOG_PATH.parent.mkdir(parents=True, exist_ok=True)
    logger = logging.getLogger("NazarGuardService")
    logger.setLevel(logging.INFO)
    if not logger.handlers:
        handler = RotatingFileHandler(LOG_PATH, maxBytes=2 * 1024 * 1024, backupCount=3, encoding="utf-8")
        formatter = logging.Formatter("%(asctime)s [%(levelname)s] %(message)s")
        handler.setFormatter(formatter)
        logger.addHandler(handler)
    return logger


def run_enforcement_cycle(logger: logging.Logger, force_download: bool = False, dns_matcher: DomainMatcher | None = None) -> None:
    """Download due blocklists and reconcile hosts, Edge policies, and firewall rules."""
    config = load_json(CONFIG_PATH, {})
    state = load_json(STATE_PATH, {"lists": {}})
    list_state = state.setdefault("lists", {})
    CACHE_DIR.mkdir(parents=True, exist_ok=True)

    enabled_presets = [p for p in config.get("filter_lists", []) if p.get("enabled", False)]
    due_count = 0
    if force_download:
        due_count = len(enabled_presets)
        update_status.begin(total_lists=due_count)
    protection_enabled = bool(config.get("protection_enabled", True))
    if not protection_enabled:
        if dns_matcher is not None:
            dns_matcher.update([], enabled=False)
        remove_hosts_blocklist(logger)
        apply_firewall_dot_block(False, logger)
        state["last_reconcile_utc"] = datetime.now(timezone.utc).isoformat()
        state["managed_hosts_domains"] = 0
        state["protection_enabled"] = False
        save_json(STATE_PATH, state)
        update_status.finish("Protection is paused; nothing was updated.")
        PUBLIC_SYNC_PATH.parent.mkdir(parents=True, exist_ok=True)
        save_json(
            PUBLIC_SYNC_PATH,
            {
                "service_version": "1.4.12",
                "protection_enabled": False,
                "last_reconcile_utc": state["last_reconcile_utc"],
                "managed_hosts_domains": 0,
                "keywords": [],
            },
        )
        return

    update_interval_sec = int(config.get("update_interval_hours", 8)) * 3600
    timeout_sec = int(config.get("download_timeout_seconds", 60))
    max_bytes = int(config.get("max_download_bytes", 64 * 1024 * 1024))
    now_ts = time.time()

    all_blocked: list[str] = []

    # Manual entries always come first so they are never truncated.
    for raw in read_list_file(MANUAL_DOMAINS_PATH):
        try:
            all_blocked.append(normalize_manual_domain(raw))
        except ValueError as exc:
            logger.warning("Skipping invalid manual domain '%s': %s", raw, exc)

    allowlist: set[str] = set()
    for raw in read_list_file(ALLOWLIST_PATH):
        try:
            allowlist.add(normalize_manual_domain(raw))
        except ValueError as exc:
            logger.warning("Skipping invalid allowlist domain '%s': %s", raw, exc)

    keywords: list[str] = []
    for raw in read_list_file(KEYWORDS_PATH):
        try:
            keywords.append(normalize_keyword(raw))
        except ValueError as exc:
            logger.warning("Skipping invalid keyword '%s': %s", raw, exc)

    for preset in config.get("filter_lists", []):
        if not preset.get("enabled", False):
            continue
        preset_id = preset["id"]
        cache_file = CACHE_DIR / f"{preset_id}.txt"
        entry = list_state.get(preset_id, {})
        last_check = float(entry.get("checked_ts", 0))
        needs_update = force_download or (now_ts - last_check >= update_interval_sec) or not cache_file.exists()

        if needs_update:
            name = preset.get("name", preset_id)
            update_status.item(preset_id, name, "Downloading...")
            try:
                prev_domains = set(load_cached_domains(cache_file)) if cache_file.exists() else set()
                parsed, new_entry, unchanged = download_filter_with_fallback(
                    preset.get("urls", []),
                    entry,
                    timeout_seconds=timeout_sec,
                    max_bytes=max_bytes,
                )
                new_entry["checked_ts"] = now_ts
                if not unchanged and parsed is not None:
                    new_set = set(parsed.blocks)
                    added = len(new_set - prev_domains)
                    removed = len(prev_domains - new_set)
                    save_cached_domains(cache_file, parsed.blocks)
                    logger.info(
                        "Updated list '%s': %d domains (+%d new, -%d removed)",
                        preset_id,
                        len(new_set),
                        added,
                        removed,
                    )
                    if removed > 0:
                        msg = f"Updated: {len(new_set):,} domains (+{added:,} new, -{removed:,})"
                    else:
                        msg = f"Updated: {len(new_set):,} domains (+{added:,} new)"
                    update_status.item(
                        preset_id,
                        name,
                        msg,
                        done=True,
                        new_domains=added,
                        list_domains=len(new_set),
                    )
                else:
                    update_status.item(
                        preset_id,
                        name,
                        f"Already up to date ({len(prev_domains):,} domains)",
                        done=True,
                        list_domains=len(prev_domains),
                    )
                list_state[preset_id] = new_entry
            except Exception as exc:
                entry["checked_ts"] = now_ts
                entry["last_error"] = str(exc)
                list_state[preset_id] = entry
                update_status.item(
                    preset_id,
                    name,
                    f"Failed (old list kept): {exc}",
                    done=True,
                )
                logger.warning("Failed updating list '%s' (retaining previous cache): %s", preset_id, exc)

        all_blocked.extend(load_cached_domains(cache_file))

    dns_blocked_count = 0
    if dns_matcher is not None:
        dns_blocked_count = dns_matcher.update(all_blocked, allowlist=allowlist, enabled=True)
        logger.info("Updated in-memory DNS matcher: %d unique blocked domains.", dns_blocked_count)

    hosts_count = 0
    if config.get("enable_hosts_blocking", False):
        hosts_count = apply_hosts_blocklist(
            all_blocked,
            allowlist,
            max_entries=int(config.get("max_hosts_entries", 25000)),
            logger=logger,
        )
    else:
        remove_hosts_blocklist(logger)

    if config.get("enable_edge_policies", True):
        apply_edge_policies(config, keywords, logger)

    apply_firewall_dot_block(bool(config.get("enable_firewall_dot_block", True)), logger)
    ds_cfg = config.get("dns_server", {})
    if ds_cfg.get("enabled", True):
        enforce_system_dns(str(ds_cfg.get("bind_ip", "127.0.0.1")), logger)

    state["last_reconcile_utc"] = datetime.now(timezone.utc).isoformat()
    state["managed_hosts_domains"] = hosts_count
    state["dns_blocked_domains"] = dns_blocked_count
    state["keyword_count"] = len(keywords)
    state["allowlist_count"] = len(allowlist)
    state["protection_enabled"] = True
    save_json(STATE_PATH, state)
    added_total = int(update_status.snapshot().get("new_domains_total", 0))
    if dns_blocked_count > 0:
        summary = f"Update finished at {datetime.now():%H:%M:%S} · {dns_blocked_count:,} unique blocked domains"
        if added_total > 0:
            summary += f" (+{added_total:,} new)"
        update_status.finish(summary)
    else:
        update_status.finish()

    PUBLIC_SYNC_PATH.parent.mkdir(parents=True, exist_ok=True)
    save_json(
        PUBLIC_SYNC_PATH,
        {
            "service_version": "1.4.12",
            "protection_enabled": True,
            "last_reconcile_utc": state["last_reconcile_utc"],
            "managed_hosts_domains": hosts_count,
            "dns_blocked_domains": dns_blocked_count,
            "keywords": keywords,
        },
    )


class NazarGuardService(win32serviceutil.ServiceFramework):
    _svc_name_ = "NazarGuardService"
    _svc_display_name_ = "Nazar Guard Protection Service"
    _svc_description_ = (
        "Administrator-managed domain blocklist, DNS filtering, Edge policy enforcement, "
        "and authenticated add-only IPC service."
    )

    def __init__(self, args):
        super().__init__(args)
        self.stop_event = win32event.CreateEvent(None, 0, 0, None)
        self.wake_event = win32event.CreateEvent(None, 0, 0, None)
        self.force_download_flag = threading.Event()
        self.running = True
        self.logger = configure_logging()
        self.dns_matcher = DomainMatcher()
        self.agent_monitor = AgentMonitor(self.logger)
        self.dns_server: LocalDnsServer | None = None
        self.ipc_server = NazarGuardIPCServer(
            ServicePaths(
                config_path=CONFIG_PATH,
                manual_domains_path=MANUAL_DOMAINS_PATH,
                keywords_path=KEYWORDS_PATH,
                allowlist_path=ALLOWLIST_PATH,
                state_path=STATE_PATH,
            ),
            self.logger,
            on_change=self._trigger_reconcile,
        )

    def _trigger_reconcile(self, force_download: bool = False) -> None:
        if force_download:
            update_status.queue()
            self.force_download_flag.set()
        win32event.SetEvent(self.wake_event)

    def _load_config(self) -> dict:
        """A broken config.json must not take the service (and IPC) down."""
        try:
            return load_json(CONFIG_PATH, {})
        except (OSError, ValueError) as exc:
            self.logger.error("Cannot read %s: %s", CONFIG_PATH, exc)
            return {}

    def SvcStop(self):
        self.ReportServiceStatus(win32service.SERVICE_STOP_PENDING)
        self.logger.info("Service stop requested by authorized administrator/SCM.")
        self.running = False
        self.agent_monitor.stop()
        self.ipc_server.stop()
        if self.dns_server is not None:
            self.dns_server.stop()
        win32event.SetEvent(self.stop_event)

    def SvcDoRun(self):
        self.ReportServiceStatus(win32service.SERVICE_START_PENDING)
        servicemanager.LogInfoMsg("NazarGuardService started.")
        self.logger.info("NazarGuardService started (v1.4.12).")
        try:
            self.ipc_server.start()
        except Exception as exc:
            self.logger.exception("Failed to start IPC server: %s", exc)
            servicemanager.LogErrorMsg(f"NazarGuardService IPC error: {exc}")
        cfg = self._load_config()
        ds_cfg = cfg.get("dns_server", {})
        if ds_cfg.get("enabled", True):
            try:
                self.dns_server = LocalDnsServer(
                    self.dns_matcher,
                    bind_ip=str(ds_cfg.get("bind_ip", "127.0.0.1")),
                    port=int(ds_cfg.get("port", 53)),
                    upstreams=ds_cfg.get("upstreams", ["1.1.1.3", "1.0.0.3", "94.140.14.15", "94.140.15.16"]),
                    timeout_seconds=float(ds_cfg.get("upstream_timeout_seconds", 1.2)),
                    logger=self.logger,
                )
                self.dns_server.start()
            except Exception as exc:
                self.dns_server = None
                self.logger.exception("Initial DNS bind failed (will retry in loop): %s", exc)

        if cfg.get("agent", {}).get("enabled", True):
            try:
                self.agent_monitor.start()
            except Exception as exc:
                self.logger.exception("Failed to start agent monitor: %s", exc)

        # Report RUNNING immediately so Windows SCM never times out waiting for downloads.
        self.ReportServiceStatus(win32service.SERVICE_RUNNING)

        first_cycle = True
        while self.running:
            config = self._load_config()
            if first_cycle:
                first_cycle = False
                force = False
            else:
                interval_ms = max(15, int(config.get("reconcile_interval_seconds", 60))) * 1000
                rc = win32event.WaitForMultipleObjects(
                    [self.stop_event, self.wake_event], False, interval_ms
                )
                if rc == win32event.WAIT_OBJECT_0:
                    break
                force = self.force_download_flag.is_set()
                if force:
                    self.force_download_flag.clear()
            if config.get("dns_server", {}).get("enabled", True) and self.dns_server is None:
                ds_cfg = config.get("dns_server", {})
                try:
                    self.dns_server = LocalDnsServer(
                        self.dns_matcher,
                        bind_ip=str(ds_cfg.get("bind_ip", "127.0.0.1")),
                        port=int(ds_cfg.get("port", 53)),
                        upstreams=ds_cfg.get("upstreams", ["1.1.1.3", "1.0.0.3", "94.140.14.15", "94.140.15.16"]),
                        timeout_seconds=float(ds_cfg.get("upstream_timeout_seconds", 1.2)),
                        logger=self.logger,
                    )
                    self.dns_server.start()
                    self.logger.info("Self-healed local DNS server inside reconcile loop.")
                except Exception as exc:
                    self.dns_server = None
                    self.logger.warning("DNS server self-heal retry failed: %s", exc)
            try:
                run_enforcement_cycle(self.logger, force_download=force, dns_matcher=self.dns_matcher)
            except Exception as exc:
                self.logger.exception("Reconciliation cycle error: %s", exc)
                update_status.finish(f"Update failed: {exc}")

        self.agent_monitor.stop()
        self.ipc_server.stop()
        if self.dns_server is not None:
            self.dns_server.stop()
        self.logger.info("NazarGuardService stopped cleanly.")
        servicemanager.LogInfoMsg("NazarGuardService stopped.")


if __name__ == "__main__":
    if len(sys.argv) == 1:
        servicemanager.Initialize()
        servicemanager.PrepareToHostSingle(NazarGuardService)
        servicemanager.StartServiceCtrlDispatcher()
    else:
        win32serviceutil.HandleCommandLine(NazarGuardService)
