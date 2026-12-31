"""Role-Based Access Control (RBAC) & request dispatcher for NazarGuardIPC.

All authorization decisions happen strictly on the Windows Service side using
the OS-verified CallerIdentity obtained from Named Pipe token impersonation.
Client-supplied role fields are ignored.
"""

from __future__ import annotations

import logging
import re
import urllib.parse
from dataclasses import dataclass
from pathlib import Path
from typing import Any, Callable, Dict, Optional, Set

from . import update_status
from .blocklist_engine import (
    load_json,
    normalize_keyword,
    normalize_manual_domain,
    read_list_file,
    save_json,
    write_text_atomic,
)

STANDARD_USER_ACTIONS: Set[str] = {
    "get_status",
    "get_filter_lists",
    "get_update_status",
    "add_domain",
    "add_keyword",
    "add_filter_url",
    "enable_filter",
    "force_update",
}

ADMIN_ONLY_ACTIONS: Set[str] = {
    "list_entries",
    "remove_domain",
    "remove_keyword",
    "allow_domain",
    "remove_allow_domain",
    "set_protection_enabled",
    "set_filter_enabled",
    "remove_filter_list",
}


def _normalize_filter_url(raw: str) -> str:
    url = str(raw or "").strip()
    if not url:
        raise ValueError("Filter URL cannot be empty.")
    if len(url) > 2048:
        raise ValueError("Filter URL is too long.")
    parsed = urllib.parse.urlparse(url)
    if parsed.scheme.lower() != "https" or not parsed.netloc:
        raise ValueError("Only valid https:// filter list URLs are allowed.")
    return url


def _slugify_filter_id(name: str, existing_ids: Set[str]) -> str:
    base = re.sub(r"[^a-z0-9]+", "_", name.lower()).strip("_")[:32] or "custom_filter"
    if not base.startswith("custom_"):
        base = f"custom_{base}"
    candidate = base
    idx = 2
    while candidate in existing_ids:
        candidate = f"{base}_{idx}"
        idx += 1
    return candidate


@dataclass(frozen=True)
class CallerIdentity:
    """Verified Windows identity derived from the client's access token."""

    is_admin: bool
    sid: str
    username: str


@dataclass(frozen=True)
class ServicePaths:
    config_path: Path
    manual_domains_path: Path
    keywords_path: Path
    allowlist_path: Path
    state_path: Path


def is_action_allowed(action: str, caller: CallerIdentity) -> bool:
    """Return True iff the caller's verified Windows role permits the action."""
    if action in STANDARD_USER_ACTIONS:
        return True
    if action in ADMIN_ONLY_ACTIONS:
        return bool(caller.is_admin)
    return False


def _add_unique_line(path: Path, value: str) -> bool:
    lines = path.read_text(encoding="utf-8", errors="replace").splitlines() if path.exists() else []
    existing = {ln.strip().lower() for ln in lines if ln.strip() and not ln.strip().startswith("#")}
    if value.lower() in existing:
        return False
    lines.append(value)
    write_text_atomic(path, "\n".join(lines) + "\n")
    return True


def _remove_line(path: Path, value: str) -> bool:
    if not path.exists():
        return False
    lines = path.read_text(encoding="utf-8", errors="replace").splitlines()
    new_lines = [ln for ln in lines if ln.strip().lower() != value.lower()]
    if len(new_lines) == len(lines):
        return False
    write_text_atomic(path, "\n".join(new_lines) + "\n")
    return True


def dispatch_request(
    request: Dict[str, Any],
    caller: CallerIdentity,
    paths: ServicePaths,
    logger: logging.Logger,
    on_change: Optional[Callable[[bool], None]] = None,
) -> Dict[str, Any]:
    """Authorize and execute one IPC request against service-managed files."""
    action = str(request.get("action", "")).strip()
    if not action:
        return {"ok": False, "code": 400, "error": "Missing action."}

    # Server-side RBAC check — NEVER trusts client-supplied role/is_admin flags.
    if not is_action_allowed(action, caller):
        if action in ADMIN_ONLY_ACTIONS:
            logger.warning(
                "[AUDIT-DENY] User '%s' (%s) attempted admin-only action '%s'",
                caller.username,
                caller.sid,
                action,
            )
            return {
                "ok": False,
                "code": 403,
                "error": "Administrator privileges are required for this action.",
            }
        logger.warning(
            "[AUDIT-DENY] User '%s' (%s) sent unknown action '%s'",
            caller.username,
            caller.sid,
            action,
        )
        return {"ok": False, "code": 400, "error": f"Unsupported action: {action}"}

    try:
        if action == "get_status":
            config = load_json(paths.config_path, {})
            state = load_json(paths.state_path, {})
            return {
                "ok": True,
                "code": 200,
                "role": "administrator" if caller.is_admin else "standard_user",
                "username": caller.username,
                "protection_enabled": bool(config.get("protection_enabled", True)),
                "last_reconcile_utc": state.get("last_reconcile_utc", "never"),
                "managed_hosts_domains": int(state.get("managed_hosts_domains", 0)),
                "dns_blocked_domains": int(state.get("dns_blocked_domains", 0)),
                "manual_domain_count": len(read_list_file(paths.manual_domains_path)),
                "keyword_count": len(read_list_file(paths.keywords_path)),
                "allowlist_count": len(read_list_file(paths.allowlist_path)),
            }

        if action == "get_update_status":
            return {"ok": True, "code": 200, **update_status.snapshot()}

        if action == "get_filter_lists":
            config = load_json(paths.config_path, {})
            state = load_json(paths.state_path, {})
            list_state = state.get("lists", {})
            items = []
            for preset in config.get("filter_lists", []):
                pid = str(preset.get("id", ""))
                st_entry = list_state.get(pid, {})
                items.append({
                    "id": pid,
                    "name": str(preset.get("name", pid)),
                    "enabled": bool(preset.get("enabled", False)),
                    "custom": bool(preset.get("custom", False)),
                    "urls": [str(u) for u in preset.get("urls", [])],
                    "checked_ts": st_entry.get("checked_ts"),
                    "last_error": st_entry.get("last_error", ""),
                })
            return {
                "ok": True,
                "code": 200,
                "update_interval_hours": int(config.get("update_interval_hours", 8)),
                "filters": items,
            }

        if action == "enable_filter":
            # Add-only / enable-only for Standard Users (can NEVER disable).
            filter_id = str(request.get("id", "")).strip()
            config = load_json(paths.config_path, {})
            found = None
            for preset in config.get("filter_lists", []):
                if str(preset.get("id", "")) == filter_id:
                    found = preset
                    break
            if found is None:
                return {"ok": False, "code": 404, "error": f"Filter list not found: {filter_id}"}
            if found.get("enabled", False):
                return {"ok": True, "code": 200, "id": filter_id, "enabled": True, "message": "Already enabled."}
            found["enabled"] = True
            save_json(paths.config_path, config)
            logger.info("[AUDIT] User '%s' enabled filter '%s'", caller.username, filter_id)
            if on_change:
                on_change(True)
            return {
                "ok": True,
                "code": 200,
                "id": filter_id,
                "enabled": True,
                "message": f"Enabled filter '{filter_id}' and triggered download.",
            }

        if action == "add_filter_url":
            url = _normalize_filter_url(request.get("url", ""))
            raw_name = str(request.get("name", "")).strip()
            parsed = urllib.parse.urlparse(url)
            name = raw_name[:80] if raw_name else (parsed.path.rsplit("/", 1)[-1] or parsed.netloc)
            config = load_json(paths.config_path, {})
            filters = config.setdefault("filter_lists", [])

            for existing in filters:
                if url.lower() in [str(u).lower() for u in existing.get("urls", [])]:
                    return {"ok": False, "code": 409, "error": "This filter URL is already added."}

            existing_ids = {str(x.get("id", "")) for x in filters}
            new_id = _slugify_filter_id(name, existing_ids)
            filters.append({
                "id": new_id,
                "name": name,
                "enabled": True,
                "custom": True,
                "urls": [url],
            })
            save_json(paths.config_path, config)
            logger.info("[AUDIT] User '%s' added custom filter URL '%s' (%s)", caller.username, url, new_id)
            if on_change:
                on_change(True)
            return {
                "ok": True,
                "code": 200,
                "id": new_id,
                "name": name,
                "url": url,
                "message": f"Added and enabled filter URL: {name}",
            }

        if action == "set_filter_enabled":
            filter_id = str(request.get("id", "")).strip()
            enabled = bool(request.get("enabled", True))
            config = load_json(paths.config_path, {})
            found = False
            for preset in config.get("filter_lists", []):
                if str(preset.get("id", "")) == filter_id:
                    preset["enabled"] = enabled
                    found = True
                    break
            if not found:
                return {"ok": False, "code": 404, "error": f"Filter list not found: {filter_id}"}
            save_json(paths.config_path, config)
            logger.info("[AUDIT] Admin '%s' set filter '%s' enabled=%s", caller.username, filter_id, enabled)
            if on_change:
                on_change(enabled)
            return {
                "ok": True,
                "code": 200,
                "id": filter_id,
                "enabled": enabled,
                "message": f"Filter '{filter_id}' {'enabled' if enabled else 'disabled'}.",
            }

        if action == "remove_filter_list":
            filter_id = str(request.get("id", "")).strip()
            config = load_json(paths.config_path, {})
            filters = config.get("filter_lists", [])
            new_filters = [f for f in filters if str(f.get("id", "")) != filter_id]
            if len(new_filters) == len(filters):
                return {"ok": False, "code": 404, "error": f"Filter list not found: {filter_id}"}
            config["filter_lists"] = new_filters
            save_json(paths.config_path, config)
            logger.info("[AUDIT] Admin '%s' removed filter '%s'", caller.username, filter_id)
            if on_change:
                on_change(False)
            return {"ok": True, "code": 200, "id": filter_id, "message": f"Removed filter '{filter_id}'."}

        if action == "list_entries":
            return {
                "ok": True,
                "code": 200,
                "role": "administrator" if caller.is_admin else "standard_user",
                "domains": read_list_file(paths.manual_domains_path),
                "keywords": read_list_file(paths.keywords_path),
                "allowlist": read_list_file(paths.allowlist_path) if caller.is_admin else [],
            }

        if action == "add_domain":
            domain = normalize_manual_domain(request.get("value", ""))
            added = _add_unique_line(paths.manual_domains_path, domain)
            if not added:
                return {"ok": False, "code": 409, "error": f"Domain already blocked: {domain}"}
            logger.info("[AUDIT] User '%s' added domain '%s'", caller.username, domain)
            if on_change:
                on_change(False)
            return {"ok": True, "code": 200, "value": domain, "message": f"Blocked domain: {domain}"}

        if action == "remove_domain":
            domain = normalize_manual_domain(request.get("value", ""))
            removed = _remove_line(paths.manual_domains_path, domain)
            if not removed:
                return {"ok": False, "code": 404, "error": f"Domain not found: {domain}"}
            logger.info("[AUDIT] Admin '%s' removed domain '%s'", caller.username, domain)
            if on_change:
                on_change(False)
            return {"ok": True, "code": 200, "value": domain, "message": f"Removed domain: {domain}"}

        if action == "add_keyword":
            keyword = normalize_keyword(request.get("value", ""))
            added = _add_unique_line(paths.keywords_path, keyword)
            if not added:
                return {"ok": False, "code": 409, "error": f"Keyword already blocked: {keyword}"}
            logger.info("[AUDIT] User '%s' added keyword '%s'", caller.username, keyword)
            if on_change:
                on_change(False)
            return {"ok": True, "code": 200, "value": keyword, "message": f"Blocked keyword: {keyword}"}

        if action == "remove_keyword":
            keyword = normalize_keyword(request.get("value", ""))
            removed = _remove_line(paths.keywords_path, keyword)
            if not removed:
                return {"ok": False, "code": 404, "error": f"Keyword not found: {keyword}"}
            logger.info("[AUDIT] Admin '%s' removed keyword '%s'", caller.username, keyword)
            if on_change:
                on_change(False)
            return {"ok": True, "code": 200, "value": keyword, "message": f"Removed keyword: {keyword}"}

        if action == "allow_domain":
            domain = normalize_manual_domain(request.get("value", ""))
            added = _add_unique_line(paths.allowlist_path, domain)
            if not added:
                return {"ok": False, "code": 409, "error": f"Domain already allowed: {domain}"}
            logger.info("[AUDIT] Admin '%s' allowlisted domain '%s'", caller.username, domain)
            if on_change:
                on_change(False)
            return {"ok": True, "code": 200, "value": domain, "message": f"Allowlisted domain: {domain}"}

        if action == "remove_allow_domain":
            domain = normalize_manual_domain(request.get("value", ""))
            removed = _remove_line(paths.allowlist_path, domain)
            if not removed:
                return {"ok": False, "code": 404, "error": f"Allowlist domain not found: {domain}"}
            logger.info("[AUDIT] Admin '%s' removed allowlist domain '%s'", caller.username, domain)
            if on_change:
                on_change(False)
            return {"ok": True, "code": 200, "value": domain, "message": f"Removed allowlist domain: {domain}"}

        if action == "set_protection_enabled":
            enabled = bool(request.get("enabled", True))
            config = load_json(paths.config_path, {})
            config["protection_enabled"] = enabled
            save_json(paths.config_path, config)
            logger.info("[AUDIT] Admin '%s' set protection_enabled=%s", caller.username, enabled)
            if on_change:
                on_change(False)
            return {
                "ok": True,
                "code": 200,
                "protection_enabled": enabled,
                "message": f"Protection {'enabled' if enabled else 'disabled'}.",
            }

        if action == "force_update":
            logger.info("[AUDIT] User '%s' triggered force_update", caller.username)
            if on_change:
                on_change(True)
            return {"ok": True, "code": 200, "message": "Blocklist update triggered."}

    except ValueError as exc:
        return {"ok": False, "code": 400, "error": str(exc)}
    except Exception as exc:
        logger.exception("IPC error while handling '%s': %s", action, exc)
        return {"ok": False, "code": 500, "error": "Internal service error."}

    return {"ok": False, "code": 400, "error": f"Unsupported action: {action}"}
